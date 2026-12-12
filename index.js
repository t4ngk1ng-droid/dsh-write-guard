/**
 * dsh-write-guard — content-aware write protection for DeepSeek Harness.
 *
 * Two gates on the tool pipeline:
 *
 *   pre-execute  — file writes (`write`/`edit`/`str_replace_editor`) are
 *                  scanned for what they are about to put on disk; shell
 *                  commands (`bash`/`pwsh`) are parsed for the files they
 *                  write. Content rules, file magic, path hazards, entropy,
 *                  and project-level custom rules all feed one 0-100 score.
 *
 *   post-execute — the file is read back: the on-disk hash must match the
 *                  bytes that were approved, and the complete file is scanned
 *                  again so a payload split across several small writes only
 *                  becomes visible at the end.
 *
 * Rejected payloads are quarantined; every decision goes through a hash-chained
 * JSONL audit; the plugin fingerprints its own files at boot.
 *
 * Function plugin — no default export (the Loader unwraps
 * `exports.default ?? exports`; a stray default would discard name/inject/apply).
 *
 * @module dsh-write-guard
 */

import { randomUUID } from 'node:crypto'
import { readFileSync, statSync } from 'node:fs'
import { dirname, isAbsolute, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

import { DEFAULT_CONFIG, normalizeConfig } from './lib/config.js'
import { readOverrides, updateOverrides } from './lib/runtime-file.js'
import { scanToolCall, extname } from './lib/scanner.js'
import { confirmedReplacement, extractShellWrites, linkShellMoves, resolveShellTarget, writeCategory } from './lib/shell.js'
import { BINARY_EXTENSIONS, RULES, SCRIPT_EXTENSIONS } from './lib/patterns.js'
import { findRulesFile, loadRulesFile, mergeRules, RULES_FILE_NAME } from './lib/rules-file.js'
import { createAudit, defaultAuditFile, defaultQuarantineDir, dshHome, verifyChain } from './lib/audit.js'
import { createNotifier } from './lib/notify.js'
import { createVerifier } from './lib/postwrite.js'
import { approvalSummary, createActivity } from './lib/activity.js'
import { createSnapshots, confirmDeletions } from './lib/snapshots.js'
import { patchRefused, patchTargets, reconcilePatch } from './lib/patch.js'
import { quarantineWrite } from './lib/quarantine.js'
import { verifyIntegrity } from './lib/integrity.js'

export const name = 'write-guard'
/**
 * `tools` carries the gates and the tools, so it stays required — a profile
 * without it should fail loudly rather than leave writes unguarded.
 * `webServer` + `connection` only carry the settings-panel route and must be
 * optional: a profile that serves the UI over file:// has no web server, and
 * requiring it there would keep the whole guard from activating.
 */
export const inject = ['tools']

const WRITE_TOOL_NAMES = new Set(['write', 'edit', 'str_replace_editor', 'apply_patch'])
const SHELL_TOOL_NAMES = new Set(['bash', 'pwsh', 'powershell', 'cmd'])

/**
 * Shell write sources whose bytes the static parser did not read: pipeline
 * output, run-time values and archive contents. They always follow
 * `shellUnknownPolicy` instead of being treated as an ordinary log redirect.
 */
const UNKNOWN_CONTENT_SOURCES = new Set([
  'download',
  'extract',
  'tee',
  'echo',
  'printf',
  'out-file',
  'set-content',
  'add-content',
  'set-item',
  'dotnet-write',
  'new-item',
  'stdin-script',
  // `dd` writes raw bytes to an arbitrary path; there is nothing to inspect.
  'dd',
])

/**
 * The registry accepts plain tool definitions. This helper produces the same
 * shape `defineTool` does, without importing `@deepseek-ai/dsh-tools` — a
 * plugin installed into a profile cannot resolve the runtime package from
 * its own node_modules, and a static import would fail at load time.
 * Parameters are already JSON Schema here, so no DSL compilation is needed.
 */
function defineTool(options) {
  if (options.timeoutMs !== undefined && (!Number.isFinite(options.timeoutMs) || options.timeoutMs <= 0)) {
    throw new Error(`defineTool(${options.name}): timeoutMs must be a positive finite number`)
  }
  return {
    name: options.name,
    description: options.description,
    parameters: options.parameters,
    output: {
      schema: options.output.schema,
      render: (args, value) => options.output.render(value, args),
    },
    ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
    ...(options.isConcurrencySafe
      ? { isConcurrencySafe: (args) => options.isConcurrencySafe(args) }
      : {}),
    async execute(args, exec) {
      return options.execute(args, exec)
    },
  }
}

/** Ring buffer of recent decisions for `write_guard_status`. */
function createRecent(capacity = 50) {
  const items = []
  const anonymous = new WeakMap()
  function session(exec) {
    const value = exec?.agent?.session
    const id = value?.id || value?.header?.id
    if (id) return id
    if (!value || typeof value !== 'object') return null
    if (!anonymous.has(value)) anonymous.set(value, Symbol())
    return anonymous.get(value)
  }
  const workspace = exec => exec?.agent?.session?.header?.cwd ?? process.cwd()
  return {
    push(exec, item) {
      const entry = { owner: session(exec), cwd: workspace(exec), ...item }
      items.unshift(entry)
      if (items.length > capacity) items.length = capacity
      return entry
    },
    list(exec, recordId) {
      // Never hand the pipeline a reference to our pending activity rows.
      const key = session(exec)
      if (key === null) return []
      const own = items.filter(entry => entry.owner === key && entry.cwd === workspace(exec) &&
        (recordId === undefined || entry.activity.id === recordId))
      return own.map(({ owner, cwd, activity, ...item }) => ({
        ...item, hits: [...item.hits], id: activity.id, mode: activity.mode, outcome: activity.outcome,
        ...(activity.afterScore !== undefined && { afterScore: activity.afterScore, afterReasons: [...activity.afterReasons] }),
        ...(activity.issue && { blocked: activity.blocked }),
        ...(activity.snapshot && { snapshot: activity.snapshot }),
        ...(activity.snapshotKey && { snapshotKey: activity.snapshotKey }),
      }))
    },
  }
}

/** deny > ask > allow */
function worst(a, b) {
  const rank = { allow: 0, ask: 1, deny: 2 }
  return rank[b] > rank[a] ? b : a
}

function escalates(previous, next) {
  const rank = { allow: 0, ask: 1, deny: 2 }
  return rank[next] > rank[previous]
}

/** Switches `write_guard_config` accepts, grouped for the no-argument listing. */
const SWITCH_GROUPS = Object.freeze({
  '判定': ['mode', 'blockThreshold', 'askThreshold', 'onScannerError'],
  '扫描预算': ['maxScanBytes', 'maxContentBytes', 'maxVerifyBytes', 'truncatePolicy'],
  '路径': ['scriptPolicy', 'docPolicy', 'blockBinaries'],
  '内容检测': ['entropy', 'entropyThreshold', 'entropyMinLength', 'homoglyph', 'contentChecks'],
  'Shell 写入': ['shellGuard', 'shellUnknownPolicy', 'shellChecks'],
  '写后校验': ['verifyWrites', 'verifyPolicy'],
  '证据与通知': ['quarantine', 'audit', 'auditHashChain', 'integrity', 'notify', 'notifyMinScore'],
})

/** Runtime edits need a restart to rebuild these collaborators. */
// Only switches whose collaborator is built at mount. `quarantine` is read
// live on every deny, so it belongs to the immediate group; `quarantineDir` is
// resolved once and does not.
const RESTART_ONLY = new Set([
  'quarantineDir',
  'audit',
  'auditFile',
  'auditMaxBytes',
  'auditHashChain',
  'integrity',
  'notify',
  'notifyCommand',
  'notifyMinScore',
  // The verifier is built with this ceiling at mount.
  'maxVerifyBytes',
])

/**
 * Merge a `set` payload into the stored overrides. Nested objects merge key by
 * key so flipping one category does not reset its siblings.
 * @param {Record<string, unknown>} current
 * @param {Record<string, unknown>} set
 * @param {string[]} clear
 */
function mergeRuntime(current, set, clear) {
  const next = { ...current }
  for (const key of clear) delete next[key]
  for (const [key, value] of Object.entries(set)) {
    const nested = value && typeof value === 'object' && !Array.isArray(value)
    // Object.create(null) semantics: assigning through a plain object would
    // let `__proto__` reach the legacy setter and swap the prototype.
    if (nested && next[key] && typeof next[key] === 'object' && !Array.isArray(next[key])) {
      next[key] = { ...next[key], ...value }
    } else {
      next[key] = value
    }
  }
  return next
}

/**
 * Switches a runtime override may touch. The panel edits a subset.
 *
 * Deliberately excluded are the fields that name a command or a path
 * (`notifyCommand`, `auditFile`, `quarantineDir`, `rulesFile`, `ignorePaths`,
 * `allowRules`). Those belong to the profile, which a human edits on purpose;
 * letting an agent or a page rewrite them at runtime would turn a safety toggle
 * into a command-execution primitive (`notifyCommand` is run on alerts).
 */
const RUNTIME_KEYS = new Set([
  'mode',
  'snapshots',
  'blockThreshold',
  'askThreshold',
  'maxScanBytes',
  'maxContentBytes',
  'maxVerifyBytes',
  'truncatePolicy',
  'scriptPolicy',
  'docPolicy',
  'blockBinaries',
  'verifyWrites',
  'verifyPolicy',
  'shellGuard',
  'shellUnknownPolicy',
  'entropy',
  'entropyThreshold',
  'entropyMinLength',
  'homoglyph',
  'quarantine',
  'audit',
  'auditHashChain',
  'integrity',
  'notify',
  'notifyMinScore',
  'onScannerError',
  'shellChecks',
  'contentChecks',
])
const CHECK_GROUP_KEYS = {
  shellChecks: new Set(Object.keys(DEFAULT_CONFIG.shellChecks)),
  contentChecks: new Set(Object.keys(DEFAULT_CONFIG.contentChecks)),
}

// Treat migrated files like panel submissions. Discard unsupported fields
// independently so a stale key cannot disable another saved preference.
function runtimeFields(input) {
  const out = {}
  for (const [key, value] of Object.entries(input)) {
    if (!RUNTIME_KEYS.has(key)) continue
    if (key === 'snapshots') {
      // A malformed opt-out must not disappear on an unrelated settings save
      // and inadvertently re-enable a profile that previously opted in.
      out.snapshots = value === true
      continue
    }
    const allowed = CHECK_GROUP_KEYS[key]
    if (allowed) {
      if (!value || typeof value !== 'object' || Array.isArray(value)) continue
      out[key] = Object.fromEntries(Object.entries(value).filter(([k, v]) => allowed.has(k) && typeof v === 'boolean'))
    } else if (typeof value === typeof DEFAULT_CONFIG[key]) {
      out[key] = value
    }
  }
  return out
}
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype'])

/**
 * Reject anything the panel or the tool is not allowed to write before it can
 * reach the merge. Without this, a direct POST could add arbitrary keys to the
 * override file and, through `__proto__`, swap a merged object's prototype.
 * @param {Record<string, unknown>} set
 * @param {string[]} clear
 */
function assertRuntimePatch(set, clear) {
  const bad = (message) => {
    throw Object.assign(new Error(message), { statusCode: 400 })
  }
  for (const key of clear) {
    if (FORBIDDEN_KEYS.has(key) || !RUNTIME_KEYS.has(key)) bad(`unknown clear key: ${key}`)
  }
  for (const [key, value] of Object.entries(set)) {
    if (FORBIDDEN_KEYS.has(key) || !RUNTIME_KEYS.has(key)) bad(`unknown set key: ${key}`)
    const allowed = CHECK_GROUP_KEYS[key]
    if (!allowed) continue
    if (!value || typeof value !== 'object' || Array.isArray(value)) bad(`${key} must be an object`)
    for (const [name, enabled] of Object.entries(value)) {
      if (FORBIDDEN_KEYS.has(name) || !allowed.has(name)) bad(`unknown ${key} key: ${name}`)
      if (typeof enabled !== 'boolean') bad(`${key}.${name} must be a boolean`)
    }
  }
}

/**
 * Report a submitted value that normalization had to change — a string where a
 * number belongs, a threshold out of range, an unknown policy name. Without
 * this the write succeeds, the value is silently replaced by a shipped default,
 * and the caller is told it took effect.
 * @param {Record<string, unknown>} submitted
 * @param {Record<string, any>} effective
 * @returns {string|null} a message naming the first bad value, or null
 */
function invalidRuntimeValue(submitted, effective) {
  for (const [key, value] of Object.entries(submitted)) {
    if (key === 'shellChecks' || key === 'contentChecks') {
      for (const [name, enabled] of Object.entries(value)) {
        if (effective[key]?.[name] !== enabled) {
          return `${key}.${name}: ${JSON.stringify(enabled)} is not a valid value`
        }
      }
      continue
    }
    if (JSON.stringify(effective[key]) !== JSON.stringify(value)) {
      return `${key}: ${JSON.stringify(value)} is invalid or out of range (effective ${JSON.stringify(effective[key])})`
    }
  }
  return null
}

/** Switches whose effective value differs from the shipped default. */
function changedFromDefault(config, only) {
  const changed = {}
  for (const [key, value] of Object.entries(config)) {
    if (only && !only.has(key)) continue
    if (key === 'shellChecks' || key === 'contentChecks') {
      const off = Object.entries(value).filter(([, on]) => on === false).map(([name]) => name)
      if (off.length > 0) changed[key] = off
    } else if (JSON.stringify(value) !== JSON.stringify(DEFAULT_CONFIG[key])) {
      changed[key] = value
    }
  }
  return changed
}

/** @param {Record<string, any>} config */
function publicConfig(config) {
  return {
    mode: config.mode,
    thresholds: { block: config.blockThreshold, ask: config.askThreshold },
    maxScanBytes: config.maxScanBytes,
    maxContentBytes: config.maxContentBytes,
    maxVerifyBytes: config.maxVerifyBytes,
    truncatePolicy: config.truncatePolicy,
    onScannerError: config.onScannerError,
    scriptPolicy: config.scriptPolicy,
    docPolicy: config.docPolicy,
    blockBinaries: config.blockBinaries,
    shellGuard: config.shellGuard,
    shellUnknownPolicy: config.shellUnknownPolicy,
    verifyWrites: config.verifyWrites,
    snapshots: config.snapshots,
    verifyPolicy: config.verifyPolicy,
    entropy: config.entropy,
    entropyThreshold: config.entropyThreshold,
    entropyMinLength: config.entropyMinLength,
    homoglyph: config.homoglyph,
    quarantine: config.quarantine,
    audit: config.audit,
    auditHashChain: config.auditHashChain,
    integrity: config.integrity,
    notify: config.notify,
    notifyMinScore: config.notifyMinScore,
    shellChecks: config.shellChecks,
    contentChecks: config.contentChecks,
    // Only the switch names that differ from the defaults. The values of
    // path- and command-bearing fields are never echoed back to the browser.
    changed: changedFromDefault(config, RUNTIME_KEYS),
  }
}

function renderConfig(value) {
  if (!value?.ok) return `write-guard: 配置未修改：${value?.error ?? 'unknown error'}`
  const c = value.config
  const off = (map) => Object.entries(map).filter(([, on]) => on === false).map(([k]) => k)
  const lines = [
    `模式 ${c.mode}｜拦截 ≥${c.thresholds.block}｜转人工 ≥${c.thresholds.ask}`,
    `shell 细节：${off(c.shellChecks).join(', ') || '全部开启'}`,
    `内容检测：${off(c.contentChecks).join(', ') || '全部开启'}`,
  ]
  if (value.file) lines.push(`已写入 ${value.file}`)
  if (value.pendingRestart?.length) lines.push(`重启后生效：${value.pendingRestart.join('、')}`)
  if (value.available) {
    lines.push('可改开关：' + Object.entries(value.available).map(([g, keys]) => `${g}=${keys.join('/')}`).join('；'))
  }
  const changed = Object.keys(c.changed)
  lines.push(changed.length ? `偏离默认：${changed.join(', ')}` : '全部为默认值')
  return lines.join('\n')
}

/** Grouped switch names, for the listing returned when no arguments are given. */
function availableSwitches() {
  const out = {}
  for (const [group, keys] of Object.entries(SWITCH_GROUPS)) out[group] = [...keys]
  return out
}

/**
 * @param {import('@deepseek-ai/cordis').Context} ctx
 * @param {Record<string, unknown>} rawConfig
 */
export function apply(ctx, rawConfig = {}) {
  // Runtime overrides written by `write_guard_config`. They sit on top of the
  // loader config so a switch can be flipped without editing the profile.
  const runtimeConfigFile = join(dshHome(), 'write-guard', 'config.json')
  let initialOverrides = {}
  let consentRevision
  try {
    const loaded = readOverrides(runtimeConfigFile)
    consentRevision = loaded.snapshotRevision
    delete loaded.snapshotRevision
    initialOverrides = runtimeFields(loaded)
    if (JSON.stringify(loaded) !== JSON.stringify(initialOverrides)) {
      ctx.logger?.warn?.('write-guard: ignored invalid or obsolete runtime settings. Saving will remove those fields.')
    }
  } catch (error) {
    ctx.logger?.warn?.(`write-guard: cannot load runtime settings, using profile: ${error.message}`)
  }
  /**
   * Three layers: shipped defaults ← profile config ← runtime override.
   *
   * The check groups merge per key. A plain spread would let an override that
   * touches one category (`contentChecks: { 'download-execute': true }`)
   * wholesale replace the profile's group (`contentChecks: { obfuscation: false }`),
   * silently flipping the unrelated sibling back to its default.
   */
  const mergeConfig = (runtimeConfig) => {
    const merged = { ...rawConfig, ...runtimeConfig }
    for (const group of Object.keys(CHECK_GROUP_KEYS)) {
      const fromProfile = rawConfig[group]
      const fromRuntime = runtimeConfig[group]
      if (!fromProfile && !fromRuntime) continue
      merged[group] = {
        ...(fromProfile && typeof fromProfile === 'object' && !Array.isArray(fromProfile) ? fromProfile : {}),
        ...(fromRuntime && typeof fromRuntime === 'object' && !Array.isArray(fromRuntime) ? fromRuntime : {}),
      }
    }
    return normalizeConfig(merged)
  }
  const mountedConfig = mergeConfig(initialOverrides)
  let savedConfig = mountedConfig
  let config = mountedConfig
  const builtinRules = RULES

  // The snapshot switch is shared consent. Check it again before taking or
  // storing a copy, including when another instance controls the same home.
  function refreshConsent() {
    let enabled = false
    let revision
    try {
      const disk = readOverrides(runtimeConfigFile)
      enabled = Object.hasOwn(disk, 'snapshots') ? disk.snapshots === true : rawConfig.snapshots === true
      revision = disk.snapshotRevision
    } catch {
      // A settings read failure must never extend permission to store originals.
    }
    if (enabled !== config.snapshots || revision !== consentRevision) {
      snapshots?.reset()
      consentRevision = revision
      savedConfig = { ...savedConfig, snapshots: enabled }
      config = { ...config, snapshots: enabled }
    }
    return enabled
  }

  function pendingRestart() {
    return [...RESTART_ONLY].filter((key) => RUNTIME_KEYS.has(key) && savedConfig[key] !== mountedConfig[key])
  }

  function settingsSnapshot() {
    refreshConsent()
    return {
      config: publicConfig(savedConfig),
      effective: publicConfig(config),
      pendingRestart: pendingRestart(),
      restartOnly: [...RESTART_ONLY],
    }
  }

  /**
   * Persist overrides and rebuild the live config. Shared by the
   * `write_guard_config` tool and the settings panel route so both write the
   * same file through the same merge.
   * @param {Record<string, unknown>} set
   * @param {string[]} clear
   */
  const saveRuntimeConfig = async (set, clear) => {
    assertRuntimePatch(set, clear)
    savedConfig = await updateOverrides(runtimeConfigFile, (current) => {
      const overrides = mergeRuntime(runtimeFields(current), set, clear)
      let candidate
      try {
        candidate = mergeConfig(overrides)
      } catch (error) {
        throw Object.assign(new Error(error.message), { statusCode: 400 })
      }
      const rejected = invalidRuntimeValue(overrides, candidate)
      if (rejected) throw Object.assign(new Error(rejected), { statusCode: 400 })
      // This internal marker is never accepted from the Web or model. A
      // peer must notice a revoke/re-enable cycle even if it missed the off state.
      if (overrides.snapshots !== current.snapshots) {
        overrides.snapshotRevision = randomUUID()
      } else if (typeof current.snapshotRevision === 'string') {
        overrides.snapshotRevision = current.snapshotRevision
      }
      return { overrides, candidate }
    })
    // Keep the running services and the reported live policy in sync.
    config = { ...savedConfig }
    for (const key of RESTART_ONLY) config[key] = mountedConfig[key]
    if (!config.snapshots || !config.verifyWrites || config.mode !== 'enforce') {
      snapshots?.reset()
    }
    const snapshot = settingsSnapshot()
    const applied = snapshot.pendingRestart.length ? 'restart-required' : 'immediately'
    return { ok: true, ...snapshot, file: runtimeConfigFile, applied }
  }

  const audit = config.audit
    ? createAudit({
        file: config.auditFile || defaultAuditFile(),
        maxBytes: config.auditMaxBytes,
        hashChain: config.auditHashChain,
        logger: ctx.logger,
      })
    : null
  const quarantineDir = config.quarantineDir || defaultQuarantineDir()
  const notifier = createNotifier({
    enabled: config.notify,
    command: config.notifyCommand,
    minScore: config.notifyMinScore,
    file: join(dshHome(), 'write-guard', 'alerts.jsonl'),
    logger: ctx.logger,
  })
  const verifier = createVerifier({ maxVerifyBytes: config.maxVerifyBytes, logger: ctx.logger })
  const recent = createRecent()
  const recentByRow = new WeakMap()
  const activity = createActivity()
  const home = dshHome()
  let snapshots
  const stats = {
    scanned: 0,
    allowed: 0,
    asked: 0,
    denied: 0,
    quarantined: 0,
    shellWrites: 0,
    verified: 0,
    tampered: 0,
    rescanBlocked: 0,
  }

  // --- self integrity ------------------------------------------------------
  const pluginRoot = dirname(fileURLToPath(import.meta.url))
  let integrity = { status: 'disabled' }
  if (config.integrity) {
    integrity = verifyIntegrity({
      root: pluginRoot,
      baselineFile: join(dshHome(), 'write-guard', 'integrity.json'),
      version: readVersion(),
      logger: ctx.logger,
    })
  }

  // --- rules ---------------------------------------------------------------
  const ruleCache = new Map() // file -> { mtimeMs, rules }
  // Walking up from cwd on every write is a stat storm; cache the discovery
  // for a few seconds and let the mtime check below handle edits.
  let discovery = { cwd: '', file: null, at: 0 }

  function discoverRulesFile(cwd, refresh = false) {
    if (config.rulesFile) return resolve(config.rulesFile)
    const now = Date.now()
    if (!refresh && discovery.cwd === cwd && now - discovery.at < 5000) return discovery.file
    const file = findRulesFile(cwd)
    discovery = { cwd, file, at: now }
    return file
  }

  function effectiveRules(cwd) {
    return rulesForFile(discoverRulesFile(cwd))
  }

  function rulesForFile(file, reload = false) {
    if (!file) return builtinRules
    const cached = ruleCache.get(file)
    try {
      const stat = statSync(file)
      if (!reload && cached && (!config.watchRules || cached.mtimeMs === stat.mtimeMs)) return cached.rules
      const { rules } = loadRulesFile(file)
      const merged = mergeRules(builtinRules, rules)
      ruleCache.set(file, { mtimeMs: stat.mtimeMs, rules: merged })
      ctx.logger?.info?.(`write-guard: loaded ${rules.length} custom rule(s) from ${file}`)
      return merged
    } catch (error) {
      // Explicit reload must report the error even if a previous set remains active.
      if (reload) throw error
      const message = error instanceof Error ? error.message : String(error)
      ctx.logger?.warn?.(`write-guard: rules file rejected (${message}); keeping previous rules`)
      if (cached) return cached.rules
      // With no known-good project policy, fail closed instead of silently
      // dropping every custom constraint because the file is malformed.
      throw new Error(`rules file rejected: ${message}`)
    }
  }

  function rulesStatus(cwd) {
    const file = discoverRulesFile(cwd)
    const status = { builtin: builtinRules.length, file: file || `(未找到 ${RULES_FILE_NAME})`, customLoaded: 0 }
    try {
      status.customLoaded = rulesForFile(file).length - builtinRules.length
    } catch (error) {
      // Keep diagnostics accessible if the first load of this project's rules failed.
      status.error = error instanceof Error ? error.message : String(error)
    }
    return status
  }

  function readVersion() {
    try {
      const pkg = JSON.parse(readFileSync(join(pluginRoot, 'package.json'), 'utf8'))
      return String(pkg.version ?? '0.0.0')
    } catch {
      return '0.0.0'
    }
  }

  if (config.mode === 'off') {
    ctx.logger?.info?.('write-guard: disabled by config (mode=off)')
  } else if (config.mode === 'dry-run') {
    ctx.logger?.info?.('write-guard: dry-run — decisions are recorded, never enforced')
  }

  // ---------------------------------------------------------------------
  // Shared bookkeeping for a scan result
  // ---------------------------------------------------------------------
  function recordDecision(exec, record, dynamic = false) {
    const row = activity.start({ ...record, dynamic }, exec.arguments)
    const item = {
      activity: row, at: row.at, source: record.source, tool: exec.name, target: record.target,
      decision: record.decision, score: record.score, hits: (record.hits ?? []).map(h => h.id),
      quarantineFile: record.quarantineFile ?? null,
    }
    recentByRow.set(row, recent.push(exec, item))
    audit?.append({ ...record, activityId: row.id })
    return row
  }

  function finalize(exec, scan, source, patch, dynamic) {
    stats.scanned++
    if (scan.decision === 'allow') stats.allowed++
    else if (scan.decision === 'ask') stats.asked++
    else stats.denied++

    const callId = String(exec.callId ?? '')
    const record = {
      event: 'write-decision',
      ...(patch && { patch }),
      tool: exec.name,
      callId,
      source,
      target: scan.path,
      decision: scan.decision,
      dryRun: scan.dryRun,
      score: scan.score,
      bytes: scan.bytes,
      truncated: scan.truncated,
      binary: scan.binary,
      normalized: scan.normalized,
      magic: scan.magic?.id ?? null,
      sha256: scan.sha256,
      hits: scan.hits.map((h) => ({ id: h.id, severity: h.severity, title: h.title })),
    }

    if (!scan.dryRun && scan.decision === 'deny' && config.quarantine && scan.content) {
      const stored = quarantineWrite(quarantineDir, { ...record, path: scan.path }, scan.content)
      if (stored) {
        stats.quarantined++
        record.quarantineFile = stored
        ctx.logger?.warn?.(`write-guard: blocked ${scan.path} (score ${scan.score}); payload saved to ${stored}`)
      }
    }

    const row = recordDecision(exec, record, dynamic)
    if (!scan.dryRun) notifier.alert({
      target: scan.path,
      decision: scan.decision,
      score: scan.score,
      tool: exec.name,
      hits: scan.hits,
      quarantineFile: record.quarantineFile ?? null,
    })
    return row
  }

  // ---------------------------------------------------------------------
  // Pre-execute gate
  // ---------------------------------------------------------------------
  const dispatched = new WeakSet()
  const observedPre = new WeakSet()
  const stagedHost = typeof ctx.waterfall === 'function' && typeof ctx.tools.get === 'function'
  ctx.on('tools/execute', (exec, next) => {
    dispatched.add(exec)
    return next()
  })

  function abandon(exec) {
    const infos = verifier.take(exec, true)
    if (!infos.length) return
    const started = dispatched.has(exec)
    for (const info of infos) {
      activity.finish(info.row, started ? 'interrupted' : 'not-run')
      audit?.append({ event: 'write-verify', tool: exec.name, activityId: info.row.id,
        dryRun: info.dryRun, status: 'skipped', reason: started ? 'dispatch interrupted' : 'not dispatched' })
    }
    snapshots?.finish(infos, started && !infos[0].dryRun && config.mode === 'enforce' &&
      config.verifyWrites && refreshConsent(), true)
  }

  // A failed approval service or dispatch wrapper may go straight to the
  // final event without post-execute. Never consume another call's entries.
  ctx.on('tools/result', abandon)
  ctx.on('tools/pre-execute', async (exec, next) => {
    observedPre.add(exec)
    // `off` must be a real off switch: no rules file loading, no scanner
    // failure path, no shell-unknown policy. Returning before any work also
    // keeps a malformed project rules file from turning into an `ask`.
    if (config.mode === 'off') return next()
    const cwd = exec.agent?.session?.header?.cwd ?? process.cwd()
    let verdict = 'allow'
    let reason = ''
    let scanFailed = false
    // Preserve patch order until the host reports which operations ran.
    const pendingVerify = []
    const rows = []
    const byPath = new Map()
    const rememberWrite = (write, tool, expectedSha, row) => {
      rows.push(row)
      const { decision } = row
      if (config.mode !== 'dry-run' && decision === 'deny') return
      if (!config.verifyWrites) return activity.finish(row, 'disabled')
      if (write.source === 'extract') return activity.finish(row, 'unsupported')
      // A dynamic target (variable, substitution, glob) is not the path Node
      // can open later; verifying it would report the wrong file as missing.
      if (write.dynamic) {
        audit?.append({ event: 'write-verify', tool, callId: String(exec.callId ?? ''), target: write.path,
          status: 'skipped', activityId: row.id, dryRun: config.mode === 'dry-run', reason: 'dynamic target or unresolved working directory' })
        return activity.finish(row, 'dynamic')
      }
      const absPath = verifier.absolutePath(write.path, cwd)
      const previous = byPath.get(absPath)
      if (previous) {
        if (!write.skipVerify) previous.allowAbsent = false
        previous.decision = worst(previous.decision, decision)
        return activity.finish(row, 'grouped')
      }
      const info = { path: write.path, cwd, absPath, tool, expectedSha, decision, row,
        directoryTarget: write.directoryTarget,
        allowAbsent: !!write.skipVerify, dryRun: config.mode === 'dry-run', patch: write.patch }
      if (!write.patch) byPath.set(absPath, info)
      pendingVerify.push(info)
    }

    try {
      // --- direct file writes ---------------------------------------------
      if (WRITE_TOOL_NAMES.has(exec.name)) {
        const rules = effectiveRules(cwd)
        const inspect = (name, args, patch) => {
          const scan = scanToolCall({ name, args, cwd }, config, rules)
          if (!scan) return
          const row = finalize(exec, scan, 'tool', patch)
          if (!scan.dryRun && escalates(verdict, scan.decision)) {
            verdict = scan.decision
            reason = scan.reason
          }
          // Only full replacements and additions have a known final hash.
          if (scan.path && name !== 'apply_patch') {
            const sha = exec.name === 'write' || patch?.kind === 'add' ? scan.sha256 || null : null
            rememberWrite({ path: scan.path, patch }, exec.name, sha, row)
          } else {
            rows.push(row)
            activity.finish(row, 'unsupported')
          }
        }
        const targets = exec.name === 'apply_patch' ? patchTargets(exec.arguments) : []
        if (targets.length) {
          for (const { path, content, ...patch } of targets) {
            inspect('write', { file_path: path, content }, patch)
          }
        } else {
          inspect(exec.name, exec.arguments)
        }
      }

      // --- shell writes ----------------------------------------------------
      if (config.shellGuard && SHELL_TOOL_NAMES.has(exec.name)) {
        const extracted = extractShellWrites(exec.name, exec.arguments, cwd)
        if (extracted) {
          const rules = effectiveRules(cwd)
          // Use one session-relative name for policy, audit and readback.
          const inSession = (w) => w.baseDir && !isAbsolute(w.path)
            ? { ...w, path: relative(cwd, resolve(w.baseDir, w.path)) || '.' } : w
          // A category switched off is not reported at all: the write passes
          // unscanned, which is why the switches default to on.
          const enabled = (w) => config.shellChecks[writeCategory(w.source)] !== false

          for (const candidate of extracted.known) {
            if (!enabled(candidate)) continue
            const write = inSession(candidate)
            const scan = scanToolCall(
              { name: 'write', args: { file_path: write.path, content: write.content }, cwd },
              config,
              rules,
            )
            if (!scan) continue
            // The content is literal, but the target is resolved at run time.
            // Extension-based policy (bare `.ps1`, binaries) cannot see the
            // real suffix, so a clean payload still needs confirmation.
            if (write.dynamic && scan.decision === 'allow') {
              scan.decision = 'ask'
              scan.score = Math.max(scan.score, config.askThreshold)
              scan.reason = `write-guard 拦截（ask，风险分 ${scan.score}）：${write.path} 的路径含动态变量或执行目录不确定，无法确认最终目标`
            }
            const row = finalize(exec, scan, `shell:${write.source}`, undefined, write.dynamic)
            stats.shellWrites++
            if (!scan.dryRun && escalates(verdict, scan.decision)) {
              verdict = scan.decision
              reason = scan.reason
            }
            rememberWrite(write, exec.name, null, row)
          }

          for (const candidate of extracted.unknown) {
            if (!enabled(candidate)) continue
            const write = inSession(candidate)
            const ext = extname(write.path)
            const riskyPath = BINARY_EXTENSIONS.has(ext) || SCRIPT_EXTENSIONS.has(ext)
            const needsApproval = write.dynamic || write.review || riskyPath || UNKNOWN_CONTENT_SOURCES.has(write.source)
            const decision = needsApproval ? (config.shellUnknownPolicy === 'ask' ? 'ask' : 'allow') : 'allow'
            stats.scanned++
            stats.shellWrites++
            if (decision === 'ask') stats.asked++
            else stats.allowed++

            const record = {
              event: 'shell-write',
              tool: exec.name,
              callId: String(exec.callId ?? ''),
              source: `shell:${write.source}`,
              target: write.path,
              decision,
              dryRun: config.mode === 'dry-run',
              score: needsApproval ? config.askThreshold : 0,
              reason: needsApproval
                ? write.dynamic
                  ? `无法检查写入内容（${write.source}，路径含动态变量或执行目录不确定）`
                  : `无法检查写入内容（${write.source}）`
                : '低风险目标',
            }
            const row = recordDecision(exec, record, write.dynamic)
            if (decision === 'ask' && !record.dryRun) {
              verdict = worst(verdict, 'ask')
              reason = reason || `write-guard：${write.path} 的写入内容来自 ${write.source}，无法静态检查，需要确认`
            }
            // Extraction targets are directories and need a recursive scanner;
            // file-producing redirects/downloads can be verified directly.
            rememberWrite(write, exec.name, null, row)
          }
          if (config.shellChecks.copy !== false) linkShellMoves(extracted, pendingVerify, cwd)
        }
      }
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error)
      scanFailed = true
      const fallback = config.onScannerError === 'allow' ? 'allow' : 'ask'
      const failure = recordDecision(exec, {
        event: 'write-scan-error', source: 'scanner', target: '', tool: exec.name,
        callId: String(exec.callId ?? ''), dryRun: config.mode === 'dry-run', decision: fallback,
        score: fallback === 'ask' ? config.askThreshold : 0,
      })
      stats.scanned++
      if (fallback === 'ask') stats.asked++
      else stats.allowed++
      activity.finish(failure, 'scan-failed')
      ctx.logger?.warn?.(`write-guard: scan failed for ${exec.name}: ${message}`)
      // Fail-open applies to the failed scan only; it must not erase a deny
      // already established for another target in the same tool call.
      if (config.mode !== 'dry-run' && config.onScannerError !== 'allow') {
        verdict = worst(verdict, 'ask')
        if (verdict === 'ask') reason = `write-guard 扫描失败（${message}），需要人工确认本次写入`
      }
    }

    if (pendingVerify.length > 0 && verdict !== 'deny') {
      const remembered = verifier.remember(exec, pendingVerify)
      if (!remembered && config.mode !== 'dry-run' && config.verifyPolicy === 'block') {
        verdict = 'deny'
        reason = 'write-guard：无法关联写后校验（缺少 callId 或待校验队列已满），本次写入未执行'
      } else if (!remembered) {
        for (const info of pendingVerify) activity.finish(info.row, 'untracked')
        ctx.logger?.warn?.(`write-guard: post-write verification could not be tracked for ${exec.name}`)
      } else if (config.mode === 'enforce' && WRITE_TOOL_NAMES.has(exec.name) && refreshConsent() &&
          isAbsolute(exec.agent?.session?.header?.cwd ?? '') && isAbsolute(home)) {
        try {
          snapshots ??= createSnapshots(home, audit, () => {
            const revision = consentRevision
            return refreshConsent() && revision === consentRevision
          })
          snapshots.capture(pendingVerify)
        } catch {
          for (const info of pendingVerify) info.row.snapshot = 'failed'
        }
      }
    }
    activity.call(config.mode, verdict)
    if (verdict === 'deny') {
      for (const row of rows) activity.finish(row, 'denied')
    }
    if (verdict === 'allow') {
      try {
        const decision = await next()
        if (decision?.kind === 'deny' || decision?.kind === 'cancel') abandon(exec)
        return decision
      } catch (error) {
        abandon(exec)
        throw error
      }
    }
    const displayReason = verdict === 'ask' && !scanFailed ? approvalSummary(rows) : undefined
    return { kind: verdict, reason: reason || 'write-guard: blocked', ...(displayReason && { displayReason }) }
  })

  // ---------------------------------------------------------------------
  // Post-execute verification
  // ---------------------------------------------------------------------
  ctx.on('tools/post-execute', async (exec, result, next) => {
    // Consume before running downstream hooks so a throw cannot leave a stale
    // callId entry that a later invocation accidentally picks up.
    const infos = verifier.take(exec, stagedHost || observedPre.has(exec))
    if (!infos.length) return next()
    // Only the host's structured pre-dispatch failures prove the body never
    // ran. An ordinary tool error can leave partial output on disk.
    const failed = result?.isError === true
    const error = result?.error?.info
    const neverRan = failed && (
      (stagedHost && !dispatched.has(exec))
      || (['write', 'edit'].includes(exec.name) && error?.name === 'FsError' &&
        ['FS_NOT_OBSERVED', 'FS_STALE_VERSION'].includes(error.code))
      || (error?.name === 'ApprovalError' && ['APPROVAL_REJECTED', 'APPROVAL_CANCELLED', 'APPROVAL_UNAVAILABLE'].includes(error.code))
      || (error?.name === 'AbortError' && error.code === 'ABORTED_BEFORE_DISPATCH')
      || (exec.name === 'apply_patch' && patchRefused(result))
    )
    try {
      if (exec.name === 'apply_patch' && !neverRan) {
        reconcilePatch(infos, result)
        confirmDeletions(infos, result)
      }
      const decision = await next()
      if (decision?.kind === 'block' || config.mode === 'off' || !config.verifyWrites) {
        for (const info of infos) activity.finish(info.row, decision?.kind === 'block' ? 'interrupted' : 'disabled')
        return decision
      }
      return verifyResults(exec, infos, failed, neverRan, error, decision)
    } finally {
      for (const info of infos) activity.finish(info.row, 'interrupted')
      snapshots?.finish(infos, !infos[0].dryRun && !neverRan && config.mode === 'enforce' &&
        config.verifyWrites && refreshConsent(), failed)
    }
  })

  function verifyResults(exec, infos, failed, neverRan, error, decision) {
    const dryRun = infos[0].dryRun || config.mode === 'dry-run'

    let blocked = null
    const block = (text) => {
      if (!dryRun && config.verifyPolicy === 'block' && !blocked) {
        blocked = { kind: 'block', feedback: [{ type: 'text', text }] }
      }
    }

    for (const info of infos) {
      if (!neverRan && info.directoryTarget) {
        resolveShellTarget(info)
        recentByRow.get(info.row).target = info.path
      }
      const check = { event: 'write-verify', tool: exec.name, callId: String(exec.callId ?? ''), target: info.path, dryRun, activityId: info.row.id }
      const issue = (outcome, extra) => activity.finish(info.row, outcome, {
        blocked: !dryRun && config.verifyPolicy === 'block', reviewOnly: dryRun, ...extra,
      })
      if (info.patch) check.patch = { ...info.patch, outcome: info.outcome }
      if (neverRan || info.skip) {
        activity.finish(info.row, neverRan ? 'not-run' : 'skipped')
        audit?.append({ ...check, status: 'skipped', reason: neverRan ? error?.code ?? 'not dispatched' : info.skip })
        continue
      }
      if (info.patch?.kind === 'delete') {
        stats.verified++
        const removal = verifier.verifyDeletion(info)
        if (removal.status === 'deleted') activity.finish(info.row, 'deleted')
        else if (failed) activity.finish(info.row, 'skipped')
        else issue('unverified')
        audit?.append({ ...check, ...removal })
        if (removal.status !== 'deleted' && !failed) block(`write-guard: 无法确认补丁已删除 ${info.path}，请核对实际结果。`)
        continue
      }
      const verified = verifier.verify(info)
      stats.verified++

      // Only the "nothing was written" case is skipped for a failed tool.
      // An existing file still goes through the hash and full-file scan.
      if (verified.status === 'missing' &&
          (failed || (verified.code === 'ENOENT' && (info.allowAbsent || confirmedReplacement(info))))) {
        activity.finish(info.row, info.movedTo && !failed ? 'moved' : 'skipped')
        audit?.append({
          ...check,
          status: 'skipped',
          reason: failed ? 'tool result is an error and no file exists'
            : info.movedTo ? 'intermediate shell file moved to ' + info.movedTo
            : 'short-circuited shell branch and no file exists',
        })
        continue
      }

      if (verified.status !== 'ok') {
        issue(verified.status === 'unverified' && verified.size > config.maxVerifyBytes ? 'oversize' : verified.status)
        if (verified.status === 'tampered') stats.tampered++
        audit?.append({
          ...check,
          status: verified.status,
          expected: info.expectedSha?.slice(0, 16) ?? null,
          actual: verified.actualSha?.slice(0, 16) ?? null,
          size: verified.size,
          reason: verified.reason,
        })
        if (!dryRun) notifier.alert({
          target: info.path,
          decision: 'deny',
          score: config.blockThreshold,
          tool: exec.name,
          hits: [{ id: `postwrite-${verified.status}` }],
        })
        block(
          verified.status === 'tampered'
            ? `write-guard: ${info.path} 落盘后的哈希或读取状态与批准内容不一致（${verified.reason}）。文件已落盘且未自动回滚，请人工核对。`
            : verified.status === 'missing' && SHELL_TOOL_NAMES.has(info.tool)
              ? `write-guard: ${info.path} 的写后校验未完成（文件不存在）。shell 命令可能失败，或路径在 shell 自己的命名空间（/tmp、$env:TEMP）中被解析；请核对命令与实际落盘位置。`
              : `write-guard: ${info.path} 的写后校验未完成（${verified.status}：${verified.reason}）。文件已经历写入操作且未自动删除或回滚，请人工核对当前内容。`,
        )
        continue
      }

      // Full-file rescan: expand the scan budget to the already bounded read
      // size. Otherwise "full rescan" silently becomes another prefix scan for
      // files larger than maxScanBytes.
      try {
        const cwd = info.cwd
        const rescanConfig = {
          ...config,
          maxScanBytes: Math.max(config.maxScanBytes, verified.size ?? 0),
          maxContentBytes: Math.max(config.maxContentBytes, verified.size ?? 0),
        }
        const rescan = scanToolCall(
          { name: 'write', args: { file_path: info.path, content: verified.text ?? '' }, cwd },
          rescanConfig,
          effectiveRules(cwd),
        )
        // Only escalate risk that was not present in the pre-execute decision.
        // A .ps1 that was already reviewed as `ask` must not be blocked again
        // merely because the post-pass sees the same script extension.
        if (rescan && escalates(info.decision, rescan.decision)) {
          issue('rescan', { hits: rescan.hits, score: rescan.score })
          if (!dryRun && config.verifyPolicy === 'block') stats.rescanBlocked++
          let quarantineFile = null
          const record = {
            ...check,
            event: 'write-rescan',
            decision: rescan.decision,
            score: rescan.score,
            sha256: verified.actualSha,
            hits: rescan.hits.map((h) => ({ id: h.id, severity: h.severity, title: h.title })),
            fullBytes: verified.size,
          }
          if (!dryRun && config.quarantine && verified.text) {
            quarantineFile = quarantineWrite(
              quarantineDir,
              { ...record, path: info.path },
              verified.text,
            )
            record.quarantineFile = quarantineFile
            if (quarantineFile) {
              stats.quarantined++
              recentByRow.get(info.row).quarantineFile = quarantineFile
            }
          }
          audit?.append(record)
          if (!dryRun) notifier.alert({
            target: info.path,
            decision: rescan.decision,
            score: rescan.score,
            tool: exec.name,
            hits: rescan.hits,
            quarantineFile,
          })
          block(
            `write-guard: ${info.path} 的完整文件出现新的${rescan.decision === 'deny' ? '高危' : '待复核'}内容` +
              `（${rescan.hits.map((h) => h.id).join(',') || '路径/字节检查'}，风险分 ${rescan.score}）。` +
              '文件已经落盘且未自动删除或回滚，请停止后续执行并人工核对。',
          )
        } else {
          const changed = rescan && rescan.score !== info.row.score
          activity.finish(info.row, rescan ? 'ok' : 'skipped',
            changed ? { score: rescan.score, hits: rescan.hits } : {})
          if (dryRun || info.patch) audit?.append({ ...check, status: info.row.outcome, size: verified.size })
        }
      } catch (error) {
        issue('scan-error')
        const message = error instanceof Error ? error.message : String(error)
        ctx.logger?.warn?.(`write-guard: post-write rescan failed for ${info.path}: ${message}`)
        audit?.append({
          ...check,
          status: 'unverified',
          reason: `post-write rescan failed: ${message}`,
        })
        block(`write-guard: ${info.path} 的写后全文扫描失败（${message}）。文件已落盘，请人工核对。`)
      }
    }

    return blocked ?? decision
  }

  // ---------------------------------------------------------------------
  // Tools
  // ---------------------------------------------------------------------
  ctx.tools.register(
    defineTool({
      name: 'write_guard_scan',
      description:
        'Scan a piece of text (or a file path string) with the write-guard engine without writing anything. Returns the verdict (allow/ask/deny), a 0-100 risk score, matched rule ids with severities, entropy findings, and whether the content was truncated. Use it before writing an unfamiliar script, or to explain why a write was blocked.',
      parameters: {
        type: 'object',
        properties: {
          text: { type: 'string', description: 'Content to inspect.' },
          path: {
            type: 'string',
            description: 'Optional target path; its extension participates in the verdict (.ps1/.exe etc.).',
          },
        },
        required: ['text'],
      },
      output: {
        schema: {
          type: 'object',
          additionalProperties: true,
          properties: {
            decision: { type: 'string', enum: ['allow', 'ask', 'deny'] },
            score: { type: 'number' },
            hits: {
              type: 'array',
              items: {
                type: 'object',
                additionalProperties: true,
                properties: {
                  id: { type: 'string' },
                  category: { type: 'string' },
                  severity: { type: 'number' },
                  title: { type: 'string' },
                },
              },
            },
            entropy: { type: 'array', items: { type: 'object', additionalProperties: true } },
            truncated: { type: 'boolean' },
            bytes: { type: 'integer' },
            reason: { type: 'string' },
          },
        },
        render: (value) => [{ type: 'text', text: formatScan(value) }],
      },
      timeoutMs: 10_000,
      isConcurrencySafe: () => true,
      async execute(args, exec) {
        const text = String(args?.text ?? '')
        const path = typeof args?.path === 'string' && args.path ? args.path : 'scan.txt'
        // Project rules are discovered from the session cwd, not from whatever
        // directory the host process happens to run in.
        const cwd = exec?.agent?.session?.header?.cwd ?? process.cwd()
        const result = scanToolCall(
          { name: 'write', args: { file_path: path, content: text }, cwd },
          config,
          effectiveRules(cwd),
        )
        if (!result) {
          return {
            decision: 'allow',
            score: 0,
            hits: [],
            entropy: [],
            truncated: false,
            bytes: Buffer.byteLength(text),
            reason: '被 ignorePaths 排除',
          }
        }
        return {
          decision: result.decision,
          score: result.score,
          hits: result.hits,
          entropy: result.entropy,
          truncated: result.truncated,
          bytes: result.bytes,
          reason: result.reason || '未命中规则',
        }
      },
    }),
  )

  ctx.tools.register(
    defineTool({
      name: 'write_guard_status',
      description:
        'Report write-guard settings, process counters and recent decisions for this session. Use recordId to look up one number from the activity panel. Read-only.',
      parameters: { type: 'object', properties: {
        recordId: { type: 'integer', minimum: 1, description: 'Optional activity number from this plugin instance.' },
      } },
      output: {
        schema: {
          type: 'object',
          additionalProperties: true,
          properties: {
            mode: { type: 'string' },
            stats: { type: 'object', additionalProperties: true },
            rules: { type: 'object', additionalProperties: true },
            integrity: { type: 'object', additionalProperties: true },
            recent: { type: 'array', items: { type: 'object', additionalProperties: true } },
            auditFile: { type: 'string' },
            quarantineDir: { type: 'string' },
          },
        },
        render: (value) => [{ type: 'text', text: formatStatus(value) }],
      },
      timeoutMs: 5_000,
      isConcurrencySafe: () => true,
      async execute(args, exec) {
        const cwd = exec?.agent?.session?.header?.cwd ?? process.cwd()
        return {
          mode: config.mode,
          blockThreshold: config.blockThreshold,
          askThreshold: config.askThreshold,
          scriptPolicy: config.scriptPolicy,
          docPolicy: config.docPolicy,
          shellGuard: config.shellGuard,
          verifyWrites: config.verifyWrites,
          pendingRestart: pendingRestart(),
          maxVerifyBytes: config.maxVerifyBytes,
          stats: { ...stats },
          activityCounts: activity.counts(),
          snapshots: refreshConsent(),
          rules: rulesStatus(cwd),
          integrity,
          recent: recent.list(exec, args?.recordId),
          ...(args?.recordId !== undefined && { requestedId: args.recordId }),
          auditFile: config.audit ? config.auditFile || defaultAuditFile() : '',
          auditHealth: audit?.status() ?? null,
          quarantineDir: config.quarantine ? quarantineDir : '',
        }
      },
    }),
  )

  ctx.tools.register(
    defineTool({
      name: 'write_guard_config',
      description:
        'Read or change write-guard switches. With no arguments list settings and available switches. Use set or clear to change overrides in <DSH_HOME>/write-guard/config.json. Nested groups merge per key. config shows the saved policy and effective shows the running policy. Changes listed in pendingRestart require a restart.',
      parameters: {
        type: 'object',
        properties: {
          set: {
            type: 'object',
            additionalProperties: true,
            description:
              'Switches to change, e.g. {"shellChecks":{"extract":false}} or {"mode":"dry-run"}. Nested objects are merged key by key.',
          },
          clear: {
            type: 'array',
            items: { type: 'string' },
            description: 'Switch names to restore from the profile or its defaults, e.g. ["shellChecks"].',
          },
        },
      },
      output: {
        schema: { type: 'object', additionalProperties: true },
        render: (value) => [{ type: 'text', text: renderConfig(value) }],
      },
      timeoutMs: 5_000,
      isConcurrencySafe: () => false,
      async execute(args) {
        const set = args?.set && typeof args.set === 'object' && !Array.isArray(args.set) ? args.set : null
        const clear = Array.isArray(args?.clear) ? args.clear.map(String) : []
        if ((set && Object.hasOwn(set, 'snapshots')) || clear.includes('snapshots')) {
          return { ok: false, error: 'Snapshot consent is managed in Web settings or the profile.' }
        }
        if (!set && clear.length === 0) {
          return { ok: true, ...settingsSnapshot(), available: availableSwitches() }
        }
        try {
          return await saveRuntimeConfig(set ?? {}, clear)
        } catch (error) {
          return { ok: false, error: error instanceof Error ? error.message : String(error) }
        }
      },
    }),
  )

  ctx.tools.register(
    defineTool({
      name: 'write_guard_reload',
      description:
        'Re-read the project rules file (`write-guard.rules.json`) and report how many rules are active. Use after editing the rules file.',
      parameters: { type: 'object', properties: {} },
      output: {
        schema: {
          type: 'object',
          additionalProperties: true,
          properties: {
            ok: { type: 'boolean' },
            file: { type: 'string' },
            builtin: { type: 'integer' },
            total: { type: 'integer' },
            error: { type: 'string' },
          },
        },
        render: (value) => [
          {
            type: 'text',
            text: value.ok
              ? `write-guard: ${value.total} 条规则生效（内置 ${value.builtin}，文件 ${value.file}）`
              : `write-guard: 规则加载失败：${value.error}`,
          },
        ],
      },
      timeoutMs: 5_000,
      isConcurrencySafe: () => true,
      async execute(args, exec) {
        const cwd = exec?.agent?.session?.header?.cwd ?? process.cwd()
        // Refresh cached misses and changes in which ancestor owns the nearest rules.
        const file = discoverRulesFile(cwd, true) ?? ''
        try {
          const rules = rulesForFile(file, true)
          return {
            ok: true,
            file,
            builtin: builtinRules.length,
            total: rules.length,
          }
        } catch (error) {
          return {
            ok: false,
            file,
            builtin: builtinRules.length,
            total: ruleCache.get(file)?.rules.length ?? builtinRules.length,
            error: error instanceof Error ? error.message : String(error),
          }
        }
      },
    }),
  )

  ctx.tools.register(
    defineTool({
      name: 'write_guard_verify_chain',
      description:
        'Verify the internal hash links of one audit segment and return its head. Detects edited or deleted records in the middle; it cannot prove tail completeness without an externally protected head.',
      parameters: {
        type: 'object',
        properties: {
          file: { type: 'string', description: 'Audit file to verify; defaults to the configured path.' },
        },
      },
      output: {
        schema: {
          type: 'object',
          additionalProperties: true,
          properties: {
            ok: { type: 'boolean' },
            records: { type: 'integer' },
            brokenAt: { type: 'integer' },
            reason: { type: 'string' },
            file: { type: 'string' },
          },
        },
        render: (value) => [
          {
            type: 'text',
            text: value.ok
              ? `write-guard: 审计链完整，${value.records} 条记录（${value.file}）`
              : Number.isInteger(value.brokenAt)
                ? 'write-guard: 审计链断裂 @ 第 ' + (value.brokenAt + 1) + ' 条：' + value.reason
                : 'write-guard: 无法读取审计记录。' + value.reason,
          },
        ],
      },
      timeoutMs: 10_000,
      isConcurrencySafe: () => true,
      async execute(args) {
        const file =
          typeof args?.file === 'string' && args.file
            ? args.file
            : config.auditFile || defaultAuditFile()
        if (audit && resolve(file) === resolve(config.auditFile || defaultAuditFile())) await audit.flush()
        return { ...verifyChain(file), file }
      },
    }),
  )

  // ---------------------------------------------------------------------
  // Settings panel route
  //
  // The client half registers a `settings.section` that reads and writes this
  // endpoint. Rides the same `webServer` the web app exposes; a profile without
  // one (Electron over file:// + IPC) simply has no panel and the switches stay
  // reachable through the `write_guard_config` tool.
  // ---------------------------------------------------------------------
  function mountSettings(ctx) {
    const webServer = ctx.get?.('webServer') ?? ctx.webServer
    if (typeof webServer?.register !== 'function') return
    // Every failure mode must reject: resolving to '' would be parsed as an
    // empty patch and answered with 200, and `req.destroy()` alone can leave
    // the promise pending forever.
    const readBody = (req) =>
      new Promise((resolve, reject) => {
        const chunks = []
        let size = 0
        let settled = false
        const fail = (statusCode, message) => {
          if (settled) return
          settled = true
          reject(Object.assign(new Error(message), { statusCode }))
        }
        req.on('data', (chunk) => {
          if (settled) return
          size += chunk.length
          if (size > 64 * 1024) {
            fail(413, 'payload too large')
            return
          }
          chunks.push(chunk)
        })
        req.on('end', () => {
          if (settled) return
          settled = true
          resolve(Buffer.concat(chunks).toString('utf8'))
        })
        req.on('error', (error) => {
          if (settled) return
          settled = true
          reject(error)
        })
        req.on('close', () => {
          if (!req.readableEnded) fail(400, 'request aborted')
        })
      })
    const sendJson = (res, code, payload) => {
      res.statusCode = code
      res.setHeader('content-type', 'application/json; charset=utf-8')
      res.setHeader('cache-control', 'no-store')
      res.end(JSON.stringify(payload))
    }
    // Every custom route must pass the browser-trust fence, otherwise any open
    // page could rewrite the guard's switches. A missing or throwing fence is
    // a rejection, not a pass: this route writes security policy.
    const rejected = (req, res) => {
      let conn
      try {
        conn = typeof ctx.get === 'function' ? ctx.get('connection') : undefined
        if (!conn) conn = ctx.connection
      } catch {
        conn = undefined
      }
      if (!conn || typeof conn.requestRejection !== 'function') {
        sendJson(res, 503, { ok: false, error: 'trust fence unavailable' })
        return true
      }
      try {
        const code = conn.requestRejection(req)
        if (code === undefined || code === null || code === false) return false
        res.statusCode = typeof code === 'number' ? code : 403
        res.end()
        return true
      } catch (error) {
        ctx.logger?.warn?.(
          `write-guard: trust fence failed: ${error instanceof Error ? error.message : String(error)}`,
        )
        sendJson(res, 503, { ok: false, error: 'trust fence unavailable' })
        return true
      }
    }
    try {
      webServer.register({
        kind: 'exact',
        path: '/dsh-write-guard/config',
        handler: async (req, res) => {
          if (rejected(req, res)) return
          const method = (req.method || 'GET').toUpperCase()
          if (method === 'GET') {
            sendJson(res, 200, {
              ok: true,
              ...settingsSnapshot(),
              activity: activity.snapshot(audit?.status()),
              available: availableSwitches(),
              defaults: publicConfig(normalizeConfig({})),
              // The logical path only: the panel has no use for the host's
              // directory layout, and the browser should not learn it.
              file: join('<DSH_HOME>', 'write-guard', 'config.json'),
            })
            return
          }
          if (method !== 'POST') {
            sendJson(res, 405, { ok: false, error: 'method not allowed' })
            return
          }
          let payload
          try {
            const text = await readBody(req)
            payload = text ? JSON.parse(text) : {}
          } catch (error) {
            const code = error?.statusCode ?? 400
            sendJson(res, code, { ok: false, error: code === 413 ? 'payload too large' : 'invalid json' })
            return
          }
          try {
            // A malformed body is an error, not an empty patch: answering 200
            // for `{"set":[...]}` tells the caller the change was applied.
            const bad = (message) => {
              throw Object.assign(new Error(message), { statusCode: 400 })
            }
            if (!payload || typeof payload !== 'object' || Array.isArray(payload)) bad('body must be an object')
            if (Object.hasOwn(payload, 'recovery')) {
              if (Object.keys(payload).length !== 1) bad('separate recovery from settings changes')
              if (!snapshots || !refreshConsent() || config.mode !== 'enforce' || !config.verifyWrites) {
                sendJson(res, 409, { ok: false, error: '当前没有可用的恢复记录，请从原项目使用本地恢复命令。' })
                return
              }
              try {
                sendJson(res, 200, { ok: true, recovery: snapshots.web(payload.recovery) })
              } catch {
                sendJson(res, 409, { ok: false, error: '恢复未能确认。文件或预览可能已变化，快照可能失效，或副本已存在。请检查副本目录并重新预览。' })
              }
              return
            }
            if ('set' in payload && (!payload.set || typeof payload.set !== 'object' || Array.isArray(payload.set))) {
              bad('set must be an object')
            }
            if ('clear' in payload && !Array.isArray(payload.clear)) bad('clear must be an array')
            const set = payload.set ?? {}
            const clear = Array.isArray(payload.clear) ? payload.clear.map(String) : []
            if (Object.keys(set).length === 0 && clear.length === 0) {
              // Nothing to change: report the live config without rewriting the
              // file, so an accidental empty POST leaves no trace.
              sendJson(res, 200, {
                ok: true,
                ...settingsSnapshot(),
                file: join('<DSH_HOME>', 'write-guard', 'config.json'),
                defaults: publicConfig(normalizeConfig({})),
                noop: true,
              })
              return
            }
            const result = await saveRuntimeConfig(set, clear)
            sendJson(res, 200, {
              ...result,
              // Same logical form as GET: the response should not reveal the
              // host's directory layout either.
              file: join('<DSH_HOME>', 'write-guard', 'config.json'),
              defaults: publicConfig(normalizeConfig({})),
            })
          } catch (error) {
            // A rejected patch carries its own 400; anything else is a real fault.
            const code = error?.statusCode ?? 500
            if (code >= 500) ctx.logger?.warn?.(`write-guard: config save failed: ${error instanceof Error ? error.message : String(error)}`)
            sendJson(res, code, {
              ok: false,
              error: code >= 500 ? 'failed to save config' : error instanceof Error ? error.message : String(error),
            })
          }
        },
      })
    } catch (error) {
      ctx.logger?.warn?.(`write-guard: settings route not registered: ${error instanceof Error ? error.message : String(error)}`)
    }
  }

  // Bind the route to the lifetime of both Web services. Direct mounts
  // (including older adapters) may expose only the basic context API.
  if (typeof ctx.inject === 'function') ctx.inject(['webServer', 'connection'], mountSettings)
  else mountSettings(ctx)
  const flush = () => {
    snapshots?.reset()
    snapshots = undefined
    verifier.pending.clear()
    return audit?.close()
  }
  if (typeof ctx.effect === 'function') ctx.effect(() => flush)
  else ctx.on('dispose', flush)
}

function formatScan(value) {
  const lines = [
    `write-guard: ${value.decision.toUpperCase()} (风险分 ${value.score})`,
    value.reason ? `原因: ${value.reason}` : '',
    value.hits.length ? '命中:' : '命中: 无',
    ...value.hits.map((h) => `  - [${h.severity}] ${h.title} (${h.id})`),
    value.entropy?.length
      ? `高熵段: ${value.entropy.map((e) => `${e.length}字符/熵${e.entropy}`).join(', ')}`
      : '',
    value.truncated ? '注意: 内容被截断，仅扫描了前缀' : '',
  ]
  return lines.filter(Boolean).join('\n')
}

function formatStatus(value) {
  const s = value.stats
  const lines = [
    `write-guard mode=${value.mode} block>=${value.blockThreshold} ask>=${value.askThreshold}`,
    `写前目标 ${s.scanned}（含试运行） | 放行 ${s.allowed} | 建议复核 ${s.asked} | 建议拒绝 ${s.denied} | 隔离 ${s.quarantined}`,
    `shell 写入 ${s.shellWrites} | 尝试校验 ${s.verified} | 哈希不符 ${s.tampered} | 二次扫描拦截 ${s.rescanBlocked}`,
    `规则: 内置 ${value.rules.builtin} | 文件 ${value.rules.file} | 自定义 ${value.rules.customLoaded}`,
    `自校验: ${value.integrity.status}${value.integrity.changed?.length ? ` (changed=${value.integrity.changed.join(',')})` : ''}`,
    value.auditFile ? `审计: ${value.auditFile}` : '审计: 关闭',
    value.quarantineDir ? `隔离区: ${value.quarantineDir}` : '隔离区: 关闭',
  ]
  for (const [mode, data] of Object.entries(value.activityCounts ?? {})) {
    if (data.targets || data.requests) lines.push(`${mode} · 目标 ${data.targets} | 建议复核 ${data.ask} | 向宿主请求审批 ${data.requests} 次 | 校验通过 ${data.checked} | 写后异常 ${data.issues}`)
  }
  if (value.pendingRestart?.length) lines.push(`重启后生效：${value.pendingRestart.join('、')}`)
  if (value.snapshots) lines.push('写前快照已启用，仅在执行模式且启用写后校验时记录。')
  if (value.auditHealth?.failed) {
    const { failed, lastSuccess, lastError } = value.auditHealth
    lines.push(`审计写入失败 ${failed} 次，最近成功时间 ${lastSuccess ?? '暂无'}，当前状态 ${lastError ?? '已恢复'}`)
  }
  if (value.rules.error) lines.push(`规则加载异常：${value.rules.error}`)
  if (value.requestedId && !value.recent.length) lines.push('原会话中未找到此记录。编号随重启重置，仅保留最近 50 个目标。')
  if (value.recent.length) {
    lines.push('最近决策:')
    for (const item of value.recent.slice(0, 10)) {
      const score = item.afterScore === undefined ? item.score : item.score + ' → ' + item.afterScore
      const snapshot = item.snapshot ? ' | 快照 ' + (item.snapshotKey || item.snapshot) : ''
      lines.push(`  #${item.id} ${item.at} ${item.mode} ${item.decision} ${item.target} (${score}) ${item.outcome} ${item.hits.join(',')}${snapshot}`)
    }
  }
  return lines.join('\n')
}
