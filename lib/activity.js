/**
 * Small, process-local activity ledger. A preflight can cover many targets,
 * but this plugin can ask the host at most once per tool invocation.
 * Browser data is projected from an allowlist, never from audit rows.
 */
import { RULES, SCRIPT_EXTENSIONS } from './patterns.js'
import { extname } from './scanner.js'

const titles = new Map(RULES.map(rule => [rule.id, rule.title]))
const problems = new Set(['tampered', 'missing', 'unverified', 'oversize', 'rescan', 'scan-error', 'untracked'])

function reasons(record) {
  const result = []
  if (record.event === 'write-scan-error') return ['写前扫描失败']
  if (record.dynamic) result.push('目标位置不确定')
  if (record.truncated) result.push('内容超过扫描上限')
  if (record.binary || record.magic) result.push('二进制内容或文件头')
  if (record.decision !== 'allow' && SCRIPT_EXTENSIONS.has(extname(record.target))) result.push('脚本文件类型')
  for (const hit of record.hits ?? []) {
    result.push(titles.get(hit.id) ?? (hit.id === 'high-entropy-blob' ? '高熵文本' : '项目规则'))
  }
  if (record.event === 'shell-write' && record.decision === 'ask') result.push('无法预先确定写入内容')
  if (!result.length && record.decision !== 'allow') result.push('文件类型或评分策略')
  return [...new Set(result)].slice(0, 3)
}

function summary() {
  return { targets: 0, allow: 0, ask: 0, deny: 0, requests: 0, blockedCalls: 0, checked: 0, issues: 0, skipped: 0 }
}

/** Deliberately omit body text, shell arguments, paths and custom identifiers. */
export function createActivity(limit = 50) {
  const started = new Date().toISOString()
  const rows = []
  const counts = { enforce: summary(), 'dry-run': summary() }
  let sequence = 0
  function start(record, args) {
    const mode = record.dryRun ? 'dry-run' : 'enforce'
    const totals = counts[mode]
    totals.targets++
    totals[record.decision]++
    const row = {
      id: ++sequence, at: new Date().toISOString(), mode, tool: record.tool,
      decision: record.decision, score: record.score, reasons: reasons(record), outcome: 'pending',
    }
    if (record.patch) {
      row.change = record.patch.from ? 'move' : record.patch.kind
      // The host resolves context. Only count explicit +/- lines in the proposal.
      if (record.patch.kind !== 'delete') {
        row.added = record.patch.added
        row.removed = record.patch.removed
      }
    } else if (record.tool === 'edit' || (record.tool === 'str_replace_editor' && args?.command === 'str_replace')) {
      row.change = args?.replace_all ? 'replace-all' : 'edit'
      const before = record.tool === 'edit' ? args?.old_string : args.old_str
      if (typeof before === 'string') row.before = Buffer.byteLength(before)
    }
    if (Number.isFinite(record.bytes) && !record.patch && !record.source.startsWith('shell:')) row.bytes = record.bytes
    rows.unshift(row)
    if (rows.length > limit) rows.length = limit
    return row
  }

  function finish(row, outcome, { blocked = false, reviewOnly = false, hits, score } = {}) {
    if (!row || row.outcome !== 'pending') return
    row.outcome = outcome
    row.issue = problems.has(outcome)
    row.blocked = blocked
    row.reviewOnly = reviewOnly
    if (hits) {
      row.afterReasons = reasons({ hits, decision: 'allow' })
      row.afterScore = score
    }
    const totals = counts[row.mode]
    if (row.issue) totals.issues++
    else if (outcome === 'ok' || outcome === 'deleted') totals.checked++
    else totals.skipped++
  }

  function call(mode, verdict) {
    if (mode !== 'enforce') return
    if (verdict === 'ask') counts.enforce.requests++
    if (verdict === 'deny') counts.enforce.blockedCalls++
  }

  function snapshot(audit) {
    return structuredClone({
      started, limit, counts, rows,
      audit: audit ? { failed: audit.failed, activeError: !!audit.lastError, lastSuccess: audit.lastSuccess } : null,
    })
  }
  return { start, finish, call, snapshot, counts: () => structuredClone(counts) }
}

/** Localized display copy for a single DSH approval, separate from the audit reason. */
export function approvalSummary(rows) {
  const prompts = rows.filter(row => row.decision === 'ask')
  if (!prompts.length) return undefined
  const top = prompts.reduce((a, b) => b.score > a.score ? b : a)
  const reasons = [...new Set(prompts.flatMap(row => row.reasons))].slice(0, 3)
  const target = rows.length !== 1 ? '' : top.added !== undefined ? ' · +' + top.added + ' −' + top.removed :
    top.bytes !== undefined ? ' · ' + (top.before === undefined ? '' : top.before + ' → ') + top.bytes + ' B' : ''
  return {
    zh: '写入防护 · ' + rows.length + ' 个目标，' + prompts.length + ' 个需复核' + target +
      '。' + reasons.join('、') + '。请核对本次工具调用中的目标和改动。',
    en: 'Write Guard · Review ' + prompts.length + ' of ' + rows.length + ' targets' + target +
      '. Check the paths and changes in this tool call before approving.',
  }
}
