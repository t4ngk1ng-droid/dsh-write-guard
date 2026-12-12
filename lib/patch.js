import { lstatSync } from 'node:fs'
import { resolve } from 'node:path'

// DSH returns a commit report for partial writes. A syntax failure or an
// explicit preflight refusal, unlike a generic filesystem error, has none.
export function patchRefused(result) {
  if (!result?.isError || result.value?.phase === 'commit') return false
  const { info, message } = result.error ?? {}
  if (info?.name === 'PatchToolError' && info.code === 'PATCH_SYNTAX') return true
  return (info?.name === 'FsError' || info?.name === 'PatchToolError') &&
    typeof info.code === 'string' && typeof message === 'string' &&
    message.startsWith('Patch rejected before any change (')
}

/**
 * Project DSH patch text onto write targets without applying hunks or opening
 * files. The host validates syntax, resolves context and performs the edits.
 * Keep operation indices aligned with the host's commit report, including
 * deletions, ignored paths and skipped operations.
 */
export function patchTargets(args) {
  const input = args?.input ?? args?.patch
  if (typeof input !== 'string') return []
  const targets = []
  let current
  for (const raw of input.split(/\r?\n/)) {
    // In an update, a space-prefixed header is a context line.
    const line = current?.kind === 'update' ? raw.trimEnd() : raw.trim()
    if (line === '*** End Patch') break
    const header = /^\*\*\* (Add|Update|Delete) File: (.+)$/.exec(line)
    if (header) {
      current = { index: targets.length, kind: header[1].toLowerCase(), path: header[2], lines: [], added: 0, removed: 0 }
      targets.push(current)
    } else if (current?.kind === 'update' && line.startsWith('*** Move to: ')) {
      current.from = current.path
      current.path = line.slice('*** Move to: '.length)
    } else if (current?.kind === 'update' && raw.startsWith('-')) {
      current.removed++
    } else if (current && (raw.startsWith('+') || (current.kind === 'update' && raw.startsWith(' ')))) {
      if (raw.startsWith('+')) current.added++
      current.lines.push(raw.slice(1))
    }
  }
  return targets.map(({ lines, ...target }) => ({
    ...target,
    content: lines.length ? lines.join('\n') + '\n' : '',
  }))
}

// A case-folded spelling is only a candidate. Even on Windows, different
// directories on the same volume may have different case-sensitivity rules.
// Require two names for one existing regular file, not a link to another file.
export function patchPathKey() {
  const spellings = new Map()
  return (cwd, path) => {
    const absolute = resolve(cwd, path)
    const folded = absolute.toLowerCase()
    const first = spellings.get(folded)
    if (!first) spellings.set(folded, absolute)
    if (!first || first === absolute || /^[\\/]{2}/.test(absolute)) return absolute
    try {
      const left = lstatSync(first, { bigint: true })
      const right = lstatSync(absolute, { bigint: true })
      if (left.isFile() && right.isFile() && left.nlink === 1n && right.nlink === 1n &&
        left.ino > 0n && left.ino === right.ino && left.dev === right.dev) return first
    } catch {
      // Keep independent checks when either name cannot be established.
    }
    return absolute
  }
}

/**
 * Only the last applied change to a path is observable. Do not discard an
 * earlier write when a later edit was explicitly skipped. An unknown outcome
 * can still have changed files, so keep its check.
 */
export function reconcilePatch(infos, result) {
  const report = result?.value
  const outcomes = new Map()
  if (report?.phase === 'commit' && Array.isArray(report.operations)) {
    for (const op of report.operations) {
      if (Number.isSafeInteger(op?.index)) outcomes.set(op.index, outcomes.has(op.index) ? null : op)
    }
  }
  const final = new Map(), keyFor = patchPathKey()
  for (const info of infos) {
    const op = outcomes.get(info.patch.index)
    info.outcome = op?.status
    if (op?.status === 'skipped' || (op?.status === 'failed' && Array.isArray(op.changes) && op.changes.length === 0)) {
      info.skip = 'patch operation ' + op.status
      continue
    }
    // An earlier addition followed by a completed move no longer has
    // bytes at its original path. A skipped or uncertain move cannot
    // discharge the source check.
    const completed = op?.status === 'completed' || (report?.phase !== 'commit' && !result?.isError)
    if (info.patch.from && completed) {
      const source = keyFor(info.cwd, info.patch.from)
      const prior = final.get(source)
      if (prior) prior.skip = 'moved to ' + info.path
      final.delete(source)
    }
    const key = keyFor(info.cwd, info.absPath)
    const previous = final.get(key)
    if (previous && completed) previous.skip = 'superseded by later patch operation'
    if (!previous || completed) final.set(key, info)
  }
}
