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

/**
 * Only the last applied change to a path is observable. Do not discard an
 * earlier write when a later edit was explicitly skipped. An unknown outcome
 * can still have changed files, so keep its check.
 */
export function reconcilePatch(infos, result) {
  const report = result?.value
  const outcomes = new Map()
  if (report?.phase === 'commit' && Array.isArray(report.operations)) {
    for (const op of report.operations) outcomes.set(op.index, op)
  }
  const final = new Map()
  for (const info of infos) {
    const op = outcomes.get(info.patch.index)
    info.outcome = op?.status
    if (op?.status === 'skipped' || (op?.status === 'failed' && op.changes?.length === 0)) {
      info.skip = 'patch operation ' + op.status
      continue
    }
    // An earlier addition followed by a completed move no longer has
    // bytes at its original path. A skipped or uncertain move cannot
    // discharge the source check.
    if (info.patch.from && (op?.status === 'completed' || (!op && !result?.isError))) {
      const source = resolve(info.cwd, info.patch.from)
      const prior = final.get(source)
      if (prior) prior.skip = 'moved to ' + info.path
      final.delete(source)
    }
    const previous = final.get(info.absPath)
    if (previous) previous.skip = 'superseded by later patch operation'
    final.set(info.absPath, info)
  }
}
