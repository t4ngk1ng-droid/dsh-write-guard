/**
 * Recovery always creates a new directory entry. No "force", remove or
 * replace operation exists. A version check alone cannot fence an editor
 * saving between our last observation and publication.
 */
import { randomBytes } from 'node:crypto'
import { join, relative, isAbsolute, resolve, sep } from 'node:path'
import { inspectTarget, publishNew, sameWorkspace } from './recovery-io.js'
import { createSnapshotStore } from './snapshot-store.js'

const TTL = 120_000
const CURRENT_LIMIT = 8 * 1024 * 1024
const sameParent = (a, b) => a.dev === b.dev && a.ino === b.ino
const sameVersion = (a, b) => a === null || b === null ? a === b :
  ['dev', 'ino', 'size', 'mtimeNs', 'ctimeNs', 'sha256'].every(k => a[k] === b[k])
const within = (dir, file) => {
  const path = relative(dir, file)
  return !isAbsolute(path) && path !== '..' && !path.startsWith('..' + sep)
}

export function snapshotDirectory(home) {
  return join(home, 'write-guard', 'snapshots')
}

function changeSummary(before, current) {
  if (current === null) return { kind: 'absent' }
  if (before.equals(current)) return { kind: 'same' }
  // A single changed span with exact common prefix and suffix. This is
  // deliberately not a line diff. No raw text or hashes go to the Web UI.
  let left = 0, right = 0
  const n = Math.min(before.length, current.length)
  while (left < n && before[left] === current[left]) left++
  while (right < n - left && before[before.length - right - 1] === current[current.length - right - 1]) right++
  return { kind: 'changed', offset: left, oldSpan: before.length - left - right, currentSpan: current.length - left - right }
}

export function createRecovery(home, { now = Date.now, store = createSnapshotStore(snapshotDirectory(home)) } = {}) {
  const previews = new Map()
  const outDir = join(home, 'write-guard')

  function lookup(id, cwd) {
    const row = store.get(id)
    if (!sameWorkspace(row.cwd, cwd) || !within(cwd, resolve(cwd, row.path)) ||
        within(outDir, resolve(cwd, row.path))) throw new Error('workspace mismatch')
    return row
  }

  function current(row) {
    const point = inspectTarget(row.cwd, row.path, CURRENT_LIMIT)
    if (!sameParent(point.parent, row.parent)) throw new Error('parent changed')
    return point
  }

  function preview(id, cwd, mode = 'copy') {
    if (mode !== 'copy' && mode !== 'original') throw new Error('invalid recovery mode')
    const row = lookup(id, cwd)
    const point = current(row)
    const deleted = row.after === null && row.outcome === 'deleted' && row.tool === 'apply_patch'
    const state = row.outcome === 'unknown' || (row.after === null && !deleted) ? 'unknown' :
      !sameVersion(row.after, point.version) ? 'conflict' : deleted ? 'deleted' : 'unchanged'
    const original = mode === 'original'
    if (original && state !== 'deleted') throw new Error('only a confirmed deletion can be recreated')
    const folder = original ? cwd : outDir
    const file = original ? row.path : 'recovered-' + row.id.slice(0, 24) + '.bak'
    const output = original ? point : inspectTarget(folder, file)
    if (output.version !== null) throw new Error('destination exists')
    const token = randomBytes(24).toString('hex')
    const at = now()
    for (const [key, pending] of previews) if (at >= pending.expires) previews.delete(key)
    if (previews.size >= 50) previews.delete(previews.keys().next().value)
    const expires = at + TTL
    previews.set(token, { id, cwd, folder, file, version: point.version, parent: output.parent, at, expires })
    return {
      token, expires, mode, state, file,
      beforeSize: row.beforeSize, afterSize: row.after?.size ?? null, currentSize: point.version?.size ?? null,
      change: changeSummary(row.before, point.data),
    }
  }

  function confirm(token, id, cwd) {
    const pending = previews.get(token)
    previews.delete(token) // One attempt, including any conflict or failed publication.
    if (!pending || pending.id !== id || !sameWorkspace(pending.cwd, cwd)) throw new Error('invalid confirmation')
    const { folder, file, parent, version, at, expires } = pending
    const check = () => {
      const time = now()
      if (time < at || time >= expires) throw new Error('expired confirmation')
      const row = lookup(id, cwd)
      if (!sameVersion(current(row).version, version)) throw new Error('changed since preview')
      return row
    }
    const row = check()
    publishNew(folder, file, row.before, parent, check)
    // If an external program altered the new file, report uncertainty.
    // Never undo a completed publish by unlinking a user's file.
    const final = inspectTarget(folder, file)
    if (!sameParent(final.parent, parent) || final.version?.sha256 !== row.beforeSha256) {
      throw new Error('output could not be verified')
    }
    return { file, bytes: row.beforeSize }
  }

  return { preview, confirm, clear: () => previews.clear() }
}
