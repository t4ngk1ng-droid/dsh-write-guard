import { isAbsolute, join, relative, sep } from 'node:path'
import { inspectTarget } from './recovery-io.js'
import { createSnapshotStore } from './snapshot-store.js'
import { createRecovery, snapshotDirectory } from './recovery.js'

const MAX_PENDING_BYTES = 16 * 1024 * 1024
const MAX_PENDING_FILES = 50
const SECRET = /^(?:\.|id_(?:rsa|dsa|ed25519|ecdsa)(?:\.|$)|credentials(?:\.|$)|secrets?(?:\.|$))|\.(?:pem|p12|pfx|key|kdbx|jks|keystore)$/i

function candidate(info, home) {
  const { path, cwd, absPath } = info
  if (!isAbsolute(cwd) || /^(?:\\\\|\/\/)/.test(path) || path.split(/[\\/]/).includes('..')) return
  const target = relative(cwd, absPath)
  const parts = target.split(sep)
  const local = relative(join(home, 'write-guard'), absPath)
  if (!target || isAbsolute(target) || parts.some(p => SECRET.test(p) || p === 'node_modules') ||
      (!isAbsolute(local) && local !== '..' && !local.startsWith('..' + sep))) return
  return target
}

/** Only the verification queue ever holds an in-flight original in memory.
 * Disk retention starts at post-execute, once we know this call was dispatched.
 */
export function createSnapshots(home, audit) {
  const store = createSnapshotStore(snapshotDirectory(home))
  const recovery = createRecovery(home, { store })
  const saved = new Map()

  function capture(infos, pending) {
    let count = 0, bytes = 0
    for (const items of pending.values()) {
      for (const item of items) if (item.original) {
        count++
        bytes += item.original.data.length
      }
    }
    for (const info of infos) {
      const row = info.row
      try {
        const target = candidate(info, home)
        if (!target || info.patch?.from) { row.snapshot = 'excluded'; continue }
        if (count >= MAX_PENDING_FILES || bytes >= MAX_PENDING_BYTES) { row.snapshot = 'limit'; continue }
        const point = inspectTarget(info.cwd, target, Math.min(1024 * 1024, MAX_PENDING_BYTES - bytes))
        if (!point.version) { row.snapshot = 'absent'; continue }
        info.original = { ...point, path: target }
        bytes += point.data.length
        count++
        row.snapshot = 'pending'
      } catch {
        row.snapshot = 'unavailable'
      }
    }
  }

  function finish(infos, enabled, failed = false) {
    let storageBusy = false
    for (const info of infos) {
      const { original, row, tool, cwd } = info
      if (!original) continue
      delete info.original
      if (!enabled || ['interrupted', 'not-run', 'disabled', 'skipped', 'pending'].includes(row.outcome)) {
        row.snapshot = 'skipped'
        continue
      }
      if (storageBusy) {
        row.snapshot = 'failed'
        continue
      }
      try {
        let after = null
        let observedMissing = false
        try {
          const point = inspectTarget(cwd, original.path, 8 * 1024 * 1024)
          if (point.parent.dev === original.parent.dev && point.parent.ino === original.parent.ino) {
            after = point.version
            observedMissing = after === null
          }
        } catch {
          // Keep the original available. An unknown result never authorizes recreation.
        }
        if (after?.sha256 === original.version.sha256) {
          row.snapshot = 'unchanged'
          continue
        }
        const deletion = observedMissing && !failed && info.patch?.kind === 'delete' && row.outcome === 'deleted' &&
          (!info.outcome || info.outcome === 'completed')
        const outcome = after ? (row.outcome === 'deleted' ? 'unknown' : row.outcome) :
          deletion ? 'deleted' : 'unknown'
        const record = store.put({ cwd, path: original.path, tool, outcome, parent: original.parent,
          before: original.data, after })
        row.snapshot = 'saved'
        row.snapshotKey = record.id.slice(0, 16)
        saved.set(row.id, { id: record.id, key: row.snapshotKey, cwd })
        if (saved.size > 50) saved.delete(saved.keys().next().value)
      } catch (error) {
        // Do not wait on the same unavailable writer lock for every file
        // of a large patch. This must not affect the verification verdict.
        storageBusy = /snapshot store busy/.test(error.message)
        row.snapshot = 'failed'
      }
      audit?.append({ event: 'write-snapshot', activityId: row.id, status: row.snapshot, tool })
    }
  }

  // Web recovery has no path or mode inputs. It can only make a private copy
  // of a snapshot created by this instance. Original-path recreation is local.
  function web(body) {
    const { action, recordId, key, token } = body ?? {}
    const item = saved.get(recordId)
    if (!item || item.key !== key ||
        Object.keys(body).some(k => !['action', 'recordId', 'key', 'token'].includes(k))) {
      throw new Error('invalid snapshot')
    }
    if (action === 'preview' && token === undefined) return recovery.preview(item.id, item.cwd)
    if (action !== 'copy' || typeof token !== 'string') throw new Error('invalid action')
    const copy = recovery.confirm(token, item.id, item.cwd)
    audit?.append({ event: 'write-recovery', activityId: recordId, status: 'copied' })
    return copy
  }

  function reset() {
    saved.clear()
    recovery.clear()
  }

  return { capture, finish, reset, web }
}
