import { isAbsolute, join, relative, resolve, sep } from 'node:path'
import { patchPathKey } from './patch.js'
import { inspectTarget, normalizedWorkspace } from './recovery-io.js'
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

// An absent leaf alone does not prove that this patch removed it. DSH
// reports both a display path and the actual file changed by the provider.
export function confirmDeletions(infos, result) {
  const report = result?.value
  if (result?.isError || report?.phase !== 'commit' || report.cancelled || !Array.isArray(report.operations)) return
  const operations = new Map()
  for (const op of report.operations) {
    if (op && Number.isInteger(op.index)) operations.set(op.index, operations.has(op.index) ? null : op)
  }
  for (const info of infos) {
    if (info.skip || info.patch?.kind !== 'delete' || typeof info.cwd !== 'string') continue
    const op = operations.get(info.patch.index)
    if (op?.kind !== 'delete' || op.status !== 'completed' || !Array.isArray(op.changes) || op.changes.length !== 1) continue
    const change = op.changes[0]
    if (change?.after !== null || !(change.before === null || typeof change.before === 'string')) continue
    const matches = path => {
      if (typeof path !== 'string' || !path || path.split(/[\\/]/).includes('..')) return false
      const actual = resolve(info.cwd, path), expected = resolve(info.absPath)
      return actual === expected || (process.platform === 'win32' && /^[A-Za-z]:/.test(actual) &&
        actual[0].toUpperCase() === expected[0].toUpperCase() && actual.slice(1) === expected.slice(1))
    }
    if (matches(change.path) && (op.path === undefined || matches(op.path))) {
      info.confirmedDeletion = true
    }
  }
}

export function createSnapshots(home, audit, canCommit) {
  const store = createSnapshotStore(snapshotDirectory(home))
  const recovery = createRecovery(home, { store })
  const saved = new Map()

  // Keep ownership independent of the verifier queue. A post-hook consumes
  // its verification entries before awaiting downstream hooks. Captures stay
  // revocable and count towards both limits until finish or reset.
  const active = new Map()
  function capture(infos) {
    const targets = new Map(), keyFor = patchPathKey()
    let bytes = 0
    for (const item of active.values()) bytes += item.data.length
    for (const info of infos) {
      const row = info.row
      try {
        const target = candidate(info, home)
        if (!target || info.patch?.from) { row.snapshot = 'excluded'; continue }
        const key = keyFor(info.cwd, info.absPath)
        const prior = targets.get(key)
        if (prior) {
          prior.steps.push(info)
          row.snapshot = 'pending'
          continue
        }
        if (active.size >= MAX_PENDING_FILES || bytes >= MAX_PENDING_BYTES) { row.snapshot = 'limit'; continue }
        const point = inspectTarget(info.cwd, target, Math.min(1024 * 1024, MAX_PENDING_BYTES - bytes))
        if (!point.version) { row.snapshot = 'absent'; continue }
        const original = { ...point, path: target, steps: [info] }
        targets.set(key, original)
        active.set(info, original)
        bytes += point.data.length
        row.snapshot = 'pending'
      } catch {
        row.snapshot = 'unavailable'
      }
    }
  }

  function finish(infos, enabled, failed = false) {
    let storageBusy = false
    for (const owner of infos) {
      const original = active.get(owner)
      if (!original) continue
      active.delete(owner)
      for (const step of original.steps) step.row.snapshot = 'skipped'
      if (!enabled) continue
      const info = original.steps.findLast(step => !step.skip)
      if (!info) continue
      const { row, tool } = info
      const uncertain = row.outcome === 'interrupted' || (row.outcome === 'skipped' && failed)
      if (['not-run', 'disabled', 'pending', 'denied'].includes(row.outcome) ||
          (row.outcome === 'skipped' && !failed)) continue
      if (storageBusy) {
        row.snapshot = 'failed'
        continue
      }
      try {
        const cwd = normalizedWorkspace(info.cwd)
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
        if (uncertain && !observedMissing && !after) continue
        const deletion = observedMissing && !failed && info.confirmedDeletion && row.outcome === 'deleted' &&
          resolve(cwd, original.path) === resolve(cwd, info.path)
        const outcome = deletion ? 'deleted' : after && !uncertain && row.outcome !== 'deleted' ? row.outcome : 'unknown'
        const record = store.put({ cwd, path: original.path, tool, outcome, parent: original.parent,
          before: original.data, after }, canCommit)
        if (!record) continue
        row.snapshot = 'saved'
        row.snapshotKey = record.id.slice(0, 16)
        saved.set(row.id, { id: record.id, key: row.snapshotKey, cwd })
        if (saved.size > 50) saved.delete(saved.keys().next().value)
      } catch (error) {
        // Do not wait on the same unavailable writer lock for every file
        // of a large patch. This must not affect the verification verdict.
        storageBusy = error.lockUnavailable === true || /snapshot store busy/.test(error.message)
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
    for (const item of active.values()) {
      for (const step of item.steps) step.row.snapshot = 'skipped'
    }
    active.clear()
    recovery.clear()
  }

  return { capture, finish, reset, web }
}
