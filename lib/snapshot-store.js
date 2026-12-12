/**
 * Private, flat storage for opt-in write snapshots. No workspace path is ever
 * opened here. The id binds the header (including a nonce and the preimage
 * digest) to its filename. This detects corruption, not a malicious owner.
 */
import { createHash, randomBytes } from 'node:crypto'
import {
  closeSync, constants, fstatSync, fsyncSync, lstatSync, mkdirSync, openSync,
  readdirSync, readSync, rmdirSync, unlinkSync, writeFileSync,
} from 'node:fs'
import { isAbsolute, join, parse, resolve, sep, win32 } from 'node:path'
import { lockWait, transientLockError } from './lock-retry.js'

const MAX_FILE = 1024 * 1024
const MAX_HEADER = 32 * 1024
const MAX_ROLLBACK = 18 * 1024 * 1024 // default store plus headers
const pause = new Int32Array(new SharedArrayBuffer(4))
const HASH = /^[a-f0-9]{64}$/
const ENTRY = /^wg-v1-([a-f0-9]{64})\.snapshot$/
const WAITER = /^\.wg-wait-\d{24}-[a-f0-9]{16}$/
const sha = bytes => createHash('sha256').update(bytes).digest('hex')
const stat = path => lstatSync(path, { bigint: true, throwIfNoEntry: false })
const same = (a, b) => a && b && a.ino > 0n && a.dev === b.dev && a.ino === b.ino
const unchanged = (a, b) => same(a, b) && b.isFile() && b.nlink === 1n &&
  a.ctimeNs === b.ctimeNs && a.mtimeNs === b.mtimeNs && a.size === b.size
const integer = n => Number.isSafeInteger(n) && n >= 0
const decimal = n => typeof n === 'string' ? /^\d+$/.test(n) : Number.isInteger(n) && n >= 0
const text = value => typeof value === 'string' && value.length > 0 && !value.includes('\0')

function check(ok, message = 'invalid snapshot metadata') {
  if (!ok) throw new Error(message)
}

// An exclusive mkdir may succeed before the new name can be inspected.
// Retry just lstat; creating the same lock again would self-deadlock.
function lockStat(file) {
  const wait = lockWait(100, 'snapshot lock unavailable')
  for (;;) {
    try {
      return stat(file)
    } catch (error) {
      if (!transientLockError(error)) throw error
      Atomics.wait(pause, 0, 0, wait(error))
    }
  }
}

function privateEntry(info) {
  if (typeof process.getuid === 'function') {
    check(info.uid === BigInt(process.getuid()) && !(info.mode & 0o077n), 'snapshot permissions must be private')
  }
}

function absoluteLocal(path) {
  return text(path) && isAbsolute(path) && !/^[\\/]{2}/.test(path) &&
    (process.platform !== 'win32' || /^[a-z]:[\\/]/i.test(path)) &&
    !path.split(/[\\/]/).some(name => name === '..' || name === '.')
}

function metadata({ createdAt, cwd, path, parent, tool, outcome, beforeSha256, beforeSize, after }) {
  check(integer(createdAt) && absoluteLocal(cwd) && text(path) && !win32.isAbsolute(path))
  check(!path.includes(':') && !path.split(/[\\/]/).some(part => !part || part === '.' || part === '..'))
  check(text(tool) && text(outcome) && text(beforeSha256) && HASH.test(beforeSha256))
  check(integer(beforeSize) && beforeSize <= MAX_FILE)
  check(parent && decimal(parent.dev) && decimal(parent.ino))
  if (after !== null) {
    check(after && text(after.sha256) && HASH.test(after.sha256) && decimal(after.size))
    check(['dev', 'ino', 'mtimeNs', 'ctimeNs'].every(key => decimal(after[key])))
    after = { sha256: after.sha256, size: after.size, dev: after.dev, ino: after.ino,
      mtimeNs: after.mtimeNs, ctimeNs: after.ctimeNs }
  }
  return { createdAt, cwd, path, parent: { dev: parent.dev, ino: parent.ino },
    tool, outcome, beforeSha256, beforeSize, after }
}

// Reject directory links component by component, including ancestors of a
// missing store. mkdir({recursive:true}) would silently traverse them.
function directory(root, create) {
  let current = parse(root).root
  let info
  for (const component of root.slice(current.length).split(sep)) {
    current = join(current, component)
    info = stat(current)
    if (!info && create) {
      try {
        mkdirSync(current, { mode: 0o700 })
      } catch (error) {
        if (error.code !== 'EEXIST') throw error
      }
      info = stat(current)
    }
    if (!info && !create) return null
    check(info?.isDirectory() && !info.isSymbolicLink(), 'unsafe snapshot directory')
  }
  privateEntry(info)
  return info
}

function readEntry(file, id) {
  const info = stat(file)
  check(info, 'snapshot not found')
  check(info.isFile() && info.nlink === 1n && info.size <= BigInt(MAX_FILE + MAX_HEADER + 1), 'unsafe snapshot entry')
  privateEntry(info)
  const fd = openSync(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0))
  let bytes
  try {
    check(unchanged(info, fstatSync(fd, { bigint: true })), 'snapshot entry changed')
    bytes = Buffer.alloc(Number(info.size))
    let offset = 0
    while (offset < bytes.length) {
      const count = readSync(fd, bytes, offset, bytes.length - offset, offset)
      check(count > 0, 'short snapshot read')
      offset += count
    }
    check(unchanged(info, fstatSync(fd, { bigint: true })) && unchanged(info, stat(file)), 'snapshot entry changed')
  } finally {
    closeSync(fd)
  }
  const split = bytes.indexOf(10)
  check(split > 0 && split <= MAX_HEADER && sha(bytes.subarray(0, split)) === id, 'snapshot id mismatch')
  const header = JSON.parse(bytes.toString('utf8', 0, split))
  check(header.version === 1 && integer(header.order) && /^[a-f0-9]{32}$/.test(header.nonce))
  const record = metadata(header)
  const before = bytes.subarray(split + 1)
  check(record.beforeSize === before.length && sha(before) === record.beforeSha256, 'snapshot content mismatch')
  return { record: { id, ...record }, before, order: header.order, info, bytes }
}

export function createSnapshotStore(root, {
  now = Date.now, maxBytes = 16 * 1024 * 1024, maxEntries = 50, ttlMs = 7 * 86400000, waitMs = 1000,
} = {}) {
  check(absoluteLocal(root), 'snapshot root must be an absolute local path')
  root = resolve(root)
  check(root !== parse(root).root, 'snapshot root must be a dedicated directory')
  check(integer(waitMs) && [maxBytes, maxEntries, ttlMs].every(n => integer(n) && n > 0), 'invalid snapshot limits')
  const filename = id => join(root, 'wg-v1-' + id + '.snapshot')
  const lock = join(root, '.wg-snapshot-lock')
  // Readers never change the disk. Remember expiry within this instance so a
  // clock correction cannot revive an already rejected, unpruned preimage.
  const stale = new Set()
  function expired(record, time) {
    if (time - record.createdAt >= ttlMs) stale.add(record.id)
    return stale.has(record.id)
  }

  // Without turn taking a fast writer can reacquire during every other
  // process's sleep. These advisory tickets are created only on contention.
  // The exclusive mkdir remains the sole authority, even if a ticket is lost.
  function acquire(owner, ticket) {
    const wait = lockWait(waitMs, 'snapshot store busy or interrupted')
    const name = '.wg-wait-' + process.hrtime.bigint().toString().padStart(24, '0') + '-' + randomBytes(8).toString('hex')
    let freeSince
    for (;;) {
      const names = readdirSync(root)
      const busy = names.includes('.wg-snapshot-lock')
      // A crashed waiter's ticket must not monopolize a free lock. Leave
      // other tickets untouched, and stop deferring to them after a grace.
      freeSince = busy ? undefined : freeSince ?? performance.now()
      const defer = !busy && performance.now() - freeSince < Math.min(75, waitMs / 4) &&
        names.some(other => WAITER.test(other) && other < name)
      let reason = { code: 'EEXIST' }
      try {
        if (busy) {
          const held = stat(lock)
          check(!held || held.isDirectory(), 'unsafe snapshot lock')
        } else if (!defer) {
          if (ticket.info) check(same(owner, directory(root, false)), 'snapshot directory changed')
          mkdirSync(lock, { mode: 0o700 })
          return
        }
      } catch (error) {
        if (error.code !== 'EEXIST' && !transientLockError(error)) throw error
        reason = error
      }
      const delay = wait(reason)
      if (!ticket.info) {
        ticket.path = join(root, name)
        mkdirSync(ticket.path, { mode: 0o700 })
        ticket.info = lockStat(ticket.path)
        check(ticket.info?.isDirectory(), 'snapshot ticket changed')
      }
      Atomics.wait(pause, 0, 0, delay)
    }
  }

  // Only writers take this lock. A foreign or abandoned lock is never stolen.
  function mutate(create, fn) {
    const owner = directory(root, create)
    if (!owner) return 0
    const ticket = {}
    try {
      try {
        acquire(owner, ticket)
      } catch (error) {
        error.lockUnavailable = true
        throw error
      }
      const token = lockStat(lock)
      function guard() {
        check(same(owner, directory(root, false)) && token?.isDirectory() && same(token, lockStat(lock)), 'snapshot lock changed')
      }
      try {
        guard()
        return fn(guard)
      } finally {
        guard()
        rmdirSync(lock)
      }
    } finally {
      if (ticket.info) {
        check(same(owner, directory(root, false)) && same(ticket.info, lockStat(ticket.path)), 'snapshot ticket changed')
        rmdirSync(ticket.path)
      }
    }
  }

  // Cache only verified metadata (never contents) for quota planning. Always
  // verify the bytes on reads and before deleting a cached candidate.
  let cache = new Map()
  function entries(planning = false) {
    const rows = []
    const next = new Map()
    for (const name of readdirSync(root)) {
      const match = ENTRY.exec(name)
      if (!match) continue
      try {
        const id = match[1]
        const file = filename(id)
        const prior = planning && cache.get(id)
        let row
        if (prior && unchanged(prior.info, stat(file))) {
          row = { ...prior, cached: true }
        } else {
          const { record, order, info } = readEntry(file, id)
          row = { record, order, info }
        }
        if (planning && next.size < maxEntries) next.set(id, row)
        rows.push(row)
      } catch (error) {
        // A corrupt, linked or incomplete object is never a deletion candidate.
        // An actual I/O failure cannot be treated as free space.
        if (error.code && error.code !== 'ENOENT') throw error
      }
    }
    if (planning) cache = next
    return rows.sort((a, b) => b.order - a.order)
  }

  function trim(rows, time, guard, reserved, rollback) {
    let count = reserved ? 1 : 0
    let total = reserved?.beforeSize ?? 0
    const remove = rows.filter(({ record }) => {
      if (expired(record, time)) return true
      total += record.beforeSize
      return ++count > maxEntries || total > maxBytes
    }).reverse()
    // Delete oldest first. A failed put must be able to restore any earlier
    // deletions, including their original header, nonce and insertion order.
    if (rollback) {
      const retained = remove.slice(0, -1).reduce((total, row) => total + Number(row.info.size), 0)
      check(retained <= MAX_ROLLBACK, 'snapshot rollback limit exceeded; prune separately')
    }
    for (const [i, { record, info, cached }] of remove.entries()) {
      guard()
      const file = filename(record.id)
      const backup = rollback && i + 1 < remove.length
      const bytes = (cached || backup) && readEntry(file, record.id).bytes
      check(unchanged(info, stat(file)), 'snapshot changed during pruning')
      unlinkSync(file)
      if (backup) rollback.push({ file, bytes })
    }
    for (const { record } of remove) {
      stale.delete(record.id)
      cache.delete(record.id)
    }
    return remove.length
  }

  function write(file, bytes, guard) {
    guard()
    const fd = openSync(file, 'wx', 0o600)
    let identity
    try {
      try {
        identity = fstatSync(fd, { bigint: true })
        writeFileSync(fd, bytes)
        fsyncSync(fd)
      } finally {
        closeSync(fd)
      }
      return identity
    } catch (error) {
      guard()
      if (same(identity, stat(file))) unlinkSync(file)
      throw error
    }
  }

  function put(input, canCommit) {
    check(Buffer.isBuffer(input?.before), 'snapshot requires a Buffer')
    check(input.before.length <= Math.min(MAX_FILE, maxBytes), 'snapshot exceeds byte limit')
    const before = Buffer.from(input.before)
    const record = metadata({ ...input, createdAt: now(), beforeSize: before.length, beforeSha256: sha(before) })
    return mutate(true, guard => {
      const rows = entries(true)
      const order = rows.reduce((max, row) => Math.max(max, row.order), 0) + 1
      const header = Buffer.from(JSON.stringify({ version: 1, nonce: randomBytes(16).toString('hex'), order, ...record }))
      check(header.length <= MAX_HEADER && integer(order), 'snapshot header too large')
      const id = sha(header)
      const file = filename(id)
      // A peer can revoke consent while this process is waiting for the
      // writer lock. Check just before publication, before any quota eviction.
      if (canCommit && !canCommit()) return null
      const identity = write(file, Buffer.concat([header, Buffer.from('\n'), before]), guard)
      const rollback = []
      try {
        trim(rows, record.createdAt, guard, record, rollback)
      } catch (error) {
        const errors = [error]
        for (const old of rollback) {
          try {
            write(old.file, old.bytes, guard)
          } catch (restoreError) {
            errors.push(restoreError)
          }
        }
        // Preserve the new copy if another I/O failure prevents restoring
        // every old one. Never overwrite a colliding file during rollback.
        if (errors.length === 1) {
          try {
            guard()
            check(same(identity, stat(file)), 'snapshot changed during rollback')
            unlinkSync(file)
          } catch (cleanupError) {
            errors.push(cleanupError)
          }
        }
        if (errors.length > 1) throw new AggregateError(errors, 'snapshot cleanup and rollback failed; inspect snapshot store')
        throw error
      }
      return { id, ...record }
    })
  }

  function get(id) {
    check(typeof id === 'string' && HASH.test(id), 'invalid snapshot id')
    const owner = directory(root, false)
    check(owner, 'snapshot not found')
    const { record, before } = readEntry(filename(id), id)
    check(same(owner, directory(root, false)), 'snapshot directory changed')
    const time = now()
    check(!expired(record, time), 'snapshot expired')
    check(record.createdAt <= time, 'snapshot is in the future; check the system clock')
    return { ...record, before: Buffer.from(before) }
  }

  function list() {
    const owner = directory(root, false)
    if (!owner) return []
    const time = now()
    const rows = entries().filter(({ record }) => record.createdAt <= time && !expired(record, time)).map(({ record }) => record)
    check(same(owner, directory(root, false)), 'snapshot directory changed')
    return rows
  }

  function prune() {
    return mutate(false, guard => trim(entries(true), now(), guard))
  }

  return { put, get, list, prune }
}
