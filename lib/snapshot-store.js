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

const MAX_FILE = 1024 * 1024
const MAX_HEADER = 32 * 1024
const HASH = /^[a-f0-9]{64}$/
const ENTRY = /^wg-v1-([a-f0-9]{64})\.snapshot$/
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
  return { record: { id, ...record }, before, order: header.order, info }
}

export function createSnapshotStore(root, {
  now = Date.now, maxBytes = 16 * 1024 * 1024, maxEntries = 50, ttlMs = 7 * 86400000, waitMs = 200,
} = {}) {
  check(absoluteLocal(root), 'snapshot root must be an absolute local path')
  root = resolve(root)
  check(root !== parse(root).root, 'snapshot root must be a dedicated directory')
  check(integer(waitMs) && [maxBytes, maxEntries, ttlMs].every(n => integer(n) && n > 0), 'invalid snapshot limits')
  const filename = id => join(root, 'wg-v1-' + id + '.snapshot')
  const lock = join(root, '.wg-snapshot-lock')
  const expired = (record, time) => time - record.createdAt >= ttlMs

  // Only writers take this lock. A foreign or abandoned lock is never stolen.
  function mutate(create, fn) {
    const owner = directory(root, create)
    if (!owner) return 0
    const deadline = performance.now() + waitMs
    const pause = new Int32Array(new SharedArrayBuffer(4))
    for (;;) {
      try {
        mkdirSync(lock, { mode: 0o700 })
        break
      } catch (error) {
        if (error.code !== 'EEXIST') throw error
        const held = stat(lock)
        check(!held || held.isDirectory(), 'unsafe snapshot lock')
        const remaining = deadline - performance.now()
        check(remaining > 0, 'snapshot store busy or interrupted')
        Atomics.wait(pause, 0, 0, Math.min(8, remaining))
        check(same(owner, directory(root, false)), 'snapshot directory changed')
      }
    }
    const token = stat(lock)
    function guard() {
      check(same(owner, directory(root, false)) && token?.isDirectory() && same(token, stat(lock)), 'snapshot lock changed')
    }
    try {
      guard()
      return fn(guard)
    } finally {
      guard()
      rmdirSync(lock)
    }
  }

  function entries() {
    const rows = []
    for (const name of readdirSync(root)) {
      const match = ENTRY.exec(name)
      if (!match) continue
      try {
        const { record, order, info } = readEntry(filename(match[1]), match[1])
        rows.push({ record, order, info })
      } catch (error) {
        // A corrupt, linked or incomplete object is never a deletion candidate.
        // An actual I/O failure cannot be treated as free space.
        if (error.code && error.code !== 'ENOENT') throw error
      }
    }
    return rows.sort((a, b) => b.record.createdAt - a.record.createdAt || b.order - a.order)
  }

  function trim(rows, time, guard, reserved) {
    let count = reserved ? 1 : 0
    let total = reserved?.beforeSize ?? 0
    let removed = 0
    for (const { record, info } of rows) {
      count++
      total += record.beforeSize
      if (!expired(record, time) && count <= maxEntries && total <= maxBytes) continue
      guard()
      const file = filename(record.id)
      check(unchanged(info, stat(file)), 'snapshot changed during pruning')
      unlinkSync(file)
      removed++
    }
    return removed
  }

  function put(input) {
    check(Buffer.isBuffer(input?.before), 'snapshot requires a Buffer')
    check(input.before.length <= Math.min(MAX_FILE, maxBytes), 'snapshot exceeds byte limit')
    const before = Buffer.from(input.before)
    const record = metadata({ ...input, createdAt: now(), beforeSize: before.length, beforeSha256: sha(before) })
    return mutate(true, guard => {
      const rows = entries()
      const order = rows.reduce((max, row) => Math.max(max, row.order), 0) + 1
      const header = Buffer.from(JSON.stringify({ version: 1, nonce: randomBytes(16).toString('hex'), order, ...record }))
      check(header.length <= MAX_HEADER && integer(order), 'snapshot header too large')
      const id = sha(header)
      const file = filename(id)
      guard()
      const fd = openSync(file, 'wx', 0o600)
      let identity
      try {
        try {
          identity = fstatSync(fd, { bigint: true })
          writeFileSync(fd, Buffer.concat([header, Buffer.from('\n'), before]))
          fsyncSync(fd)
        } finally {
          closeSync(fd)
        }
        trim(rows, record.createdAt, guard, record)
      } catch (error) {
        guard()
        if (same(identity, stat(file))) unlinkSync(file)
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
    check(!expired(record, now()), 'snapshot expired')
    return { ...record, before: Buffer.from(before) }
  }

  function list() {
    const owner = directory(root, false)
    if (!owner) return []
    const time = now()
    const rows = entries().filter(({ record }) => !expired(record, time)).map(({ record }) => record)
    check(same(owner, directory(root, false)), 'snapshot directory changed')
    return rows
  }

  function prune() {
    return mutate(false, guard => trim(entries(), now(), guard))
  }

  return { put, get, list, prune }
}
