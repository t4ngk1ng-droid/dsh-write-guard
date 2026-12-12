import { createHash, randomUUID } from 'node:crypto'
import {
  closeSync, constants, fstatSync, fsyncSync, linkSync, lstatSync, openSync,
  readdirSync, readSync, realpathSync, unlinkSync, writeSync,
} from 'node:fs'
import { isAbsolute, join, parse, resolve, sep } from 'node:path'
import { types } from 'node:util'

const win = process.platform === 'win32'
const big = { bigint: true }
const hash = bytes => createHash('sha256').update(bytes).digest('hex')

function requireSafe(ok) {
  if (!ok) throw new Error('Unsafe recovery target')
}

function identity(stat) {
  requireSafe(typeof stat.dev === 'bigint' && stat.ino > 0n)
  return { dev: String(stat.dev), ino: String(stat.ino) }
}

function same(a, b) {
  return a.dev === b.dev && a.ino === b.ino
}

function regular(stat) {
  requireSafe(stat.isFile() && stat.nlink === 1n && stat.ino > 0n &&
    typeof stat.mtimeNs === 'bigint' && typeof stat.ctimeNs === 'bigint')
  return stat
}

function unchanged(a, b) {
  requireSafe(same(a, regular(b)) && a.size === b.size &&
    a.mtimeNs === b.mtimeNs && a.ctimeNs === b.ctimeNs)
}

function literal(name) {
  return name && !/[<>:"|?*\x00-\x1f\\/]/.test(name) && !/[. ]$/.test(name) &&
    Buffer.from(name).toString() === name &&
    !/^(?:con|prn|aux|nul|conin\$|conout\$|(?:com|lpt)[0-9¹²³]) *(?:\.|$)/i.test(name)
}

function workspace(cwd) {
  requireSafe(typeof cwd === 'string' && isAbsolute(cwd) && !/^[\\/]{2}/.test(cwd))
  if (win) {
    requireSafe(/^[A-Za-z]:[\\/]/.test(cwd))
    cwd = cwd[0].toUpperCase() + cwd.slice(1).replaceAll('/', '\\')
  }
  const root = parse(cwd).root
  if (cwd !== root && cwd.endsWith(sep)) cwd = cwd.slice(0, -1)
  const parts = cwd === root ? [] : cwd.slice(root.length).split(sep)
  requireSafe(resolve(cwd) === cwd && parts.every(literal))
  const chain = [root]
  for (const name of parts) chain.push(join(chain.at(-1), name))
  return { chain, dir: cwd, cwd }
}

function location(cwd, path) {
  const loc = workspace(cwd)
  requireSafe(typeof path === 'string' && (win ? !(path.includes('/') && path.includes('\\')) : !path.includes('\\')))
  const names = path.split(/[\\/]/)
  requireSafe(names.every(literal))
  const leaf = names.pop()
  for (const name of names) loc.chain.push(join(loc.chain.at(-1), name))
  const dir = loc.chain.at(-1)
  return { ...loc, dir, file: join(dir, leaf), leaf }
}

function canonical(path) {
  const actual = realpathSync.native(path)
  requireSafe(win ? actual.toLowerCase() === path.toLowerCase() : actual === path)
}

// Check ancestors as well as the leaf. A directory symlink or junction can
// otherwise redirect an apparently workspace-relative filename.
function parents(loc, previous) {
  const ids = loc.chain.map((path, i) => {
    const stat = lstatSync(path, big)
    requireSafe(stat.isDirectory() && !stat.isSymbolicLink())
    const id = identity(stat)
    if (previous) requireSafe(same(previous[i], id))
    return id
  })
  canonical(loc.dir)
  return ids
}

// Old snapshots may use a trailing separator, Windows slash variants or
// different casing. Text alone cannot establish identity on Windows volumes
// that support case-sensitive directories. Reject links on either route.
export function sameWorkspace(recorded, requested) {
  try {
    const a = workspace(recorded), b = workspace(requested)
    if (win ? a.cwd.toLowerCase() !== b.cwd.toLowerCase() : a.cwd !== b.cwd) return false
    const ids = parents(a)
    if (a.cwd !== b.cwd) parents(b, ids)
    return true
  } catch {
    return false
  }
}

export function normalizedWorkspace(cwd) {
  return workspace(cwd).cwd
}

function lookup(file) {
  try {
    return lstatSync(file, big)
  } catch (error) {
    if (error.code === 'ENOENT') return null
    throw error
  }
}

// Never read more than the snapshotted size plus one byte, even if a writer
// keeps appending. Check the open handle and the name independently.
function readStable(fd, file, before) {
  unchanged(before, fstatSync(fd, big))
  const size = Number(before.size)
  const data = Buffer.alloc(size + 1)
  let offset = 0
  while (offset < data.length) {
    const count = readSync(fd, data, offset, data.length - offset, offset)
    if (!count) break
    offset += count
  }
  requireSafe(offset === size)
  unchanged(before, fstatSync(fd, big))
  unchanged(before, lstatSync(file, big))
  canonical(file)
  return data.subarray(0, size)
}

export function inspectTarget(cwd, path, maxBytes = 1024 * 1024) {
  try {
    requireSafe(Number.isSafeInteger(maxBytes) && maxBytes >= 0)
    const loc = location(cwd, path)
    const ids = parents(loc)
    const parent = ids.at(-1)
    const stat = lookup(loc.file)
    if (!stat) {
      parents(loc, ids)
      requireSafe(!lookup(loc.file))
      return { data: null, version: null, parent }
    }
    regular(stat)
    requireSafe(stat.size >= 0n && stat.size <= BigInt(maxBytes))
    canonical(loc.file)
    const fd = openSync(loc.file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0))
    try {
      const data = readStable(fd, loc.file, stat)
      const version = { sha256: hash(data), size: data.length, ...identity(stat),
        mtimeNs: String(stat.mtimeNs), ctimeNs: String(stat.ctimeNs) }
      parents(loc, ids)
      unchanged(stat, lstatSync(loc.file, big))
      return { data, version, parent }
    } finally {
      closeSync(fd)
    }
  } catch {
    throw new Error('Cannot safely inspect recovery target')
  }
}

function cleanupDirectory(loc, ids, dir) {
  if (dir !== loc.dir) return dir // pinned Linux directory
  try {
    parents(loc, ids)
    return dir
  } catch (error) {
    // On other Unix systems the parent can be renamed while the file is
    // open. Only follow its identity among siblings inside this workspace.
    if (win || dir === loc.cwd) throw error
    const chain = loc.chain.slice(0, -1)
    const base = chain.at(-1)
    parents({ chain, dir: base }, ids)
    for (const entry of readdirSync(base, { withFileTypes: true })) {
      if (!entry.isDirectory() || entry.isSymbolicLink()) continue
      const moved = join(base, entry.name)
      const stat = lookup(moved)
      if (!stat?.isDirectory() || !same(identity(stat), ids.at(-1))) continue
      parents({ chain: [...chain, moved], dir: moved }, ids)
      return moved
    }
    throw error
  }
}

// Keep the staged file open until cleanup. If someone replaces the temporary
// name we must not remove the replacement, even if the new bytes are identical.
function stage(loc, ids, dir, data, beforePublish) {
  const name = '.recovery-' + randomUUID() + '.tmp'
  requireSafe(name !== loc.leaf.toLowerCase())
  const tmp = join(dir, name)
  const fd = openSync(tmp, 'wx+', 0o600)
  try {
    const initial = regular(fstatSync(fd, big))
    parents(loc, ids)
    unchanged(initial, lstatSync(tmp, big))
    for (let offset = 0; offset < data.length;) {
      const count = writeSync(fd, data, offset, data.length - offset, offset)
      requireSafe(count > 0)
      offset += count
    }
    fsyncSync(fd)
    const staged = regular(fstatSync(fd, big))
    requireSafe(staged.size === BigInt(data.length))
    const digest = hash(data)
    if (beforePublish !== undefined) {
      const result = beforePublish()
      requireSafe(result !== false && typeof result?.then !== 'function')
    }
    parents(loc, ids)
    requireSafe(!lookup(loc.file) && hash(readStable(fd, join(loc.dir, name), staged)) === digest)
    parents(loc, ids)
    unchanged(staged, lstatSync(tmp, big))
    // The link operation itself enforces no replacement, even if a file
    // appears after the last existence check. Never remove the target.
    linkSync(tmp, join(dir, loc.leaf))
    parents(loc, ids)
    const linked = lstatSync(loc.file, big)
    requireSafe(same(staged, linked) && linked.isFile() && linked.nlink === 2n)
  } finally {
    try {
      const owned = join(cleanupDirectory(loc, ids, dir), name)
      const entry = lookup(owned)
      if (entry) {
        requireSafe(same(fstatSync(fd, big), entry))
        unlinkSync(owned)
      }
    } finally {
      closeSync(fd)
    }
  }
}

export function publishNew(cwd, path, data, parent, beforePublish) {
  try {
    requireSafe(Buffer.isBuffer(data))
    requireSafe(beforePublish === undefined || (typeof beforePublish === 'function' && !types.isAsyncFunction(beforePublish)))
    const loc = location(cwd, path)
    const ids = parents(loc)
    requireSafe(same(ids.at(-1), parent) && !lookup(loc.file))
    if (process.platform !== 'linux') return stage(loc, ids, loc.dir, data, beforePublish)

    // Linux permits renaming a directory containing an open file. Anchor
    // creation, linking and cleanup to the original directory descriptor.
    // A missing /proc/self/fd fails closed before staging any bytes.
    const fd = openSync(loc.dir, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW)
    try {
      requireSafe(same(ids.at(-1), identity(fstatSync(fd, big))))
      stage(loc, ids, '/proc/self/fd/' + fd, data, beforePublish)
    } finally {
      closeSync(fd)
    }
  } catch {
    throw new Error('Cannot safely publish recovery file')
  }
}
