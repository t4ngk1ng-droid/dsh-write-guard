/**
 * Append-only JSONL audit trail with segments rotated by size or chain mode.
 * Each chained segment starts with an empty `prev`; reopening an
 * active segment resumes from its last hash. A small lock file serializes
 * writers across plugin instances/processes that share the same audit path.
 *
 * The chain detects edits and deletions in the middle of a segment. It is not
 * an external trust anchor: anyone who can rewrite the log can rebuild a whole
 * chain, and a valid prefix alone cannot prove that tail records were not lost.
 */

import { createHash, randomUUID } from 'node:crypto'
import { lstatSync, readFileSync, promises as fs } from 'node:fs'
import { dirname, join } from 'node:path'
import { homedir } from 'node:os'
import { setTimeout as sleep } from 'node:timers/promises'
import { lockWait, transientLockError } from './lock-retry.js'

const LOCK_STALE_MS = 30_000
const LOCK_WAIT_MS = 30_000
const localQueues = new Map()

export function dshHome() {
  return process.env.DSH_HOME || join(homedir(), '.dsh')
}

export function defaultAuditFile() {
  return join(dshHome(), 'write-guard', 'audit.jsonl')
}

export function defaultQuarantineDir() {
  return join(dshHome(), 'write-guard', 'quarantine')
}

function recordHash(prev, payload) {
  return createHash('sha256').update(prev).update('\n').update(payload).digest('hex')
}

async function acquireLock(file, deadline) {
  const lockFile = `${file}.lock`
  const message = `timed out waiting for file lock: ${lockFile}`
  if (performance.now() >= deadline) throw new Error(message)
  const wait = lockWait(deadline - performance.now(), message)
  for (;;) {
    try {
      const handle = await fs.open(lockFile, 'wx', 0o600)
      return { handle, lockFile }
    } catch (error) {
      if (error.code === 'EEXIST') {
        try {
          const stat = await fs.lstat(lockFile)
          // A just-unlinked lock may briefly have nlink=0 on Windows.
          if (!stat.isFile() || stat.nlink > 1) throw new Error(`unsafe file lock: ${lockFile}`)
          // Age cannot establish that an owner is dead. Never steal a lock.
          if (Date.now() - stat.mtimeMs > LOCK_STALE_MS) throw new Error(`file lock appears abandoned: ${lockFile}`)
        } catch (statError) {
          if (transientLockError(statError)) error = statError
          else if (statError.code !== 'ENOENT') throw statError
        }
      }
      await sleep(wait(error))
    }
  }
}

/** Serialize operations on one file, including callers in other processes. */
export async function withLock(file, fn, timeoutMs = LOCK_WAIT_MS) {
  const deadline = performance.now() + timeoutMs
  const previous = localQueues.get(file) ?? Promise.resolve()
  const run = previous.catch(() => {}).then(() => withFileLock(file, fn, deadline))
  localQueues.set(file, run)
  try {
    return await run
  } finally {
    if (localQueues.get(file) === run) localQueues.delete(file)
  }
}

async function withFileLock(file, fn, deadline) {
  const { handle, lockFile } = await acquireLock(file, deadline)
  let owner
  function guard() {
    const current = lstatSync(lockFile, { bigint: true })
    if (!current.isFile() || current.nlink !== 1n || !owner.ino ||
        current.dev !== owner.dev || current.ino !== owner.ino) throw new Error(`file lock changed: ${lockFile}`)
  }
  try {
    owner = await handle.stat({ bigint: true })
    await handle.writeFile(`${process.pid}\n${Date.now()}\n`, 'utf8')
    guard()
    return await fn(guard)
  } finally {
    try {
      await handle.close()
    } finally {
      if (owner) {
        guard()
        await fs.unlink(lockFile)
      }
    }
  }
}

/** Usually one small read. Grow the window for long records, preserving UTF-8 boundaries. */
async function readLastRecord(handle, size) {
  let length = Math.min(size, 8192)
  while (true) {
    const buffer = Buffer.alloc(length)
    const { bytesRead } = await handle.read(buffer, 0, length, size - length)
    if (bytesRead !== length) throw new Error('incomplete audit tail read')
    const text = buffer.toString('utf8').trimEnd()
    const boundary = text.lastIndexOf('\n')
    if (boundary >= 0 || length === size) {
      return { row: JSON.parse(text.slice(boundary + 1)), needsNewline: buffer.at(-1) !== 10 }
    }
    length = Math.min(size, length * 2)
  }
}

/** Inspect the current writer's segment under the lock, including for plain writes. */
async function readSegment(file) {
  let handle
  try {
    handle = await fs.open(file, 'r')
    const stat = await handle.stat()
    if (stat.size === 0) return null
    const { row, needsNewline } = await readLastRecord(handle, stat.size)
    if (!row || typeof row !== 'object' || Array.isArray(row)) throw new Error('invalid audit record')
    if (!Object.hasOwn(row, 'prev') && !Object.hasOwn(row, 'hash')) {
      return { size: stat.size, chained: false, needsNewline }
    }
    // A partial or damaged link is not an intentional switch to plain JSONL.
    const { prev, hash, ...payload } = row
    const validPrev = typeof prev === 'string' && (prev === '' || /^[0-9a-f]{64}$/.test(prev))
    if (!validPrev || hash !== recordHash(prev, JSON.stringify(payload))) {
      throw new Error('last audit record has no valid hash')
    }
    return { size: stat.size, chained: true, hash, needsNewline }
  } catch (error) {
    if (error?.code === 'ENOENT') return null
    throw new Error(`cannot resume audit chain: ${error instanceof Error ? error.message : String(error)}`)
  } finally {
    await handle?.close().catch(() => {})
  }
}

/**
 * @param {{ file?: string, maxBytes?: number, hashChain?: boolean, logger?: {warn?: Function} }} options
 */
export function createAudit(options = {}) {
  const file = options.file ?? defaultAuditFile()
  const requestedMax = Number(options.maxBytes)
  const maxBytes = Number.isFinite(requestedMax) && requestedMax > 0 ? Math.floor(requestedMax) : 5 * 1024 * 1024
  const hashChain = options.hashChain !== false
  const logger = options.logger
  let chain = Promise.resolve()
  let closePromise = null
  let closed = false
  const health = { written: 0, failed: 0, lastSuccess: null, lastError: null }

  async function writeRecord(record) {
    try {
      await fs.mkdir(dirname(file), { recursive: true, mode: 0o700 })
      await withLock(file, async guard => {
        let segment = await readSegment(file)
        if (segment && (segment.size >= maxBytes || segment.chained !== hashChain)) {
          const stamp = new Date().toISOString().replace(/[:.]/g, '-')
          guard()
          await fs.rename(file, `${file}.${stamp}-${randomUUID()}`)
          segment = null
        }
        let row = record
        if (hashChain) {
          const prev = segment?.hash ?? ''
          const hash = recordHash(prev, JSON.stringify(record))
          row = { ...record, prev, hash }
        }
        const separator = segment?.needsNewline ? '\n' : ''
        guard()
        await fs.appendFile(file, separator + JSON.stringify(row) + '\n', { encoding: 'utf8', mode: 0o600 })
      })
      health.written++
      health.lastSuccess = new Date().toISOString()
      health.lastError = null
    } catch (error) {
      health.failed++
      health.lastError = error instanceof Error ? error.message : String(error)
      logger?.warn?.(`write-guard: audit write failed: ${health.lastError}`)
    }
  }

  return {
    status: () => ({ ...health }),
    // Capture the current queue without closing it to subsequent appends.
    flush: () => chain,
    /** @param {Record<string, unknown>} record */
    append(record) {
      if (closed) return
      const row = { ts: new Date().toISOString(), ...record }
      chain = chain.then(() => writeRecord(row))
    },
    close() {
      if (!closePromise) {
        closed = true
        closePromise = chain
      }
      return closePromise
    },
  }
}

/**
 * Verify the internal links of one segment and return its head for comparison
 * with an externally protected head, if the operator maintains one.
 * @param {string} file
 * @returns {{ ok: boolean, records: number, brokenAt?: number, reason?: string, head?: string }}
 */
export function verifyChain(file) {
  let text
  try {
    text = readFileSync(file, 'utf8')
  } catch (error) {
    if (error?.code === 'ENOENT') return { ok: false, records: 0, reason: 'audit file does not exist' }
    return { ok: false, records: 0, reason: String(error) }
  }
  const lines = text.split('\n').filter((line) => line.trim())
  let prev = ''
  for (let i = 0; i < lines.length; i++) {
    let row
    try {
      row = JSON.parse(lines[i])
    } catch {
      return { ok: false, records: lines.length, brokenAt: i, reason: 'unparseable record' }
    }
    if (!row || typeof row !== 'object' || Array.isArray(row)) {
      return { ok: false, records: lines.length, brokenAt: i, reason: 'invalid audit record' }
    }
    if (typeof row.prev !== 'string' || typeof row.hash !== 'string') {
      return { ok: false, records: lines.length, brokenAt: i, reason: 'record has no hash link' }
    }
    if (row.prev !== prev) {
      return { ok: false, records: lines.length, brokenAt: i, reason: 'prev does not match previous hash' }
    }
    const { prev: _prev, hash: _hash, ...payload } = row
    if (recordHash(prev, JSON.stringify(payload)) !== row.hash) {
      return { ok: false, records: lines.length, brokenAt: i, reason: 'record hash mismatch' }
    }
    prev = row.hash
  }
  return { ok: true, records: lines.length, head: prev }
}
