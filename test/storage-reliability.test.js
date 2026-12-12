import { test } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createAudit, verifyChain, withLock } from '../lib/audit.js'
import { updateOverrides } from '../lib/runtime-file.js'
import { createSnapshotStore } from '../lib/snapshot-store.js'

function fixture(t, options) {
  const cwd = fs.realpathSync.native(fs.mkdtempSync(join(tmpdir(), 'wg-storage-')))
  t.after(() => fs.rmSync(cwd, { recursive: true, force: true }))
  const root = join(cwd, 'snapshots')
  const store = createSnapshotStore(root, options)
  const put = (path, size = 2) => store.put({
    cwd, path, parent: { dev: '1', ino: '2' }, tool: 'write', outcome: 'unknown',
    before: Buffer.alloc(size, path), after: null,
  })
  return { root, store, put, file: join(cwd, 'audit.jsonl') }
}

test('a cancelled commit is checked under the writer lock before inserting or evicting', t => {
  const { root, store, put } = fixture(t, { maxEntries: 1 })
  const old = put('first')
  const stopped = store.put({
    cwd: old.cwd, path: 'second', tool: 'write', outcome: 'unknown',
    parent: { dev: '1', ino: '2' }, before: Buffer.from('x'), after: null,
  }, () => {
    assert(fs.existsSync(join(root, '.wg-snapshot-lock')))
    return false
  })
  assert.equal(stopped, null)
  assert.deepEqual(store.list().map(r => r.id), [old.id])
})

function intercept(method, handler, run) {
  const original = fs[method]
  fs[method] = (...args) => handler(original, ...args)
  syncBuiltinESMExports()
  try {
    return run()
  } finally {
    fs[method] = original
    syncBuiltinESMExports()
  }
}

test('a failed second eviction restores prior bytes and ids, then a later put succeeds', t => {
  const { root, store, put } = fixture(t, { maxBytes: 6 })
  const originals = [put('A'), put('B'), put('C')]
  const removed = []
  intercept('unlinkSync', (unlink, file) => {
    removed.push(file)
    if (removed.length === 2) throw Object.assign(new Error('simulated busy file'), { code: 'EBUSY' })
    return unlink(file)
  }, () => assert.throws(() => put('D', 4), { code: 'EBUSY' }))
  assert.equal(removed[0], join(root, 'wg-v1-' + originals[0].id + '.snapshot'))
  assert.deepEqual(store.list(), [...originals].reverse())
  for (const row of originals) assert.deepEqual(store.get(row.id).before, Buffer.alloc(2, row.path))
  const last = put('D', 4)
  assert.deepEqual(store.list(), [last, originals[2]])
})

test('rollback never overwrites a replacement and keeps the new copy when restoration fails', t => {
  const { root, store, put } = fixture(t, { maxBytes: 6 })
  const first = put('A')
  const file = join(root, 'wg-v1-' + first.id + '.snapshot')
  const second = put('B')
  const third = put('C')
  let calls = 0
  intercept('unlinkSync', (unlink, current) => {
    if (++calls === 2) {
      fs.writeFileSync(file, 'replacement', { flag: 'wx' })
      throw Object.assign(new Error('simulated busy file'), { code: 'EBUSY' })
    }
    return unlink(current)
  }, () => assert.throws(() => put('D', 4), error => {
    assert.ok(error instanceof AggregateError)
    assert.deepEqual(error.errors.map(e => e.code), ['EBUSY', 'EEXIST'])
    return true
  }))
  assert.equal(fs.readFileSync(file, 'utf8'), 'replacement')
  const [last, ...older] = store.list()
  assert.deepEqual(older, [third, second])
  assert.deepEqual(store.get(last.id).before, Buffer.from('DDDD'))
})

test('a clock correction cannot revive observed expiry or expose a future snapshot', t => {
  let time = 100
  const { store, put } = fixture(t, { now: () => time, ttlMs: 10 })
  const row = put('A')
  time = 99
  assert.throws(() => store.get(row.id), /future/)
  assert.deepEqual(store.list(), [])
  assert.equal(store.prune(), 0)
  time = 110
  assert.throws(() => store.get(row.id), /expired/)
  time = 105
  assert.deepEqual(store.list(), [])
  assert.throws(() => store.get(row.id), /expired/)
  assert.equal(store.prune(), 1)
})

test('quota evicts in commit order across clock rollback and restart', t => {
  let time = 100
  const { root, put } = fixture(t, { now: () => time, maxEntries: 2 })
  put('A')
  time = 90
  const second = put('B')
  const third = put('C')
  assert.deepEqual(createSnapshotStore(root, { now: () => 110 }).list(), [third, second])
})

test('a leftover queue ticket neither blocks the store nor gets removed by another process', t => {
  const { root, put, store } = fixture(t)
  const first = put('A')
  const ticket = join(root, '.wg-wait-' + '0'.repeat(24) + '-' + 'a'.repeat(16))
  fs.mkdirSync(ticket)
  const last = put('B')
  assert.deepEqual(store.list(), [last, first])
  assert.deepEqual(fs.readdirSync(ticket), [])
})

test('quota planning does not let an expired newer insertion evict older valid entries', t => {
  let time = 100
  const { store, put } = fixture(t, { now: () => time, ttlMs: 10, maxEntries: 2 })
  const first = put('A')
  time = 95
  put('B')
  time = 106
  const last = put('C')
  assert.deepEqual(store.list(), [last, first])
})

test('audit flush includes queued records, stays open and reports malformed rows', async t => {
  const { file } = fixture(t)
  const audit = createAudit({ file })
  for (let i = 0; i < 5; i++) audit.append({ i })
  await audit.flush()
  assert.equal(verifyChain(file).records, 5)
  audit.append({ i: 5 })
  await audit.close()
  assert.equal(verifyChain(file).records, 6)
  for (const text of ['null', 'false', '[]', '1']) {
    fs.writeFileSync(file, text)
    assert.deepEqual(verifyChain(file), { ok: false, records: 1, brokenAt: 0, reason: 'invalid audit record' })
  }
})

test('a stale or replaced file lock is never removed by another writer', async t => {
  const { file } = fixture(t)
  const lock = file + '.lock'
  fs.writeFileSync(lock, 'other owner')
  const past = new Date(Date.now() - 60000)
  fs.utimesSync(lock, past, past)
  await assert.rejects(withLock(file, () => assert.fail('stolen lock')), /abandoned/)
  assert.equal(fs.readFileSync(lock, 'utf8'), 'other owner')
  fs.unlinkSync(lock)
  await assert.rejects(updateOverrides(file, () => {
    fs.renameSync(lock, lock + '.prior')
    fs.writeFileSync(lock, 'replacement')
    return { overrides: { mode: 'off' } }
  }), /lock changed/)
  assert.equal(fs.readFileSync(lock, 'utf8'), 'replacement')
  assert.equal(fs.existsSync(file), false)
})

test('a protected operation that fails is never retried', async t => {
  const { file } = fixture(t)
  let calls = 0
  await assert.rejects(withLock(file, () => {
    calls++
    throw Object.assign(new Error('after lock'), { code: 'EPERM' })
  }), /after lock/)
  assert.equal(calls, 1)
  assert.equal(fs.existsSync(file + '.lock'), false)
})

test('short Windows lock errors are retried but persistent permissions failures surface',
  { skip: process.platform !== 'win32' }, async t => {
    const { root, put, store, file } = fixture(t, { waitMs: 500 })
    const denied = () => Object.assign(new Error('permission denied'), { code: 'EPERM' })
    let attempts = 0
    const lock = join(root, '.wg-snapshot-lock')
    intercept('mkdirSync', (mkdir, path, opts) => {
      if (path === lock && ++attempts === 1) throw denied()
      return mkdir(path, opts)
    }, () => put('A'))
    assert.equal(attempts, 2)
    let blocked = false
    intercept('lstatSync', (stat, path, opts) => {
      if (!blocked && path === lock) {
        blocked = true
        throw denied()
      }
      return stat(path, opts)
    }, () => store.prune())
    assert.equal(blocked, true)
    intercept('mkdirSync', (mkdir, path, opts) => {
      if (path === lock) throw denied()
      return mkdir(path, opts)
    }, () => assert.throws(() => put('B'), { code: 'EPERM', lockUnavailable: true }))
    assert.equal(store.list().length, 1)
    assert.equal(fs.readdirSync(root).length, 1)
    const open = fs.promises.open
    attempts = 0
    fs.promises.open = async (path, ...args) => {
      if (path === file + '.lock' && ++attempts === 1) throw denied()
      return open(path, ...args)
    }
    try {
      const audit = createAudit({ file })
      audit.append({ i: 0 })
      await audit.close()
      assert.equal(audit.status().failed, 0)
      assert.equal(attempts, 2)
      assert.equal(verifyChain(file).records, 1)
    } finally {
      fs.promises.open = open
    }
  })
