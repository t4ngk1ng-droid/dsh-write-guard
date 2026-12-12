import { test } from 'node:test'
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  existsSync, linkSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync,
  renameSync, rmSync, symlinkSync, writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { promisify } from 'node:util'
import { createSnapshotStore } from '../lib/snapshot-store.js'

const hash = bytes => createHash('sha256').update(bytes).digest('hex')
const version = { dev: '10', ino: '20', size: 5, mtimeNs: '50000000000000001', ctimeNs: '32', sha256: hash('after') }
const day = 86400000

function fixture(t, options = {}) {
  const dir = realpathSync.native(mkdtempSync(join(tmpdir(), 'wg-private-store-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const root = join(dir, 'state', 'snapshots')
  const cwd = join(dir, 'workspace')
  mkdirSync(cwd)
  const input = { cwd, path: join('notes', '本周.txt'), parent: { dev: '1', ino: '2' },
    tool: 'edit', outcome: 'ok', before: Buffer.from([0, 10, 13, 255, 32]), after: { ...version } }
  const store = createSnapshotStore(root, options)
  const file = id => join(root, readdirSync(root).find(name => name.includes(id)))
  return { dir, root, cwd, input, store, file }
}

test('a read or prune never creates storage, and a restart retains exact bytes and parent identity', t => {
  const { store, root, file, input, cwd } = fixture(t, { now: () => 123 })
  assert.deepEqual(store.list(), [])
  assert.equal(store.prune(), 0)
  assert.throws(() => store.get('f'.repeat(64)), /not found/)
  assert.equal(existsSync(root), false)
  const original = Buffer.from(input.before)
  const saved = store.put(input)
  assert.match(saved.id, /^[a-f0-9]{64}$/)
  assert.equal(saved.createdAt, 123)
  assert.equal(saved.beforeSha256, hash(original))
  assert.equal(saved.beforeSize, original.length)
  assert.ok(!('before' in saved))
  input.before.fill(9)
  input.after.size = 19
  input.parent.ino = '9'
  assert.deepEqual(saved.parent, { dev: '1', ino: '2' })
  assert.deepEqual(saved.after, version)
  const reopened = createSnapshotStore(root, { now: () => 124 })
  assert.deepEqual(reopened.list(), [saved])
  assert.deepEqual(reopened.get(saved.id), { ...saved, before: original })
  assert.deepEqual(readdirSync(cwd), [])
  if (process.platform !== 'win32') {
    assert.equal(lstatSync(root).mode & 0o777, 0o700)
    assert.equal(lstatSync(file(saved.id)).mode & 0o777, 0o600)
  }
})

test('equal timestamps, repeated snapshots and zero-byte preimages keep distinct ids in insertion order', t => {
  const { store, input } = fixture(t, { now: () => 10, maxEntries: 2 })
  const save = () => store.put({ ...input, before: Buffer.alloc(0), after: null, outcome: 'deleted' })
  const first = save(), second = save(), third = save()
  assert.notEqual(first.id, second.id)
  assert.deepEqual(store.list(), [third, second])
  assert.throws(() => store.get(first.id))
  assert.deepEqual(store.get(second.id), { ...second, before: Buffer.alloc(0) })
})

test('quota counts original bytes only and rejects oversize input without evicting a good record', t => {
  const { store, input } = fixture(t, { maxBytes: 8 })
  const put = n => store.put({ ...input, before: Buffer.alloc(n) })
  const first = put(5), second = put(3)
  assert.throws(() => put(9), /limit/)
  assert.deepEqual(store.list(), [second, first])
  const third = put(1)
  assert.deepEqual(store.list(), [third, second])
  assert.throws(() => store.get(first.id))
})

test('the individual limit is 1 MiB even when the store has room', t => {
  const { store, input } = fixture(t)
  const size = 1024 * 1024
  const saved = store.put({ ...input, before: Buffer.alloc(size) })
  assert.throws(() => store.put({ ...input, before: Buffer.alloc(size + 1) }), /limit/)
  assert.equal(store.get(saved.id).before.length, size)
})

test('default TTL hides stale entries and prune removes only expired records', t => {
  let clock = 100
  const { store, input, root } = fixture(t, { now: () => clock })
  const first = store.put(input)
  clock++
  const second = store.put(input)
  clock = 100 + day * 7
  assert.deepEqual(store.list(), [second])
  assert.throws(() => store.get(first.id), /expired/)
  assert.equal(store.prune(), 1)
  assert.equal(store.prune(), 0)
  assert.equal(readdirSync(root).length, 1)
})

test('a smaller policy can explicitly prune old entries after restart', t => {
  const { store, input, root } = fixture(t)
  store.put(input)
  store.put(input)
  const latest = store.put(input)
  assert.equal(createSnapshotStore(root, { maxEntries: 1 }).prune(), 2)
  assert.deepEqual(store.list(), [latest])
})

test('reject invalid metadata, ids and roots without opening any workspace paths', t => {
  const { store, input, root } = fixture(t)
  for (const path of ['../a', 'a/../b', '..\\other', 'a//b', '/tmp/a', 'C:\\outside.txt', '', '.']) {
    assert.throws(() => store.put({ ...input, path }))
  }
  for (const override of [{ parent: null }, { after: {} }, { after: { ...version, sha256: 'wrong' } },
    { tool: '' }, { outcome: null }, { before: 'text' }, { cwd: 'relative' }]) {
    assert.throws(() => store.put({ ...input, ...override }))
  }
  for (const id of ['../anything', 'x', 'f'.repeat(65), null]) assert.throws(() => store.get(id))
  for (const path of ['relative', '//remote/share/store', '\\\\remote\\share\\store', '\\\\?\\C:\\store']) {
    assert.throws(() => createSnapshotStore(path))
  }
  assert.equal(existsSync(root), false)
})

for (const change of ['header', 'body', 'truncate', 'different record']) {
  test('a damaged snapshot is neither returned nor automatically removed: ' + change, t => {
    let clock = 0
    const { store, input, root, file } = fixture(t, { now: () => clock, ttlMs: 1 })
    const first = store.put(input)
    const path = file(first.id)
    const original = readFileSync(path)
    if (change === 'header') original[original.indexOf(Buffer.from('"edit"')) + 1] ^= 1
    if (change === 'body') original[original.length - 1] ^= 1
    if (change === 'different record') {
      const other = store.put(input)
      writeFileSync(path, readFileSync(file(other.id)))
    } else {
      writeFileSync(path, change === 'truncate' ? original.subarray(0, 20) : original)
    }
    const sentinel = join(root, 'keep.txt')
    writeFileSync(sentinel, 'private')
    assert.throws(() => store.get(first.id))
    assert.ok(!store.list().some(row => row.id === first.id))
    clock++
    store.prune()
    assert.equal(readFileSync(sentinel, 'utf8'), 'private')
    assert.ok(existsSync(path))
  })
}

test('refuse linked parent, root, lock and entry and never mutate their destinations', t => {
  const { store, dir, cwd, input, root, file } = fixture(t)
  const symlink = name => symlinkSync(cwd, name, process.platform === 'win32' ? 'junction' : 'dir')
  const linked = join(dir, 'linked')
  symlink(linked)
  for (const location of [linked, join(linked, 'nested')]) {
    const unsafe = createSnapshotStore(location)
    assert.throws(() => unsafe.put(input))
    assert.throws(() => unsafe.prune())
    assert.throws(() => unsafe.list())
  }
  const saved = store.put(input)
  const original = file(saved.id)
  renameSync(original, join(root, 'untouched'))
  symlink(original)
  assert.throws(() => store.get(saved.id))
  assert.deepEqual(store.list(), [])
  assert.equal(store.prune(), 0)
  symlink(join(root, '.wg-snapshot-lock'))
  assert.throws(() => store.put(input), /unsafe snapshot lock/)
  assert.deepEqual(readdirSync(cwd), [])
})

test('a hard-linked object is never returned or pruned', t => {
  let clock = 0
  const { store, cwd, input, file } = fixture(t, { now: () => clock, ttlMs: 1 })
  const item = store.put(input)
  const object = file(item.id)
  const other = join(cwd, 'keep.txt')
  linkSync(object, other)
  assert.throws(() => store.get(item.id))
  clock++
  assert.equal(store.prune(), 0)
  assert.equal(lstatSync(other).nlink, 2)
})

test('an abandoned lock times out without being stolen or cleaned by a new writer', t => {
  const { store, root, input } = fixture(t, { waitMs: 5 })
  const saved = store.put(input)
  const lock = join(root, '.wg-snapshot-lock')
  mkdirSync(lock)
  assert.throws(() => store.put(input), /busy/)
  assert.throws(() => store.prune(), /busy/)
  assert.equal(existsSync(lock), true)
  assert.deepEqual(store.get(saved.id).before, input.before)
})

test('independent writers serialize insert and quota cleanup across processes', async t => {
  const { root, input, store, dir } = fixture(t, { maxBytes: 12, maxEntries: 3 })
  const script = [
    'import { createSnapshotStore } from ' + JSON.stringify(new URL('../lib/snapshot-store.js', import.meta.url).href),
    'const [root, data, n] = process.argv.slice(1)',
    'const store = createSnapshotStore(root, { maxBytes: 12, maxEntries: 3, waitMs: 5000 })',
    'store.put({ ...JSON.parse(data), before: Buffer.from(n.repeat(4)) })',
    'store.prune()',
  ].join('\n')
  const results = await Promise.allSettled(Array.from({ length: 7 }, (_, i) =>
    promisify(execFile)(process.execPath, ['--input-type=module', '-e', script, root, JSON.stringify(input), String(i)], {
      cwd: dir, env: { ...process.env, DSH_HOME: dir }, windowsHide: true, timeout: 15000,
    })))
  for (const result of results) if (result.status === 'rejected') throw result.reason
  const saved = store.list()
  assert.equal(saved.length, 3)
  assert.equal(new Set(saved.map(row => store.get(row.id).before.toString())).size, 3)
  assert.equal(readdirSync(root).length, 3)
})
