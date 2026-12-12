import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import fs from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { inspectTarget, publishNew } from '../lib/recovery-io.js'

function fixture(t) {
  const cwd = fs.realpathSync.native(fs.mkdtempSync(join(tmpdir(), 'wg-recovery-io-')))
  t.after(() => fs.rmSync(cwd, { recursive: true, force: true, maxRetries: 3 }))
  const folder = join(cwd, 'folder')
  fs.mkdirSync(folder)
  const path = 'folder/notes.txt'
  const file = join(cwd, path)
  const { parent } = inspectTarget(cwd, path)
  const data = Buffer.from('private revision\n')
  const publish = check => publishNew(cwd, path, data, parent, check)
  return { cwd, folder, path, file, data, parent, publish }
}

// Inject a precise interleaving without sleeping, background jobs, external
// shell commands, or changes to the production API. Restore before assertions.
function intercept(method, wrap, action) {
  const saved = fs[method]
  fs[method] = wrap(saved)
  syncBuiltinESMExports()
  try {
    return action()
  } finally {
    fs[method] = saved
    syncBuiltinESMExports()
  }
}

test('inspection distinguishes a missing leaf from empty or binary files and preserves exact versions', t => {
  const { cwd, path, file, folder, parent } = fixture(t)
  const stat = fs.lstatSync(folder, { bigint: true })
  assert.deepEqual(parent, { dev: String(stat.dev), ino: String(stat.ino) })
  assert.deepEqual(inspectTarget(cwd, path), { data: null, version: null, parent })
  for (const data of [Buffer.alloc(0), Buffer.from([0, 255, 32, 13, 10])]) {
    fs.writeFileSync(file, data)
    const info = fs.lstatSync(file, { bigint: true })
    assert.deepEqual(inspectTarget(cwd, path, data.length), {
      data, parent,
      version: { sha256: createHash('sha256').update(data).digest('hex'), size: data.length,
        dev: String(info.dev), ino: String(info.ino), mtimeNs: String(info.mtimeNs), ctimeNs: String(info.ctimeNs) },
    })
  }
})

test('the default byte cap and explicit inspection limits apply before buffering', t => {
  const { cwd, path, file } = fixture(t)
  fs.writeFileSync(file, Buffer.alloc(1024 * 1024 + 1))
  assert.throws(() => inspectTarget(cwd, path))
  for (const limit of [0, -1, NaN, 1.5, Infinity, '2000000']) assert.throws(() => inspectTarget(cwd, path, limit))
  assert.equal(inspectTarget(cwd, path, 2 * 1024 * 1024).data.length, 1024 * 1024 + 1)
})

test('inspection and publication reject ambiguous names, absent parents and paths outside the workspace', t => {
  const { cwd, parent, data, path, file, folder } = fixture(t)
  for (const target of ['', '.', '..', '../note', 'folder//note', 'folder/./note', 'folder/../note', 'folder/',
    '/note', file, 'C:note', 'C:\\note', '\\\\share\\note', 'file:stream', 'note.', 'note ', 'NUL.txt',
    'com1', 'LPT².txt', 'name\0.txt', 'name\ud800.txt', 'missing/leaf', 'folder']) {
    assert.throws(() => inspectTarget(cwd, target))
    assert.throws(() => publishNew(cwd, target, data, parent))
  }
  for (const root of ['.', 'relative', '//server/share', '\\\\server\\share', cwd + '/folder/..']) {
    assert.throws(() => inspectTarget(root, path))
    assert.throws(() => publishNew(root, path, data, parent))
  }
  assert.deepEqual(fs.readdirSync(folder), [])
})

test('a symlink or junction cannot redirect a workspace, ancestor or leaf', t => {
  const { cwd, folder, path, file, parent, data, publish } = fixture(t)
  const alias = join(cwd, 'alias')
  const dirType = process.platform === 'win32' ? 'junction' : 'dir'
  fs.symlinkSync(folder, alias, dirType)
  assert.throws(() => inspectTarget(alias, 'notes.txt'))
  assert.throws(() => inspectTarget(cwd, 'alias/notes.txt'))
  assert.throws(() => publishNew(cwd, 'alias/notes.txt', data, parent))
  assert.equal(fs.existsSync(file), false)
  fs.symlinkSync(alias, file, dirType)
  assert.throws(() => inspectTarget(cwd, path))
  assert.throws(() => publish())
  assert.equal(fs.lstatSync(file).isSymbolicLink(), true)
})

test('a multi-linked file cannot be read or replaced', t => {
  const { cwd, folder, path, file, data, publish } = fixture(t)
  fs.writeFileSync(file, data)
  fs.linkSync(file, join(folder, 'other.txt'))
  assert.throws(() => inspectTarget(cwd, path))
  assert.throws(() => publish())
  assert.deepEqual(fs.readFileSync(file), data)
})

test('if a file grows during the read, the incomplete observation is discarded', t => {
  const { cwd, file, path, data } = fixture(t)
  fs.writeFileSync(file, data)
  let changed = false
  assert.throws(() => intercept('readSync', read => (...args) => {
    const bytes = read(...args)
    if (!changed) {
      changed = true
      fs.appendFileSync(file, 'more')
    }
    return bytes
  }, () => inspectTarget(cwd, path, data.length)))
  assert.equal(changed, true)
})

test('a new private file is staged, synced and linked once, with no persistent backup link', t => {
  const { cwd, folder, file, data, publish } = fixture(t)
  const backup = join(cwd, 'backup')
  fs.writeFileSync(backup, data)
  let synced = false, staged
  intercept('fsyncSync', flush => fd => { flush(fd); synced = true }, () => publish(() => {
    assert.equal(synced, true)
    assert.equal(fs.existsSync(file), false)
    const names = fs.readdirSync(folder)
    assert.equal(names.length, 1)
    const tmp = join(folder, names[0])
    assert.deepEqual(fs.readFileSync(tmp), data)
    staged = fs.lstatSync(tmp, { bigint: true })
    assert.equal(staged.nlink, 1n)
    if (process.platform !== 'win32') assert.equal(staged.mode & 0o777n, 0o600n)
  }))
  const final = fs.lstatSync(file, { bigint: true })
  assert.equal(final.ino, staged.ino)
  assert.equal(final.nlink, 1n)
  assert.notEqual(final.ino, fs.lstatSync(backup, { bigint: true }).ino)
  assert.deepEqual(fs.readdirSync(folder), ['notes.txt'])
  assert.deepEqual(fs.readFileSync(file), data)
})

test('short writes are retried and an empty file can be published', t => {
  const { cwd, file, parent, data, publish } = fixture(t)
  intercept('writeSync', write => (fd, bytes, start, count, pos) =>
    write(fd, bytes, start, Math.min(count, 3), pos), () => publish())
  assert.deepEqual(fs.readFileSync(file), data)
  publishNew(cwd, 'folder/empty', Buffer.alloc(0), parent)
  assert.equal(inspectTarget(cwd, 'folder/empty').version.size, 0)
})

for (const phase of ['before staging', 'after staging', 'at the link operation']) {
  test('a destination created ' + phase + ' wins without being replaced', t => {
    const { file, folder, publish } = fixture(t)
    const create = () => fs.writeFileSync(file, 'new work', { flag: 'wx' })
    if (phase === 'before staging') create()
    if (phase === 'at the link operation') {
      assert.throws(() => intercept('linkSync', link => (...args) => { create(); link(...args) }, () => publish()))
    } else assert.throws(() => publish(phase === 'after staging' ? create : undefined))
    assert.equal(fs.readFileSync(file, 'utf8'), 'new work')
    assert.deepEqual(fs.readdirSync(folder), ['notes.txt'])
  })
}

test('source recheck failure leaves no temp file and reports no data, filename or callback message', t => {
  const { folder, file, data, publish } = fixture(t)
  let checked = false
  assert.throws(() => publish(() => {
    checked = true
    throw new Error(file + data.toString())
  }), { message: 'Cannot safely publish recovery file' })
  assert.ok(checked)
  assert.throws(() => publish(async () => false))
  assert.deepEqual(fs.readdirSync(folder), [])
})

for (const operation of ['writeSync', 'fsyncSync', 'linkSync']) {
  test(operation + ' failure cleans up and does not fall back to an overwrite', t => {
    const { folder, publish } = fixture(t)
    let attempted = false
    assert.throws(() => intercept(operation, () => () => {
      attempted = true
      throw new Error('simulated I/O failure')
    }, () => publish()), { message: 'Cannot safely publish recovery file' })
    assert.ok(attempted)
    assert.deepEqual(fs.readdirSync(folder), [])
  })
}

test('the saved parent identity must still match at staging time', t => {
  const { cwd, folder, publish } = fixture(t)
  fs.renameSync(folder, join(cwd, 'previous'))
  fs.mkdirSync(folder)
  assert.throws(() => publish())
  assert.deepEqual(fs.readdirSync(folder), [])
})

test('a parent swap during staging cannot redirect publication', t => {
  const { cwd, folder, publish } = fixture(t)
  const old = join(cwd, 'previous')
  let attempted = false
  assert.throws(() => publish(() => {
    attempted = true
    // Windows normally prevents renaming a directory with an open file.
    fs.renameSync(folder, old)
    fs.mkdirSync(folder)
  }))
  assert.ok(attempted)
  assert.deepEqual(fs.readdirSync(folder), [])
  if (fs.existsSync(old)) assert.deepEqual(fs.readdirSync(old), [])
})

test('changed staged bytes cannot be published', t => {
  const { folder, publish } = fixture(t)
  assert.throws(() => publish(() => fs.writeFileSync(join(folder, fs.readdirSync(folder)[0]), 'different')))
  assert.deepEqual(fs.readdirSync(folder), [])
})

test('cleanup does not unlink a new file occupying the temporary name', t => {
  const { folder, file, publish } = fixture(t)
  let tmp
  assert.throws(() => publish(() => {
    tmp = join(folder, fs.readdirSync(folder)[0])
    fs.renameSync(tmp, join(folder, 'moved-by-user'))
    fs.writeFileSync(tmp, 'new work', { flag: 'wx' })
  }))
  assert.equal(fs.existsSync(file), false)
  assert.equal(fs.readFileSync(tmp, 'utf8'), 'new work')
})
