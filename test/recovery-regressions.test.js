import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, renameSync, rmSync, symlinkSync, unlinkSync, writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, sep } from 'node:path'
import { Readable } from 'node:stream'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { apply } from '../index.js'
import { createRecovery, snapshotDirectory } from '../lib/recovery.js'
import { inspectTarget, sameWorkspace } from '../lib/recovery-io.js'
import { createSnapshotStore } from '../lib/snapshot-store.js'

const cli = fileURLToPath(new URL('../bin/recover.js', import.meta.url))
const commit = (...operations) => ({ value: { phase: 'commit', operations, cancelled: false } })
const deleted = (path, index = 0) => ({
  kind: 'delete', index, path, status: 'completed', changes: [{ path, before: 'old', after: null }],
})

function fixture(t) {
  const root = mkdtempSync(join(realpathSync.native(tmpdir()), 'wg-lifecycle-'))
  const home = join(root, 'home'), cwd = join(root, 'project')
  mkdirSync(home)
  mkdirSync(cwd)
  const previous = process.env.DSH_HOME
  process.env.DSH_HOME = home
  const hooks = new Map()
  let route, seq = 0
  const services = { connection: { requestRejection() {} }, webServer: { register(r) { route = r } } }
  apply({ on: (k, fn) => hooks.set(k, fn), tools: { register() {} }, get: k => services[k] },
    { snapshots: true, audit: false, quarantine: false, integrity: false, notify: false })
  const dispose = () => hooks.get('dispose')()
  t.after(async () => {
    await dispose()
    if (previous === undefined) delete process.env.DSH_HOME
    else process.env.DSH_HOME = previous
    rmSync(root, { recursive: true, force: true, maxRetries: 3 })
  })
  const store = createSnapshotStore(snapshotDirectory(home))
  const recovery = createRecovery(home, { store })
  const request = async (body, status = 200) => {
    const req = Object.assign(Readable.from(body ? [Buffer.from(JSON.stringify(body))] : []), { method: body ? 'POST' : 'GET' })
    let data
    const res = { setHeader() {}, end(raw) { data = JSON.parse(raw) } }
    await route.handler(req, res)
    assert.equal(res.statusCode, status)
    return data
  }
  const rows = async () => (await request()).activity.rows
  async function prepare(args, folder = cwd) {
    const name = args.input ? 'apply_patch' : 'write'
    const event = { name, arguments: args, callId: String(++seq), agent: { session: { id: 'one', header: { cwd: folder } } } }
    const decision = await hooks.get('tools/pre-execute')(event, () => ({ kind: 'allow' }))
    assert.equal(decision.kind, 'allow')
    return (result = {}, next = () => ({ kind: 'accept' })) => hooks.get('tools/post-execute')(event, result, next)
  }
  const patch = lines => prepare({ input: ['*** Begin Patch', ...lines, '*** End Patch'].join('\n') })
  async function write(path, before = 'old', folder = cwd) {
    writeFileSync(join(cwd, path), before)
    const post = await prepare({ file_path: path, content: 'new' }, folder)
    writeFileSync(join(cwd, path), 'new')
    return post
  }
  return { cwd, home, root, dispose, store, recovery, request, rows, prepare, patch, write }
}

for (const mode of ['block', 'throw', 'failed write']) {
  test('an interrupted ' + mode + ' preserves a changed preimage for copy only', async t => {
    const { cwd, home, patch, prepare, store, recovery, rows } = fixture(t)
    const file = join(cwd, 'note.txt')
    writeFileSync(file, 'old')
    if (mode === 'failed write') {
      const post = await prepare({ file_path: 'note.txt', content: 'new' })
      renameSync(file, file + '.moved')
      await post({ isError: true, error: { info: { name: 'FsError', code: 'FS_IO_ERROR' } } })
      assert.equal(readFileSync(file + '.moved', 'utf8'), 'old')
    } else {
      const post = await patch(['*** Delete File: note.txt'])
      unlinkSync(file)
      const result = commit(deleted(file))
      if (mode === 'throw') await assert.rejects(post(result, () => { throw new Error('offline') }), /offline/)
      else assert.equal((await post(result, () => ({ kind: 'block' }))).kind, 'block')
      assert.equal((await rows())[0].outcome, 'interrupted')
    }
    assert.equal((await rows())[0].snapshot, 'saved')
    assert.equal(store.list().length, 1)
    const { id } = store.list()[0]
    assert.equal(recovery.preview(id, cwd).state, 'unknown')
    assert.throws(() => recovery.preview(id, cwd, 'original'))
    assert.equal(existsSync(file), false)
    writeFileSync(file, 'hand edit')
    const plan = recovery.preview(id, cwd)
    const copy = recovery.confirm(plan.token, id, cwd)
    assert.equal(readFileSync(join(home, 'write-guard', copy.file), 'utf8'), 'old')
    assert.equal(readFileSync(file, 'utf8'), 'hand edit')
  })
}

test('a downstream block cannot retain denied, explicitly skipped or unchanged inputs', async t => {
  const { cwd, patch, store, rows } = fixture(t)
  const file = join(cwd, 'note.txt')
  for (const result of [
    { isError: true, error: { info: { name: 'ApprovalError', code: 'APPROVAL_CANCELLED' } } },
    commit({ index: 0, status: 'skipped' }), commit({ index: 0, status: 'failed', changes: [] }), {},
  ]) {
    writeFileSync(file, 'old')
    const post = await patch(['*** Delete File: note.txt'])
    if (result.isError || result.value) unlinkSync(file)
    await post(result, () => ({ kind: 'block' }))
    assert.notEqual((await rows())[0].snapshot, 'saved')
  }
  assert.equal(store.list().length, 0)
})

test('an absent file needs an unambiguous matching commit before original-path recovery', async t => {
  const { cwd, patch, store, recovery, rows } = fixture(t)
  const file = join(cwd, 'note.txt'), op = deleted(file)
  for (const result of [
    {}, commit(), commit(op, op), commit({ ...op, kind: 'update' }), commit({ ...op, status: 'unknown' }),
    commit({ ...op, changes: [] }), commit({ ...op, path: 'other.txt' }), commit({ ...op, changes: deleted('other.txt').changes }),
    commit({ ...op, changes: [{ path: file, before: 'old', after: 'new' }] }), { ...commit(op), isError: true },
    { value: { ...commit(op).value, cancelled: true } },
  ]) {
    writeFileSync(file, 'old')
    const post = await patch(['*** Delete File: note.txt'])
    unlinkSync(file)
    await post(result)
    const [activity] = await rows()
    const record = store.list().find(item => item.id.startsWith(activity.snapshotKey))
    assert.equal(record?.outcome, 'unknown')
    assert.throws(() => recovery.preview(record.id, cwd, 'original'))
    assert.equal(existsSync(file), false)
  }
})

test('a 51-step patch keeps all 50 unique preimages, including a delete followed by an add', async t => {
  const { cwd, patch, store, rows } = fixture(t)
  const files = Array.from({ length: 50 }, (_, i) => 'draft-' + i + '.txt')
  for (const file of files) writeFileSync(join(cwd, file), 'old')
  const last = files.at(-1)
  const post = await patch([...files.map(file => '*** Delete File: ' + file), '*** Add File: ' + last, '+new'])
  for (const file of files) unlinkSync(join(cwd, file))
  writeFileSync(join(cwd, last), 'new\n')
  const result = commit(...files.map(deleted), { index: 50, kind: 'add', path: last, status: 'completed',
    changes: [{ path: last, before: null, after: 'new\n' }] })
  const decision = await post(result)
  assert.equal(decision.kind, 'accept', JSON.stringify(decision))
  const entries = store.list()
  assert.equal(new Set(entries.map(item => item.path)).size, 50)
  const item = entries.find(entry => entry.path === last)
  assert.equal(store.get(item.id).before.toString(), 'old')
  assert.equal(item.outcome, 'ok')
  const [added, superseded] = await rows()
  assert.equal(added.snapshot, 'saved')
  assert.equal(superseded.snapshot, 'skipped')
})

test('a later skipped step leaves the earlier completed deletion eligible', async t => {
  const { patch, cwd, store, recovery } = fixture(t)
  const file = join(cwd, 'note.txt')
  writeFileSync(file, 'old')
  const post = await patch(['*** Delete File: note.txt', '*** Add File: note.txt', '+new'])
  unlinkSync(file)
  await post(commit(deleted(file), { index: 1, status: 'skipped' }))
  const records = store.list()
  assert.equal(records.length, 1)
  assert.equal(recovery.preview(records[0].id, cwd, 'original').state, 'deleted')
})

for (const [limit, size] of [[50, 3], [16, 1024 * 1024]]) {
  test('post-hooks awaiting downstream decisions count against the ' + limit + ' × ' + size + ' B limit', async t => {
    const { write, request, rows, store } = fixture(t)
    const posts = []
    let release
    const gate = new Promise(resolve => { release = resolve })
    try {
      for (let i = 0; i <= limit; i++) {
        const post = await write('hold-' + i + '.txt', Buffer.alloc(size, 97))
        posts.push(post({}, () => gate))
      }
      const [last, previous] = await rows()
      assert.equal(previous.snapshot, 'pending')
      assert.equal(last.snapshot, 'limit')
      await request({ set: { snapshots: false } })
      await request({ set: { snapshots: true } })
      const fresh = await write('fresh.txt')
      await fresh()
    } finally {
      release({ kind: 'accept' })
      await Promise.all(posts)
    }
    assert.deepEqual(store.list().map(row => row.path), ['fresh.txt'])
  })
}

test('unloading while another post-hook waits revokes its capture', async t => {
  const { write, dispose, store } = fixture(t)
  const post = await write('note.txt')
  let release
  const gate = new Promise(resolve => { release = resolve })
  const pending = post({}, () => gate)
  await dispose()
  release({ kind: 'accept' })
  await pending
  assert.equal(store.list().length, 0)
})

test('opting out revokes current previews and leaves saved snapshots usable after opting back in', async t => {
  const { write, request, rows } = fixture(t)
  const post = await write('note.txt')
  await post()
  const [row] = await rows()
  const recovery = { action: 'preview', recordId: row.id, key: row.snapshotKey }
  const { token } = (await request({ recovery })).recovery
  await request({ set: { snapshots: false } })
  await request({ recovery }, 409)
  await request({ set: { snapshots: true } })
  await request({ recovery: { ...recovery, action: 'copy', token } }, 409)
  assert.notEqual((await request({ recovery })).recovery.token, token)
})

test('CLI and service accept equivalent old workspace spellings and reject other folders and directory links', async t => {
  const { cwd, root, store, write, recovery, home } = fixture(t)
  const spellings = [cwd + sep]
  if (process.platform === 'win32') spellings.push(cwd.replaceAll('\\', '/'), cwd[0].toLowerCase() + cwd.slice(1))
  const run = (dir, ...args) => spawnSync(process.execPath, [cli, ...args], { cwd: dir, encoding: 'utf8', windowsHide: true })
  const alias = join(root, 'alias')
  symlinkSync(cwd, alias, process.platform === 'win32' ? 'junction' : 'dir')
  assert.equal(sameWorkspace(alias, alias), false)
  const path = 'note.txt'
  const post = await write(path, 'old', spellings.at(-1))
  await post()
  assert.equal(store.list()[0].cwd, cwd)
  const point = inspectTarget(cwd, path)
  const ids = spellings.map(folder => store.put({ cwd: folder, path, tool: 'write', outcome: 'ok',
    before: Buffer.from('old'), after: point.version, parent: point.parent }).id)
  const list = run(cwd, 'list'), foreign = run(root, 'list')
  assert.equal(list.status, 0)
  assert.equal(foreign.status, 0)
  for (const id of ids) {
    const key = id.slice(0, 16)
    assert.ok(list.stdout.includes(key))
    assert.ok(!foreign.stdout.includes(key))
    assert.equal(run(cwd, 'preview', key).status, 0)
    assert.throws(() => recovery.preview(id, root))
    assert.throws(() => recovery.preview(id, alias))
    const plan = recovery.preview(id, cwd)
    const copy = recovery.confirm(plan.token, id, cwd + sep)
    assert.equal(readFileSync(join(home, 'write-guard', copy.file), 'utf8'), 'old')
  }
})
