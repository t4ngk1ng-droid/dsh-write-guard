import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, mkdirSync, existsSync, readFileSync, writeFileSync, renameSync, unlinkSync, rmSync, readdirSync } from 'node:fs'
import { basename, dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { tmpdir } from 'node:os'
import { spawnSync } from 'node:child_process'
import { Readable } from 'node:stream'
import { syncBuiltinESMExports } from 'node:module'
import fs from 'node:fs'
import { apply } from '../index.js'
import { createRecovery, snapshotDirectory } from '../lib/recovery.js'
import { createSnapshotStore } from '../lib/snapshot-store.js'

function setup(t, config = {}) {
  const root = mkdtempSync(join(fs.realpathSync.native(tmpdir()), 'wg-recovery-'))
  const cwd = join(root, 'project'), home = join(root, 'profile')
  mkdirSync(cwd)
  mkdirSync(home)
  const prev = process.env.DSH_HOME
  process.env.DSH_HOME = home
  const hooks = new Map(), tools = new Map()
  let route, reject, seq = 0
  const services = { webServer: { register(r) { route = r } }, connection: { requestRejection: () => reject } }
  apply({ on: (name, fn) => hooks.set(name, fn), get: k => services[k],
    tools: { register: tool => tools.set(tool.name, tool) } },
    { snapshots: true, audit: false, integrity: false, quarantine: false, ...config })
  t.after(async () => {
    await hooks.get('dispose')()
    if (prev === undefined) delete process.env.DSH_HOME
    else process.env.DSH_HOME = prev
    rmSync(root, { recursive: true, force: true })
  })
  const store = createSnapshotStore(snapshotDirectory(home))
  const file = join(cwd, 'personal.txt')
  const request = async (body, code = 200) => {
    const req = Object.assign(Readable.from(body ? [Buffer.from(JSON.stringify(body))] : []), { method: body ? 'POST' : 'GET' })
    let result
    const res = { setHeader() {}, end(data) { result = data && JSON.parse(data) } }
    await route.handler(req, res)
    assert.equal(res.statusCode, code, JSON.stringify(result?.error))
    if (result) assert.doesNotMatch(JSON.stringify(result), /personal\.txt|private revision|wg-recovery-/)
    return result
  }
  async function pre(name = 'write', args = { file_path: 'personal.txt', content: 'generated' }) {
    const event = { name, arguments: args, callId: String(++seq), agent: { session: { id: 'alpha', header: { cwd } } } }
    const before = await hooks.get('tools/pre-execute')(event, () => ({ kind: 'allow' }))
    assert.notEqual(before.kind, 'deny')
    return (result = {}) => hooks.get('tools/post-execute')(event, result, () => ({ kind: 'accept' }))
  }
  async function simulate(kind = 'write') {
    writeFileSync(file, 'private revision')
    const post = kind === 'delete' ? await pre('apply_patch', {
      input: '*** Begin Patch\n*** Delete File: personal.txt\n*** End Patch',
    }) : await pre()
    if (kind === 'delete') unlinkSync(file)
    else writeFileSync(file, 'generated')
    const result = kind === 'delete' ? { value: { phase: 'commit', cancelled: false, operations: [
      { index: 0, kind: 'delete', status: 'completed', path: file, changes: [{ path: file, before: 'private revision', after: null }] },
    ] } } : {}
    assert.equal((await post(result)).kind, 'accept')
    return store.list()[0]
  }
  return { root, cwd, home, file, store, request, pre, simulate, tools, deny: v => { reject = v } }
}

test('a later hand edit is preserved; copy recovers original bytes, not the generated version', async t => {
  const { simulate, cwd, home, file, store } = setup(t)
  const { id } = await simulate()
  writeFileSync(file, 'my latest changes')
  const service = createRecovery(home)
  assert.throws(() => service.preview(id, cwd, 'original'))
  const plan = service.preview(id, cwd)
  assert.equal(plan.state, 'conflict')
  assert.equal(plan.change.kind, 'changed')
  const result = service.confirm(plan.token, id, cwd)
  const copy = join(home, 'write-guard', result.file)
  assert.equal(readFileSync(file, 'utf8'), 'my latest changes')
  assert.equal(readFileSync(copy, 'utf8'), 'private revision')
  writeFileSync(copy, 'edited copy')
  assert.equal(store.get(id).before.toString(), 'private revision')
  assert.throws(() => service.preview(id, cwd))
  assert.equal(readFileSync(copy, 'utf8'), 'edited copy')
  assert.throws(() => service.confirm(plan.token, id, cwd))
})

for (const change of ['same length edit', 'new file with identical bytes', 'deleted after preview', 'copy destination appeared']) {
  test('confirmation stops when ' + change, async t => {
    const { simulate, cwd, home, file } = setup(t)
    const { id } = await simulate()
    const service = createRecovery(home)
    const plan = service.preview(id, cwd)
    assert.equal(plan.state, 'unchanged')
    const dest = join(home, 'write-guard', plan.file)
    if (change === 'same length edit') writeFileSync(file, 'user edit')
    if (change === 'new file with identical bytes') {
      renameSync(file, file + '.saved')
      writeFileSync(file, 'generated')
    }
    if (change === 'deleted after preview') unlinkSync(file)
    if (change === 'copy destination appeared') writeFileSync(dest, 'do not overwrite')
    const expected = existsSync(file) ? readFileSync(file) : null
    assert.throws(() => service.confirm(plan.token, id, cwd))
    assert.throws(() => service.confirm(plan.token, id, cwd))
    assert.deepEqual(existsSync(file) ? readFileSync(file) : null, expected)
    if (change === 'copy destination appeared') assert.equal(readFileSync(dest, 'utf8'), 'do not overwrite')
    else assert.equal(existsSync(dest), false)
  })
}

test('only a confirmed deletion can be filled in; the operation is create-only even across two clients', async t => {
  const { simulate, cwd, file, home } = setup(t)
  const { id } = await simulate('delete')
  const a = createRecovery(home), b = createRecovery(home)
  const first = a.preview(id, cwd, 'original'), second = b.preview(id, cwd, 'original')
  assert.equal(first.state, 'deleted')
  a.confirm(first.token, id, cwd)
  assert.equal(readFileSync(file, 'utf8'), 'private revision')
  writeFileSync(file, 'manual after recovery')
  assert.throws(() => b.confirm(second.token, id, cwd))
  assert.throws(() => a.preview(id, cwd, 'original'))
  assert.equal(readFileSync(file, 'utf8'), 'manual after recovery')
})

test('user recreating a deleted file before confirmation wins', async t => {
  const { simulate, cwd, file, home } = setup(t)
  const { id } = await simulate('delete')
  const service = createRecovery(home)
  const plan = service.preview(id, cwd, 'original')
  writeFileSync(file, 'user recreation')
  assert.throws(() => service.confirm(plan.token, id, cwd))
  assert.equal(service.preview(id, cwd).state, 'conflict')
  assert.equal(readFileSync(file, 'utf8'), 'user recreation')
})

for (const mode of ['copy', 'original']) {
  test('a save after the last path check wins the actual link syscall: ' + mode, async t => {
    const { simulate, cwd, file, home } = setup(t)
    const { id } = await simulate(mode === 'original' ? 'delete' : 'write')
    const service = createRecovery(home)
    const plan = service.preview(id, cwd, mode)
    const dest = mode === 'original' ? file : join(home, 'write-guard', plan.file)
    const realLink = fs.linkSync
    let occupied = false
    // Interpose on the *last* call, past both application-level checks.
    // The filesystem must reject link(tmp, dest) without replacing dest.
    fs.linkSync = (tmp, to) => {
      assert.equal(basename(to), basename(dest))
      assert.equal(fs.realpathSync.native(dirname(to)), fs.realpathSync.native(dirname(dest)))
      writeFileSync(to, 'user saved at publication', { flag: 'wx' })
      occupied = true
      return realLink(tmp, to)
    }
    syncBuiltinESMExports()
    try {
      assert.throws(() => service.confirm(plan.token, id, cwd))
    } finally {
      fs.linkSync = realLink
      syncBuiltinESMExports()
    }
    assert.ok(occupied)
    assert.equal(readFileSync(dest, 'utf8'), 'user saved at publication')
    if (mode === 'copy') assert.equal(readFileSync(file, 'utf8'), 'generated')
  })
}

test('a later deletion of a normal write is not treated as a patch deletion', async t => {
  const { simulate, cwd, file, home } = setup(t)
  const { id } = await simulate()
  unlinkSync(file)
  const service = createRecovery(home)
  assert.throws(() => service.preview(id, cwd, 'original'))
  assert.equal(service.preview(id, cwd).state, 'conflict')
  assert.equal(existsSync(file), false)
})

test('confirmation is short-lived, single use and scoped to workspace and snapshot', async t => {
  const { simulate, cwd, home, root } = setup(t)
  const { id } = await simulate()
  let time = Date.now()
  const service = createRecovery(home, { now: () => time })
  assert.throws(() => service.preview(id, root))
  const a = service.preview(id, cwd)
  assert.throws(() => service.confirm(a.token, 'another', cwd))
  assert.throws(() => service.confirm(a.token, id, cwd))
  const b = service.preview(id, cwd)
  time += 120000
  assert.throws(() => service.confirm(b.token, id, cwd))
  assert.equal(existsSync(join(home, 'write-guard', b.file)), false)
})

test('Web recovery is fenced, redacted and cannot select a destination or mix settings', async t => {
  const { simulate, request, deny, home, file } = setup(t)
  await simulate()
  const row = (await request()).activity.rows[0]
  assert.equal(row.snapshot, 'saved')
  const body = { recordId: row.id, key: row.snapshotKey, action: 'preview' }
  deny(403)
  await request({ recovery: body }, 403)
  deny(undefined)
  await request({ recovery: body, set: { mode: 'off' } }, 400)
  await request({ recovery: { ...body, path: file } }, 409)
  await request({ recovery: { ...body, mode: 'original' } }, 409)
  const { recovery: plan } = await request({ recovery: body })
  const copy = { recovery: { ...body, action: 'copy', token: plan.token } }
  const { recovery: result } = await request(copy)
  assert.equal(readFileSync(join(home, 'write-guard', result.file), 'utf8'), 'private revision')
  assert.equal(readFileSync(file, 'utf8'), 'generated')
  await request(copy, 409)
})

test('only the profile or settings UI may opt in; disable invalidates pending copies and captures', async t => {
  const { simulate, request, store, tools, pre, file } = setup(t, { snapshots: false })
  const configure = args => tools.get('write_guard_config').execute(args)
  assert.equal((await configure({ set: { snapshots: true } })).ok, false)
  assert.equal((await configure({ clear: ['snapshots'] })).ok, false)
  await simulate()
  assert.equal(store.list().length, 0)
  await request({ set: { snapshots: true } })
  await simulate()
  const row = (await request()).activity.rows[0]
  const body = { recordId: row.id, key: row.snapshotKey, action: 'preview' }
  const { recovery } = await request({ recovery: body })
  const post = await pre()
  await request({ set: { snapshots: false } })
  writeFileSync(file, 'new bytes')
  await post()
  await request({ set: { snapshots: true } })
  await request({ recovery: { ...body, action: 'copy', token: recovery.token } }, 409)
  assert.equal(store.list().length, 1)
})

for (const options of [{ snapshots: 'true' }, { mode: 'dry-run' }, { mode: 'off' }, { verifyWrites: false }]) {
  test('no snapshot data when ' + JSON.stringify(options), async t => {
    const { simulate, home, store } = setup(t, options)
    await simulate()
    assert.equal(store.list().length, 0)
    assert.equal(existsSync(snapshotDirectory(home)), false)
  })
}

test('a denied approval, new file, secret name, out-of-project file, unchanged write and oversized original are not retained', async t => {
  const { cwd, root, pre, file, store } = setup(t)
  writeFileSync(file, 'untouched')
  const cancelled = await pre()
  await cancelled({ isError: true, error: { info: { name: 'ApprovalError', code: 'APPROVAL_REJECTED' } } })
  for (const [path, before] of [['added.txt', null], ['.env', 'secret'], ['id_rsa', 'data'], [join(root, 'outside.txt'), 'other'],
    ['same.txt', 'changed'], ['huge.txt', Buffer.alloc(1024 * 1024 + 1)]]) {
    const target = path.startsWith(root) ? path : join(cwd, path)
    if (before !== null) writeFileSync(target, before)
    const post = await pre('write', { file_path: path, content: 'changed' })
    writeFileSync(target, 'changed')
    await post()
  }
  assert.equal(store.list().length, 0)
})

test('an actual readback mismatch preserves the old file and still blocks', async t => {
  const { file, store, pre } = setup(t)
  const bytes = Buffer.from([0, 1, 254, 255])
  writeFileSync(file, bytes)
  const post = await pre()
  writeFileSync(file, 'unexpected')
  assert.equal((await post()).kind, 'block')
  const row = store.list()[0]
  assert.equal(row.outcome, 'tampered')
  assert.deepEqual(store.get(row.id).before, bytes)
})

test('CLI can list and preview after restart. Piped input cannot confirm restoration', async t => {
  const { simulate, cwd, home, file } = setup(t)
  const { id } = await simulate('delete')
  const key = id.slice(0, 16)
  const cli = fileURLToPath(new URL('../bin/recover.js', import.meta.url))
  const run = (...args) => spawnSync(process.execPath, [cli, ...args], { cwd, encoding: 'utf8', input: 'yes\n' })
  assert.ok(run('list').stdout.includes(key))
  const preview = run('preview', key, '--original')
  assert.equal(preview.status, 0, preview.stderr)
  assert.ok(preview.stdout.includes('personal.txt'))
  assert.equal(run('restore', key, '--original').status, 1)
  assert.equal(existsSync(file), false)
  assert.equal(readdirSync(join(home, 'write-guard')).some(name => name.endsWith('.bak')), false)
})
