import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, writeFileSync, rmSync, mkdirSync, existsSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Readable } from 'node:stream'
import { apply } from '../index.js'

function fixture(t, config = {}, overrides) {
  const old = process.env.DSH_HOME
  const home = mkdtempSync(join(tmpdir(), 'wg-host-'))
  const cwd = join(home, 'sample')
  mkdirSync(cwd)
  const file = join(cwd, 'draft.txt')
  const runtime = join(home, 'write-guard', 'config.json')
  if (overrides) {
    mkdirSync(join(home, 'write-guard'))
    writeFileSync(runtime, JSON.stringify(overrides))
  }
  process.env.DSH_HOME = home
  const agents = []
  t.after(async () => {
    for (const a of agents) await a.hooks.dispose()
    if (old === undefined) delete process.env.DSH_HOME
    else process.env.DSH_HOME = old
    rmSync(home, { recursive: true, force: true })
  })
  function mount(legacy = false) {
    const hooks = {}, tools = new Map()
    let route
    const services = { connection: { requestRejection() {} }, webServer: { register(r) { route = r } } }
    apply({
      tools: { register: tool => tools.set(tool.name, tool), get: name => tools.get(name) },
      ...(legacy ? {} : { waterfall() {} }), get: key => services[key], on: (key, hook) => { hooks[key] = hook },
    }, { audit: false, snapshots: true, integrity: false, quarantine: false, ...config })
    const agent = { session: { id: 'sample', header: { cwd } } }
    const call = (callId, name = 'write') => ({
      callId, agent, name, arguments: { file_path: 'draft.txt', content: 'new', new_string: 'new' },
    })
    const pre = (exec, next = () => ({ kind: 'allow' })) => hooks['tools/pre-execute'](exec, next)
    const post = (exec, result = {}, next = () => ({ kind: 'accept' })) => hooks['tools/post-execute'](exec, result, next)
    const dispatch = exec => hooks['tools/execute'](exec, async () => {})
    const status = () => tools.get('write_guard_status').execute({}, { agent })
    async function consent(snapshots) {
      const req = Readable.from([Buffer.from(JSON.stringify({ set: { snapshots } }))])
      req.method = 'POST'
      let body
      const res = { setHeader() {}, end(text) { body = JSON.parse(text) } }
      await route.handler(req, res)
      assert.equal(res.statusCode, 200)
      assert.equal(body.config.snapshots, snapshots)
    }
    const app = { hooks, tools, call, pre, post, dispatch, status, consent, home, file, runtime, cwd, mount }
    agents.push(app)
    return app
  }
  return mount()
}

test('status survives new files and decimal scan thresholds satisfy the declared schema', async t => {
  const a = fixture(t, { askThreshold: 42.5 })
  const e = a.call('create')
  await a.pre(e)
  await a.dispatch(e)
  writeFileSync(a.file, 'new')
  await a.post(e)
  const status = await a.status()
  assert.equal(status.recent[0].snapshot, 'absent')
  assert(!Object.hasOwn(status.recent[0], 'snapshotKey'))
  assert.deepEqual(JSON.parse(JSON.stringify(status)), status)
  const tool = a.tools.get('write_guard_scan')
  const scan = await tool.execute({ path: 'comments.ps1', text: '# note' }, e)
  assert.equal(scan.score, 42.5)
  assert.equal(tool.output.schema.properties.score.type, 'number')
})

test('pre-dispatch and structured filesystem refusals keep the original error without a false verification', async t => {
  const a = fixture(t)
  writeFileSync(a.file, 'old')
  for (const tool of ['write', 'edit']) {
    for (const code of [null, 'FS_NOT_OBSERVED', 'FS_STALE_VERSION']) {
      const e = a.call(tool + code, tool)
      await a.pre(e)
      if (code) await a.dispatch(e)
      const result = { isError: true, error: code ? { info: { name: 'FsError', code } } : { message: 'read-only' } }
      assert.equal((await a.post(e, result)).kind, 'accept')
      assert.equal((await a.status()).recent[0].outcome, 'not-run')
    }
  }
  assert.equal((await a.status()).stats.verified, 0)
  const e = a.call('partial')
  await a.pre(e)
  await a.dispatch(e)
  writeFileSync(a.file, 'partial output')
  assert.equal((await a.post(e, { isError: true, error: { message: 'failed' } })).kind, 'block')
  assert.equal((await a.status()).recent[0].snapshot, 'saved')
})

test('pre exceptions, final results, and reused ids cannot exhaust or steal pending slots', async t => {
  const a = fixture(t)
  writeFileSync(a.file, 'old')
  for (let i = 0; i < 260; i++) {
    const e = a.call(i)
    if (i % 2) await assert.rejects(a.pre(e, () => { throw Error('offline') }), /offline/)
    else {
      assert.equal((await a.pre(e)).kind, 'allow')
      a.hooks['tools/result'](e, { isError: true })
    }
  }
  const prev = a.call('same'), current = a.call('same'), duplicate = a.call('same')
  await a.pre(prev)
  a.hooks['tools/result'](prev)
  assert.equal((await a.pre(current)).kind, 'allow')
  assert.equal((await a.pre(duplicate)).kind, 'deny')
  a.hooks['tools/result'](prev)
  a.hooks['tools/result'](duplicate)
  await a.dispatch(current)
  writeFileSync(a.file, 'new')
  await a.post(current)
  assert.equal((await a.status()).recent[1].snapshot, 'saved')
})

test('legacy adapters cannot consume a live verification through a rejected duplicate', async t => {
  const a = fixture(t).mount(true)
  writeFileSync(a.file, 'old')
  const first = a.call('shared'), second = a.call('shared')
  assert.equal((await a.pre(first)).kind, 'allow')
  assert.equal((await a.pre(second)).kind, 'deny')
  await a.post(second, { isError: true })
  writeFileSync(a.file, 'new')
  await a.post(first)
  assert.equal((await a.status()).recent[1].snapshot, 'saved')
})

test('another instance revoking and re-enabling consent invalidates an in-flight original', async t => {
  const a = fixture(t, { snapshots: false }), b = a.mount()
  await b.consent(true)
  writeFileSync(a.file, 'old')
  const e = a.call('before-revoke')
  await a.pre(e)
  assert.equal((await a.status()).recent[0].snapshot, 'pending')
  await a.dispatch(e)
  writeFileSync(a.file, 'new')
  await a.post(e, {}, async () => {
    await b.consent(false)
    await b.consent(true)
    return { kind: 'accept' }
  })
  assert.equal((await a.status()).recent[0].snapshot, 'skipped')
  await b.consent(false)
  await a.pre(a.call('after-revoke'))
  assert.equal((await a.status()).recent[0].snapshot, undefined)
})

test('initial rule failure is visible, audit verification drains queued entries and handles invalid records', async t => {
  const a = fixture(t, { audit: true, auditHashChain: true })
  const verify = a.tools.get('write_guard_verify_chain')
  const missing = await verify.execute({})
  assert.doesNotMatch(verify.output.render({}, missing)[0].text, /undefined/)
  writeFileSync(join(a.cwd, 'write-guard.rules.json'), '{"rules":null}')
  assert.equal((await a.pre(a.call('review'))).kind, 'ask')
  assert.equal((await a.status()).recent[0].outcome, 'scan-failed')
  const chain = await verify.execute({})
  assert.equal(chain.ok, true)
  assert.equal(chain.records, 1)
  assert.equal(JSON.parse(readFileSync(chain.file)).event, 'write-scan-error')
  const bad = join(a.cwd, 'bad.jsonl')
  writeFileSync(bad, 'null\n')
  const broken = await verify.execute({ file: bad })
  assert.equal(broken.ok, false)
  assert.match(verify.output.render({}, broken)[0].text, /第 1 条/)
})

test('legacy settings cannot override mount-only paths or revive unknown nested keys', async t => {
  const a = fixture(t, { audit: true }, {
    auditFile: 'not-the-profile', shellChecks: { copy: false, bogus: true }, obsolete: true, snapshots: 'false',
  })
  assert.equal((await a.status()).auditFile, join(a.home, 'write-guard', 'audit.jsonl'))
  const saved = await a.tools.get('write_guard_config').execute({ set: { askThreshold: 44 } })
  assert(saved.ok)
  const { snapshotRevision, ...settings } = JSON.parse(readFileSync(a.runtime))
  assert.match(snapshotRevision, /^[0-9a-f-]{36}$/)
  assert.deepEqual(settings, { shellChecks: { copy: false }, askThreshold: 44, snapshots: false })
  assert.equal((await a.status()).snapshots, false)
  assert(!existsSync(join(a.cwd, 'not-the-profile')))
})

test('approved second fragment is not counted twice, a higher final decision still blocks', async t => {
  const a = fixture(t, { quarantine: true })
  writeFileSync(join(a.cwd, 'write-guard.rules.json'), JSON.stringify({ rules: [
    { id: 'approval', patterns: ['review'], severity: 50 },
    { id: 'higher', patterns: ['decline'], severity: 90 },
  ] }))
  for (const extra of ['', ' decline']) {
    const e = a.call('shell' + extra, 'pwsh')
    e.arguments = { command: "Set-Content draft.txt 'first'; Add-Content draft.txt 'review'" }
    assert.equal((await a.pre(e)).kind, 'ask')
    await a.dispatch(e)
    writeFileSync(a.file, 'first\nreview' + extra)
    assert.equal((await a.post(e)).kind, extra ? 'block' : 'accept')
    const { recent, stats } = await a.status()
    assert.equal(stats.quarantined, extra ? 1 : 0)
    if (extra) assert(existsSync(recent[1].quarantineFile))
    else assert.equal(recent[1].afterScore, 50)
  }
})
