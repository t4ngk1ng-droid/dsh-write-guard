import { test } from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { apply, inject } from '../index.js'

function setup(t, config = {}, extra = {}) {
  const cwd = mkdtempSync(join(tmpdir(), 'wg-exec-'))
  const old = process.env.DSH_HOME
  process.env.DSH_HOME = cwd
  const hooks = new Map(), tools = new Map()
  const auditFile = join(cwd, 'log.jsonl')
  apply({
    on: (e, f) => hooks.set(e, f),
    tools: { register: def => tools.set(def.name, def) },
    ...extra,
  }, { auditFile, integrity: false, quarantine: false, ...config })
  t.after(async () => {
    await hooks.get('dispose')?.()
    if (old === undefined) delete process.env.DSH_HOME
    else process.env.DSH_HOME = old
    rmSync(cwd, { recursive: true, force: true })
  })
  const agent = { session: { id: 'local', header: { cwd } } }
  const status = () => tools.get('write_guard_status').execute({}, { agent })
  let id = 0
  return {
    cwd, status, auditFile,
    set: set => tools.get('write_guard_config').execute({ set }, { agent }),
    write: (file, text) => writeFileSync(join(cwd, file), text),
    async logs() {
      await hooks.get('dispose')()
      return readFileSync(auditFile, 'utf8').trim().split('\n').map(line => JSON.parse(line))
    },
    async prepare(name, args, callId = String(++id)) {
      const exec = { agent, name, arguments: args, callId }
      const pre = await hooks.get('tools/pre-execute')(exec, async () => ({ kind: 'allow' }))
      const finish = (result = {}) => hooks.get('tools/post-execute')(exec, result, async () => ({ kind: 'accept' }))
      return { pre, finish }
    },
  }
}

test('no Web dependencies for core tools, late Web route uses a child scope, disposal flushes audit', async t => {
  assert.deepEqual(inject, ['tools'])
  let mount, cleanup, route
  const app = setup(t, {}, {
    inject(keys, fn) { assert.deepEqual(keys, ['webServer', 'connection']); mount = fn },
    effect(fn) { cleanup = fn() },
  })
  assert.equal(typeof mount, 'function')
  mount({ webServer: { register(r) { route = r } }, connection: { requestRejection: () => 403 } })
  assert.equal(route.path, '/dsh-write-guard/config')
  const res = { end() {} }
  await route.handler({ method: 'GET' }, res)
  assert.equal(res.statusCode, 403)
  await app.prepare('write', { file_path: 'note.txt', content: 'hello' })
  await cleanup()
  assert.equal(JSON.parse(readFileSync(app.auditFile, 'utf8')).target, 'note.txt')
})

for (const code of ['APPROVAL_REJECTED', 'APPROVAL_CANCELLED', 'APPROVAL_UNAVAILABLE', 'ABORTED_BEFORE_DISPATCH']) {
  test(code + ' preserves prior bytes and the host result', async t => {
    const app = setup(t)
    app.write('test.ps1', 'old')
    const { pre, finish } = await app.prepare('write', { file_path: 'test.ps1', content: 'new' })
    assert.equal(pre.kind, 'ask')
    const name = code.startsWith('APPROVAL_') ? 'ApprovalError' : 'AbortError'
    assert.equal((await finish({ isError: true, error: { info: { name, code } } })).kind, 'accept')
    assert.equal((await finish()).kind, 'accept')
    const { stats } = await app.status()
    assert.equal(stats.verified, 0)
    assert.equal(stats.tampered, 0)
    const row = (await app.logs()).at(-1)
    assert.equal(row.status, 'skipped')
    assert.equal(row.reason, code)
  })
}

test('a failure after dispatch still checks partial output', async t => {
  const app = setup(t)
  const { finish } = await app.prepare('write', { file_path: 'note.txt', content: 'hello' })
  app.write('note.txt', 'hel')
  const result = { isError: true, error: { info: { name: 'AbortError', code: 'ABORTED' } } }
  assert.equal((await finish(result)).kind, 'block')
  assert.equal((await app.status()).stats.tampered, 1)
})

test('turning off during a write consumes pending checks without a stale block', async t => {
  const app = setup(t)
  const { finish } = await app.prepare('write', { file_path: 'note.txt', content: 'hello' })
  assert.equal((await app.set({ mode: 'off' })).ok, true)
  assert.equal((await finish()).kind, 'accept')
  assert.equal((await app.set({ mode: 'enforce' })).ok, true)
  assert.equal((await finish()).kind, 'accept')
  assert.equal((await app.status()).stats.verified, 0)
})

test('dry-run verifies even when pre would deny, but never blocks, quarantines or requires a callId', async t => {
  const app = setup(t, { mode: 'dry-run', quarantine: true, scriptPolicy: 'deny' })
  const args = { file_path: 'draft.ps1', content: 'draft' }
  const { pre, finish } = await app.prepare('write', args)
  assert.equal(pre.kind, 'allow')
  app.write(args.file_path, 'other')
  assert.equal((await finish()).kind, 'accept')
  assert.equal((await app.prepare('write', args, '')).pre.kind, 'allow')
  assert.equal((await app.status()).stats.verified, 1)
  const row = (await app.logs()).find(r => r.event === 'write-verify')
  assert.equal(row.status, 'tampered')
  assert.equal(row.dryRun, true)
  assert.equal(existsSync(join(app.cwd, 'write-guard', 'quarantine')), false)
})

test('read-only rehearsal records a would-be rescan escalation without side effects', async t => {
  const app = setup(t, { mode: 'dry-run', quarantine: true })
  app.write('write-guard.rules.json', JSON.stringify({ rules: [{ id: 'review', severity: 99, patterns: ['weekly report'] }] }))
  const { finish } = await app.prepare('edit', { file_path: 'note.txt', new_string: 'report' })
  app.write('note.txt', 'weekly report')
  assert.equal((await finish()).kind, 'accept')
  const logs = await app.logs()
  const row = logs.find(r => r.event === 'write-rescan')
  assert.equal(row.decision, 'deny')
  assert.equal(row.dryRun, true)
  assert.equal(row.quarantineFile, undefined)
  assert.equal((await app.status()).stats.rescanBlocked, 0)
})

const input = '*** Begin Patch\n*** Add File: one.txt\n+first\n*** Add File: two.txt\n+second\n*** End Patch'
test('typed patch preflight refusals preserve the original error, other I/O failures still verify', async t => {
  const app = setup(t)
  app.write('one.txt', 'original')
  const info = { name: 'FsError', code: 'FS_NOT_OBSERVED' }
  const failed = message => ({ isError: true, error: { info, message } })
  const run = async result => (await app.prepare('apply_patch', { input })).finish(result)
  assert.equal((await run(failed('Patch rejected before any change (1 problems):'))).kind, 'accept')
  assert.equal((await app.status()).stats.verified, 0)
  assert.equal((await run(failed('I/O failure'))).kind, 'block')
})

test('apply_patch scans and verifies both files using official input', async t => {
  const app = setup(t)
  const { pre, finish } = await app.prepare('apply_patch', { input })
  assert.equal(pre.kind, 'allow')
  app.write('one.txt', 'first\n')
  app.write('two.txt', 'second\n')
  assert.equal((await finish()).kind, 'accept')
  assert.equal((await app.status()).stats.verified, 2)
  const logs = await app.logs()
  for (const event of ['write-decision', 'write-verify']) {
    assert.deepEqual(logs.filter(r => r.event === event).map(r => r.target), ['one.txt', 'two.txt'])
  }
})
test('each patch destination participates in the aggregate verdict', async t => {
  const app = setup(t, { scriptPolicy: 'deny' })
  const { pre } = await app.prepare('apply_patch', { input: input.replace('two.txt', 'two.ps1') })
  assert.equal(pre.kind, 'deny')
})
test('patch results separate skipped operations from a missing completed target', async t => {
  const app = setup(t)
  app.write('one.txt', 'first\n')
  const { finish } = await app.prepare('apply_patch', { input })
  const operations = [{ index: 0, status: 'completed' }, { index: 1, status: 'skipped' }]
  assert.equal((await finish({ value: { phase: 'commit', operations } })).kind, 'accept')
  assert.equal((await app.status()).stats.verified, 1)
  assert.equal((await (await app.prepare('apply_patch', { input })).finish()).kind, 'block')
})
test('patch moves verify destination contents and deletions expect absence', async t => {
  const app = setup(t)
  const patch = '*** Begin Patch\n*** Delete File: old.txt\n*** Update File: a.txt\n*** Move to: b.txt\n@@\n-a\n+b\n*** End Patch'
  const { finish } = await app.prepare('apply_patch', { patch })
  app.write('b.txt', 'b\n')
  assert.equal((await finish()).kind, 'accept')
  const second = await app.prepare('apply_patch', { patch })
  app.write('old.txt', 'still here')
  assert.equal((await second.finish()).kind, 'block')
  const logs = await app.logs()
  assert.ok(logs.some(r => r.target === 'b.txt' && r.status === 'ok'))
})

test('successive moves in a single patch retain the last completed target', async t => {
  const app = setup(t)
  const input = ['*** Begin Patch', '*** Add File: a.txt', '+alpha',
    '*** Update File: ./a.txt', '*** Move to: b.txt', '@@', '-alpha', '+beta',
    '*** Update File: b.txt', '*** Move to: c.txt', '@@', '-beta', '+gamma', '*** End Patch'].join('\r\n')
  const run = async status => {
    const { finish } = await app.prepare('apply_patch', { input })
    const operations = ['completed', 'completed', status].map((status, index) => ({ index, status }))
    return finish({ value: { phase: 'commit', operations } })
  }
  app.write('c.txt', 'gamma\n')
  assert.equal((await run('completed')).kind, 'accept')
  assert.equal((await run('skipped')).kind, 'block')
  app.write('b.txt', 'beta\n')
  assert.equal((await run('skipped')).kind, 'accept')
})

test('unresolved shell destinations are explicitly logged as not verified', async t => {
  const app = setup(t)
  const { pre, finish } = await app.prepare('pwsh', { command: 'Set-Location docs; Set-Content notes.txt hello' })
  assert.equal(pre.kind, 'ask')
  assert.equal((await finish()).kind, 'accept')
  assert.equal((await app.status()).stats.verified, 0)
  assert.equal((await app.logs()).at(-1).status, 'skipped')
})
