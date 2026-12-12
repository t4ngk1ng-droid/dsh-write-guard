import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { apply } from '../index.js'
import { createActivity } from '../lib/activity.js'

function setup(t, profile = {}) {
  const cwd = mkdtempSync(join(tmpdir(), 'wg-activity-'))
  const prev = process.env.DSH_HOME
  process.env.DSH_HOME = cwd
  const hooks = new Map(), tools = new Map()
  let route, rejection, seq = 0
  const services = {
    connection: { requestRejection() { return rejection } },
    webServer: { register(value) { route = value } },
  }
  apply({
    on: (key, fn) => hooks.set(key, fn),
    tools: { register: tool => tools.set(tool.name, tool) },
    get: name => services[name],
  }, { integrity: false, audit: false, quarantine: false, ...profile })
  t.after(async () => {
    await hooks.get('dispose')()
    if (prev === undefined) delete process.env.DSH_HOME
    else process.env.DSH_HOME = prev
    rmSync(cwd, { recursive: true, force: true })
  })
  const agent = id => ({ session: { id, header: { cwd } } })
  return {
    cwd,
    status: (args = {}, id = 'a', root = cwd) => tools.get('write_guard_status').execute(args, { agent: { session: { id, header: { cwd: root } } } }),
    config: set => tools.get('write_guard_config').execute({ set }),
    write: (file, body) => writeFileSync(join(cwd, file), body),
    async pre(name, args, id = 'a') {
      const exec = { name, agent: agent(id), callId: String(++seq), arguments: args }
      const before = await hooks.get('tools/pre-execute')(exec, () => ({ kind: 'allow' }))
      const post = (result = {}, next = () => ({ kind: 'accept' })) => hooks.get('tools/post-execute')(exec, result, next)
      return { before, post }
    },
    async view(code) {
      rejection = code
      let payload
      const res = { setHeader() {}, end(text) { payload = text } }
      await route.handler({ method: 'GET' }, res)
      assert.equal(res.statusCode, code ?? 200)
      return payload && JSON.parse(payload).activity
    },
  }
}

const input = ['*** Begin Patch', '*** Add File: first.ps1', '+# one',
  '*** Add File: second.ps1', '+# two', '*** Add File: third.txt', '+note', '*** End Patch'].join('\n')

test('approval counts calls, review counts targets, rehearsal counts neither as an actual request', async t => {
  const app = setup(t)
  const { before, post } = await app.pre('apply_patch', { input })
  assert.equal(before.kind, 'ask')
  assert.match(before.displayReason.zh, /3 个目标，2 个需复核/)
  assert.match(before.displayReason.en, /2 of 3/)
  await post({ isError: true, error: { info: { name: 'ApprovalError', code: 'APPROVAL_CANCELLED' } } })
  await app.config({ mode: 'dry-run' })
  const trial = await app.pre('apply_patch', { input })
  assert.equal(trial.before.kind, 'allow')
  app.write('first.ps1', '# one\n')
  app.write('second.ps1', '# two\n')
  app.write('third.txt', 'note\n')
  assert.equal((await trial.post()).kind, 'accept')
  const { counts, rows } = await app.view()
  for (const mode of ['enforce', 'dry-run']) {
    assert.equal(counts[mode].targets, 3)
    assert.equal(counts[mode].ask, 2)
  }
  assert.equal(counts.enforce.requests, 1)
  assert.equal(counts.enforce.skipped, 3)
  assert.equal(counts['dry-run'].requests, 0)
  assert.equal(counts['dry-run'].checked, 3)
  assert.deepEqual(rows.map(row => row.outcome), ['ok', 'ok', 'ok', 'not-run', 'not-run', 'not-run'])
})

test('configuration route exposes only safe summaries, and only after the trust check', async t => {
  const app = setup(t)
  app.write('write-guard.rules.json', JSON.stringify({ rules: [
    { id: 'private-tag', severity: 44, title: 'private-title', patterns: ['private-marker'] },
  ] }))
  const { before, post } = await app.pre('edit', { file_path: 'private-file.txt', old_string: '旧', new_string: 'private-marker' }, 'private-session')
  assert.equal(before.kind, 'ask')
  app.write('private-file.txt', 'private-marker')
  await post()
  const web = await app.view()
  assert.ok(!JSON.stringify(web).includes('private-'))
  assert.ok(!JSON.stringify(web).includes('旧'))
  assert.ok(!JSON.stringify(web).includes('wg-activity-'))
  assert.equal(web.rows[0].before, 3)
  assert.equal(web.rows[0].bytes, 14)
  assert.deepEqual(web.rows[0].reasons, ['项目规则'])
  assert.equal(await app.view(403), undefined)
  const recordId = web.rows[0].id
  assert.deepEqual((await app.status({ recordId })).recent, [])
  assert.deepEqual((await app.status({ recordId }, 'private-session', join(app.cwd, 'other'))).recent, [])
  const found = (await app.status({ recordId }, 'private-session')).recent
  assert.equal(found[0].target, 'private-file.txt')
  assert.equal(found[0].outcome, 'ok')
})

test('proposed patch summary ignores context and does not forward replacement text', async t => {
  const app = setup(t)
  const patch = ['*** Begin Patch', '*** Update File: sample.ps1', '@@', ' context', '-old-fragment',
    '+new-fragment', '+second-fragment', ' more context', '*** End Patch'].join('\n')
  const { before } = await app.pre('apply_patch', { input: patch })
  assert.match(before.displayReason.zh, /\+2 −1/)
  const { rows: [row] } = await app.view()
  assert.deepEqual([row.added, row.removed], [2, 1])
  assert.doesNotMatch(JSON.stringify(row), /context|fragment|sample/)
})

test('actual readback failures are distinct from skipped checks and from simulated blocks', async t => {
  const app = setup(t, { maxVerifyBytes: 1024 })
  const prepare = () => app.pre('write', { file_path: 'notes.txt', content: 'one' })
  const first = await prepare()
  assert.equal((await first.post()).kind, 'block')
  await app.config({ mode: 'dry-run' })
  const second = await prepare()
  app.write('notes.txt', 'x'.repeat(1025))
  assert.equal((await second.post()).kind, 'accept')
  const third = await prepare()
  await third.post({}, () => ({ kind: 'block' }))
  const { counts, rows } = await app.view()
  assert.equal(counts.enforce.checked, 0)
  assert.equal(counts.enforce.issues, 1)
  assert.equal(counts['dry-run'].issues, 1)
  assert.equal(counts['dry-run'].skipped, 1)
  assert.deepEqual(rows.map(row => [row.outcome, row.blocked]), [['interrupted', false], ['oversize', false], ['missing', true]])
})

test('a risk increase retains before and after scores without sending the custom rule to the browser', async t => {
  const app = setup(t, { verifyPolicy: 'audit' })
  app.write('write-guard.rules.json', JSON.stringify({ rules: [
    { id: 'draft-policy', severity: 87, patterns: ['weekly report'] },
  ] }))
  const { post } = await app.pre('edit', { file_path: 'report.txt', new_string: 'report' })
  app.write('report.txt', 'weekly report')
  assert.equal((await post()).kind, 'accept')
  const { rows: [row] } = await app.view()
  assert.equal(row.outcome, 'rescan')
  assert.equal(row.score, 0)
  assert.equal(row.afterScore, 87)
  assert.deepEqual(row.afterReasons, ['项目规则'])
  assert.equal(row.blocked, false)
  const status = await app.status({ recordId: row.id })
  assert.equal(status.recent[0].afterScore, 87)
  assert.equal(status.recent[0].blocked, false)
})

test('different anonymous sessions with the same workspace cannot see one another’s file names', async t => {
  const app = setup(t)
  await app.pre('write', { file_path: 'private-note.txt', content: 'draft' }, null)
  assert.deepEqual((await app.status({}, null)).recent, [])
})

test('history is bounded, counts outlive the visible rows and status snapshots are independent', async t => {
  const app = setup(t, { verifyWrites: false })
  for (let i = 0; i < 55; i++) await app.pre('write', { file_path: 'readme.txt', content: 'draft' })
  const { rows, counts } = await app.view()
  assert.equal(rows.length, 50)
  assert.equal(rows.at(-1).id, 6)
  assert.equal(counts.enforce.skipped, 55)
  assert.deepEqual((await app.status({ recordId: 2 })).recent, [])
  const exposed = await app.status()
  exposed.activityCounts.enforce.skipped = 0
  assert.equal((await app.status()).activityCounts.enforce.skipped, 55)
})

test('audit errors never expose raw error text, and finishing a row twice is harmless', () => {
  const ledger = createActivity()
  const row = ledger.start({ decision: 'allow', target: 'notes.txt', source: 'tool', tool: 'write' })
  ledger.finish(row, 'ok')
  ledger.finish(row, 'missing')
  const view = ledger.snapshot({ failed: 1, lastError: '/private/home/write-guard/audit.jsonl' })
  assert.equal(view.audit.activeError, true)
  assert.ok(!JSON.stringify(view).includes('/private'))
  assert.equal(view.counts.enforce.checked, 1)
  assert.equal(view.counts.enforce.issues, 0)
})
