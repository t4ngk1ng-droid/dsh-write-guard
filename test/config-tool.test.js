import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { execFile } from 'node:child_process'
import { promisify } from 'node:util'

import { apply } from '../index.js'

function mount(extra = {}, home = mkdtempSync(join(tmpdir(), 'wg-cfg-'))) {
  const previous = process.env.DSH_HOME
  process.env.DSH_HOME = home
  const tools = new Map()
  const hooks = new Map()
  apply(
    {
      on: (e, h) => hooks.set(e, h),
      logger: { warn() {}, info() {} },
      tools: { register: (tool) => tools.set(tool.name, tool) },
    },
    { audit: false, integrity: false, quarantine: false, notify: false, ...extra },
  )
  return {
    home,
    tools,
    hooks,
    restore() {
      if (previous === undefined) delete process.env.DSH_HOME
      else process.env.DSH_HOME = previous
      rmSync(home, { recursive: true, force: true })
    },
  }
}

const decide = async (hook, command, name = 'pwsh') => {
  let allowed = false
  const result = await hook(
    { name, callId: 'c1', agent: { session: { header: { cwd: 'C:\w' } } }, arguments: { command } },
    () => {
      allowed = true
      return { kind: 'allow' }
    },
  )
  return allowed ? 'allow' : result.kind
}

test('write_guard_config lists switches when called with no arguments', async (t) => {
  const m = mount()
  t.after(m.restore)
  const tool = m.tools.get('write_guard_config')
  assert.ok(tool, 'tool registered')
  const result = await tool.execute({}, {})
  assert.equal(result.config.mode, 'enforce')
  assert.ok(result.available['Shell 写入'].includes('shellChecks'))
})

test('a runtime switch takes effect immediately and persists', async (t) => {
  const m = mount()
  t.after(m.restore)
  const tool = m.tools.get('write_guard_config')
  const hook = m.hooks.get('tools/pre-execute')
  assert.equal(await decide(hook, 'tar -xzf a.tgz'), 'ask')

  const changed = await tool.execute({ set: { shellChecks: { extract: false } } }, {})
  assert.equal(changed.ok, true)
  assert.equal(await decide(hook, 'tar -xzf a.tgz'), 'allow')

  const saved = JSON.parse(readFileSync(join(m.home, 'write-guard', 'config.json'), 'utf8'))
  assert.deepEqual(saved.shellChecks, { extract: false })
})

test('saved and live settings agree only after restart for mount-time services', async (t) => {
  const m = mount()
  t.after(m.restore)
  const tool = m.tools.get('write_guard_config')
  const status = m.tools.get('write_guard_status')
  const saved = await tool.execute({ set: { audit: true, maxVerifyBytes: 1024, askThreshold: 45 } })
  assert.equal(saved.applied, 'restart-required')
  assert.equal(saved.config.audit, true)
  assert.equal(saved.effective.audit, false)
  assert.equal(saved.effective.maxVerifyBytes, 8 * 1024 * 1024)
  assert.equal(saved.effective.thresholds.ask, 45)
  assert.deepEqual(saved.pendingRestart, ['audit', 'maxVerifyBytes'])
  assert.match(tool.output.render({}, saved)[0].text, /重启.*audit.*maxVerifyBytes/)
  const current = await status.execute({})
  assert.equal(current.auditFile, '')
  assert.deepEqual(current.pendingRestart, saved.pendingRestart)
  assert.match(status.output.render({}, current)[0].text, /重启.*audit/)
  const restarted = mount({}, m.home)
  const live = await restarted.tools.get('write_guard_config').execute({})
  assert.deepEqual(live.pendingRestart, [])
  assert.equal(live.effective.audit, true)
  assert.equal(live.effective.maxVerifyBytes, 1024)
  const cleared = await tool.execute({ clear: ['audit', 'maxVerifyBytes'] })
  assert.deepEqual(cleared.pendingRestart, [])
  assert.equal(cleared.applied, 'immediately')
})

test('independent plugin instances merge updates into the latest on-disk overrides', async (t) => {
  const first = mount()
  t.after(first.restore)
  const second = mount({}, first.home)
  const save = (m, set) => m.tools.get('write_guard_config').execute({ set })
  const replies = await Promise.all([
    save(first, { askThreshold: 45, shellChecks: { extract: false } }),
    save(second, { blockThreshold: 80, shellChecks: { tee: false } }),
  ])
  assert.ok(replies.every(reply => reply.ok))
  const read = () => JSON.parse(readFileSync(join(first.home, 'write-guard', 'config.json'), 'utf8'))
  assert.deepEqual(read(), {
    askThreshold: 45,
    blockThreshold: 80,
    shellChecks: { extract: false, tee: false },
  })
  const child = [
    'const { apply } = await import(process.argv[1])',
    'const tools = new Map()',
    'apply({ on() {}, tools: { register(tool) { tools.set(tool.name, tool) } } }, { audit: false, integrity: false })',
    "const result = await tools.get('write_guard_config').execute({ set: { entropyMinLength: 320 } })",
    'if (!result.ok) throw new Error(result.error)',
  ].join('\n')
  await promisify(execFile)(process.execPath, ['--input-type=module', '-e', child, new URL('../index.js', import.meta.url).href])
  const third = await save(first, { docPolicy: 'enforce' })
  assert.equal(third.ok, true)
  assert.equal(read().entropyMinLength, 320)
  assert.equal(read().docPolicy, 'enforce')
})

test('setting one category leaves the others alone', async (t) => {
  const m = mount()
  t.after(m.restore)
  const tool = m.tools.get('write_guard_config')
  await tool.execute({ set: { shellChecks: { extract: false } } }, {})
  const after = await tool.execute({ set: { shellChecks: { download: false } } }, {})
  assert.equal(after.config.shellChecks.extract, false)
  assert.equal(after.config.shellChecks.download, false)
  assert.equal(after.config.shellChecks.tee, true)
})

test('clear reverts an override to the shipped default', async (t) => {
  const m = mount()
  t.after(m.restore)
  const tool = m.tools.get('write_guard_config')
  await tool.execute({ set: { shellChecks: { extract: false } } }, {})
  const cleared = await tool.execute({ clear: ['shellChecks'] }, {})
  assert.equal(cleared.config.shellChecks.extract, true)
})

test('mode can be flipped at runtime', async (t) => {
  const m = mount()
  t.after(m.restore)
  const tool = m.tools.get('write_guard_config')
  const changed = await tool.execute({ set: { mode: 'dry-run' } }, {})
  assert.equal(changed.config.mode, 'dry-run')
})

test('an unreadable override file survives both a remount and failed updates', async (t) => {
  const m = mount()
  t.after(m.restore)
  const tool = m.tools.get('write_guard_config')
  await tool.execute({ set: { mode: 'dry-run' } })
  const file = join(m.home, 'write-guard', 'config.json')
  writeFileSync(file, '{not json')

  const remounted = mount({}, m.home).tools.get('write_guard_config')
  assert.equal((await remounted.execute({})).effective.mode, 'enforce')
  assert.equal((await tool.execute({ set: { askThreshold: 45 } })).ok, false)
  assert.equal((await tool.execute({})).effective.mode, 'dry-run')
  assert.equal(readFileSync(file, 'utf8'), '{not json')

  writeFileSync(file, '{}')
  const retry = await tool.execute({ set: { askThreshold: 45 } })
  assert.equal(retry.ok, true)
  assert.equal(retry.effective.mode, 'enforce')
})
