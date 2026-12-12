import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { apply } from '../index.js'
import { extractShellWrites } from '../lib/shell.js'

function fixture(t, config = {}) {
  const cwd = mkdtempSync(join(tmpdir(), 'wg-pwsh-'))
  const home = process.env.DSH_HOME
  process.env.DSH_HOME = cwd
  t.after(() => {
    if (home === undefined) delete process.env.DSH_HOME
    else process.env.DSH_HOME = home
    rmSync(cwd, { recursive: true, force: true })
  })
  mkdirSync(join(cwd, 'folder'))
  const hooks = new Map()
  apply({ on: (name, hook) => hooks.set(name, hook), tools: { register() {} }, logger: { warn() {}, info() {} } },
    { audit: false, integrity: false, quarantine: false, notify: false, ...config })
  return {
    cwd,
    write: file => writeFileSync(join(cwd, file), 'hello'),
    async pre(command, expected = 'allow') {
      const exec = { name: 'pwsh', callId: 'pwsh', agent: { session: { header: { cwd } } }, arguments: { command } }
      const result = await hooks.get('tools/pre-execute')(exec, () => ({ kind: 'allow' }))
      assert.equal(result.kind, expected, result.reason)
      return () => hooks.get('tools/post-execute')(exec, {}, () => ({ kind: 'accept' }))
    },
  }
}

for (const [command, target] of [
  ["Set-Content -LiteralPath 'Jack''s notes.txt' -Value 'hello'", "Jack's notes.txt"],
  ["New-Item -Path folder -Name 'Jack''s notes.txt' -ItemType File -Value hello", join('folder', "Jack's notes.txt")],
  ['New-Item -Name target.txt -Value hello', 'target.txt'],
  ['Copy-Item -Path seed.txt -Destination folder', join('folder', 'seed.txt')],
  ['Move-Item -LiteralPath seed.txt -Destination folder', join('folder', 'seed.txt')],
  ['Copy-Item seed.txt folder/renamed.txt', 'folder/renamed.txt'],
]) {
  test('PowerShell reads back the actual file for ' + command, async t => {
    const { cwd, write, pre } = fixture(t)
    const { known, unknown } = extractShellWrites('pwsh', { command }, cwd)
    assert.deepEqual([...known, ...unknown].map(w => w.path), [target])
    const missing = await pre(command)
    const failure = await missing()
    assert.equal(failure.kind, 'block')
    assert.ok(failure.feedback[0].text.includes(target))
    const present = await pre(command)
    write(target)
    assert.equal((await present()).kind, 'accept')
  })
}

test('PowerShell single-quote decoding leaves double-quoted apostrophes alone', () => {
  const command = `Set-Content -LiteralPath "two''quotes.txt" -Value hello`
  assert.equal(extractShellWrites('powershell', { command }).known[0].path, "two''quotes.txt")
})

test('a file copied into a directory retains its suffix for policy', async t => {
  const { pre } = fixture(t)
  await pre('Copy-Item -Path example.ps1 -Destination folder', 'ask')
})

test('a directory with an unknown source name is not treated as a single file', async t => {
  const { cwd, pre } = fixture(t)
  const command = 'Copy-Item -Path $source -Destination folder'
  assert.equal(extractShellWrites('pwsh', { command }, cwd).unknown[0].dynamic, true)
  const post = await pre(command, 'ask')
  assert.equal((await post()).kind, 'accept')
})

const start = 'Set-Content -Path temp.txt -Value hello; '
const move = 'Move-Item -Path temp.txt -Destination final.txt'

test('only the intermediate file may be absent after a literal move', async t => {
  const { pre, write } = fixture(t)
  const missing = await pre(start + move)
  const failure = await missing()
  assert.equal(failure.kind, 'block')
  assert.ok(failure.feedback[0].text.includes('final.txt'))
  const present = await pre(start + move)
  write('final.txt')
  assert.equal((await present()).kind, 'accept')
})

test('an intermediate moved into a directory is checked under its new name', async t => {
  const { pre, write } = fixture(t)
  const post = await pre(start + 'Move-Item temp.txt folder')
  write(join('folder', 'temp.txt'))
  assert.equal((await post()).kind, 'accept')
})

test('an existing intermediate is still inspected after a move', async t => {
  const { cwd, pre, write } = fixture(t)
  const post = await pre(start + move)
  write('final.txt')
  mkdirSync(join(cwd, 'temp.txt'))
  assert.equal((await post()).kind, 'block')
})

test('a pre-existing destination cannot prove that a move took place', async t => {
  const { pre, write } = fixture(t)
  write('final.txt')
  const post = await pre(start + move + ' -Force')
  assert.equal((await post()).kind, 'block')
})

for (const [scenario, action, config] of [
  ['a copy', 'Copy-Item temp.txt final.txt'],
  ['a preview', move + ' -WhatIf'],
  ['a disabled copy check', move, { shellChecks: { copy: false } }],
  ['a later source write', move + '; Set-Content temp.txt hello'],
  ['a later destination write', move + '; Set-Content final.txt hello'],
]) {
  test(scenario + ' cannot excuse a missing write source', async t => {
    const { pre, write } = fixture(t, config)
    const post = await pre(start + action)
    write('final.txt')
    const failure = await post()
    assert.equal(failure.kind, 'block')
    assert.ok(failure.feedback[0].text.includes('temp.txt'))
  })
}
