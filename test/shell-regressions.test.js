import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { EOL, tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { apply } from '../index.js'
import { patchPathKey, reconcilePatch } from '../lib/patch.js'
import { extractShellWrites } from '../lib/shell.js'

function fixture(t, config = {}) {
  const cwd = mkdtempSync(join(tmpdir(), 'wg-shell-regression-'))
  const old = process.env.DSH_HOME
  process.env.DSH_HOME = cwd
  const hooks = new Map(), tools = new Map()
  apply({ on: (event, handler) => hooks.set(event, handler), tools: { register: tool => tools.set(tool.name, tool) } },
    { audit: false, integrity: false, quarantine: false, notify: false, ...config })
  t.after(async () => {
    await hooks.get('dispose')?.()
    if (old === undefined) delete process.env.DSH_HOME
    else process.env.DSH_HOME = old
    rmSync(cwd, { recursive: true, force: true })
  })
  const agent = { session: { id: 'shell', header: { cwd } } }
  let id = 0
  return {
    cwd,
    status: () => tools.get('write_guard_status').execute({}, { agent }),
    write: (file, text = 'hello') => writeFileSync(join(cwd, file), text),
    async prepare(command, expected = 'allow') {
      const exec = { name: 'pwsh', agent, callId: String(++id), arguments: { command } }
      const result = await hooks.get('tools/pre-execute')(exec, () => ({ kind: 'allow' }))
      assert.equal(result.kind, expected, result.reason)
      return () => hooks.get('tools/post-execute')(exec, {}, () => ({ kind: 'accept' }))
    },
  }
}

for (const [command, files, approval = 'allow'] of [
  ["Set-Content -Path week1.txt,week2.txt -Value 'March'", ['week1.txt', 'week2.txt']],
  ["Set-Content -LiteralPath '一, 组.txt', '二组.txt' -Value '已阅'", ['一, 组.txt', '二组.txt']],
  ["Add-Content 'Jack''s, one.txt' , two.txt 'a,b'", ["Jack's, one.txt", 'two.txt']],
  ["Copy-Item -Path west.txt,east.txt -Destination folder", ['west.txt', 'east.txt'].map(f => join('folder', f)), 'ask'],
  ["Copy-Item -LiteralPath '一.txt', '二[2].txt' -Destination folder", ['一.txt', '二[2].txt'].map(f => join('folder', f)), 'ask'],
  ["Copy-Item file.txt '月报, 三月'", [join('月报, 三月', 'file.txt')]],
  ["'收件' | Tee-Object -LiteralPath '回执[3].txt' | Out-Null", ['回执[3].txt'], 'ask'],
  ["Set-Content -LiteralPath '记录 (周一).txt' -Value '上午'", ['记录 (周一).txt']],
]) {
  test('every literal file requires readback for ' + command, async t => {
    const { cwd, prepare, status, write } = fixture(t)
    mkdirSync(join(cwd, 'folder'))
    mkdirSync(join(cwd, '月报, 三月'))
    const { known, unknown } = extractShellWrites('pwsh', { command }, cwd)
    const writes = [...known, ...unknown]
    assert.deepEqual(writes.map(w => w.path), files)
    assert.ok(writes.every(w => !w.dynamic))
    const missing = await prepare(command, approval)
    for (const path of files.slice(0, -1)) write(path)
    const failure = await missing()
    assert.equal(failure.kind, 'block')
    assert.ok(failure.feedback[0].text.includes(files.at(-1)))
    const success = await prepare(command, approval)
    write(files.at(-1))
    assert.equal((await success()).kind, 'accept')
    assert.equal((await status()).stats.verified, files.length * 2)
  })
}

test('a dynamic sibling keeps its approval while literal siblings still require readback', async t => {
  const { prepare, status } = fixture(t)
  const finish = await prepare('Set-Content -Path one.txt,$other -Value ok', 'ask')
  assert.equal((await finish()).kind, 'block')
  const { recent } = await status()
  assert.deepEqual(recent.map(r => r.outcome).sort(), ['dynamic', 'missing'])
})

test('commas within PowerShell indexes and expressions do not invent file targets', () => {
  for (const expression of ['$files[0,1]', "@('a','b')", '$($x,$y)', '"$folder/report[1].txt"']) {
    const command = 'Set-Content -LiteralPath one.txt,' + expression + ',two.txt -Value ok'
    const { known } = extractShellWrites('pwsh', { command })
    assert.deepEqual(known.map(w => w.dynamic), [false, true, false])
    assert.deepEqual(known.filter(w => !w.dynamic).map(w => w.path), ['one.txt', 'two.txt'])
  }
})

test('the second literal receives the same content and full path policy', async t => {
  const { prepare } = fixture(t, { scriptPolicy: 'deny' })
  const command = "Set-Content -LiteralPath:'data.txt', 'entry.ps1' -Value 'one,two'"
  assert.deepEqual(extractShellWrites('pwsh', { command }).known.map(w => w.content), ['one,two', 'one,two'])
  await prepare(command, 'deny')
  assert.equal(extractShellWrites('pwsh', { command: command + ' -WhatIf' }), null)
})

test('a planned directory with another spelling follows actual filesystem case sensitivity', async t => {
  const { prepare, cwd, write, status } = fixture(t)
  const command = 'New-Item -Path Reports -ItemType Directory | Out-Null; Copy-Item input.txt reports'
  const finish = await prepare(command, 'ask')
  mkdirSync(join(cwd, 'Reports'))
  write(existsSync(join(cwd, 'reports')) ? join('Reports', 'input.txt') : 'reports')
  assert.equal((await finish()).kind, 'accept')
  assert.equal((await status()).stats.verified, 1)
})

for (const move of ['Move-Item -Path note.tmp -Destination note.txt', 'Rename-Item -Path note.tmp -NewName note.txt']) {
  const command = "Set-Content -Path note.tmp -Value 'first'; " + move + "; Add-Content -Path note.txt -Value 'second'"
  test(move + ' followed by an append verifies both original and appended bytes', async t => {
    const { prepare, write, status } = fixture(t)
    const finish = await prepare(command)
    write('note.txt', 'first' + EOL + 'second' + EOL)
    assert.equal((await finish()).kind, 'accept')
    assert.ok((await status()).recent.some(r => r.target === 'note.txt' && r.outcome === 'ok'))
  })
  test(move + ' cannot be inferred merely from a file created by Add-Content', async t => {
    const { prepare, write, status } = fixture(t)
    const finish = await prepare(command)
    write('note.txt', 'second' + EOL)
    assert.equal((await finish()).kind, 'block')
    assert.equal((await status()).stats.tampered, 1)
  })
  test(move + ' with an append cannot use an already present file as evidence', async t => {
    const { prepare, write } = fixture(t)
    write('note.txt', 'first' + EOL + 'second' + EOL)
    const failure = await (await prepare(command))()
    assert.equal(failure.kind, 'block')
    assert.ok(failure.feedback[0].text.includes('note.tmp'))
  })
}

test('patch identity normalizes path separators, but case changes require filesystem evidence', t => {
  const { cwd, write } = fixture(t)
  const keyFor = patchPathKey()
  assert.notEqual(keyFor(cwd, 'Tea.txt'), keyFor(cwd, 'tea.txt'))
  write('Tea.txt')
  const aliases = existsSync(join(cwd, 'tea.txt'))
  if (!aliases) write('tea.txt', 'different')
  for (const [path, same] of [['./Tea.txt', true], ['tea.txt', aliases]]) {
    const infos = [resolve(cwd, 'Tea.txt').replaceAll('\\', '/'), resolve(cwd, path)].map((absPath, index) =>
      ({ cwd, absPath, patch: { index, kind: index ? 'update' : 'add' } }))
    reconcilePatch(infos, { value: { phase: 'commit', operations: [null, { index: 1, status: 'completed' }] } })
    assert.equal(!!infos[0].skip, same)
    assert.equal(infos[1].skip, undefined)
  }
})

test('an incomplete or conflicting patch report cannot suppress the first hash check', t => {
  const { cwd } = fixture(t)
  const failed = { index: 1, status: 'failed' }
  for (const operations of [[null], [failed], [failed, { index: 1, status: 'completed' }]]) {
    const infos = [0, 1].map(index => ({ cwd, absPath: join(cwd, 'note.txt'), patch: { index } }))
    reconcilePatch(infos, { value: { phase: 'commit', operations } })
    assert.equal(infos[0].skip, undefined)
  }
})
