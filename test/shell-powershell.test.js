import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { EOL, tmpdir } from 'node:os'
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
  let id = 0
  apply({ on: (name, hook) => hooks.set(name, hook), tools: { register() {} }, logger: { warn() {}, info() {} } },
    { audit: false, integrity: false, quarantine: false, notify: false, ...config })
  return {
    cwd,
    write: file => writeFileSync(join(cwd, file), 'hello'),
    async pre(command, expected = 'allow') {
      const exec = { name: 'pwsh', callId: 'pwsh-' + ++id, agent: { session: { header: { cwd } } }, arguments: { command } }
      const result = await hooks.get('tools/pre-execute')(exec, () => ({ kind: 'allow' }))
      assert.equal(result.kind, expected, result.reason)
      return (result = {}) => hooks.get('tools/post-execute')(exec, result, () => ({ kind: 'accept' }))
    },
  }
}

for (const [command, target] of [
  ["Set-Content -LiteralPath 'Jack''s notes.txt' -Value 'hello'", "Jack's notes.txt"],
  ["Set-Content -LiteralPath 'notes[1].txt' -Value hello", 'notes[1].txt'],
  ['Set-Content -LiteralPath "notes[2].txt" -Value hello', 'notes[2].txt'],
  ['Set-Content -LiteralPath notes[3].txt -Value hello', 'notes[3].txt'],
  ["Copy-Item -LiteralPath 'notes, 1.txt' -Destination folder", join('folder', 'notes, 1.txt')],
  ["Copy-Item -LiteralPath 'notes[1].txt' -Destination folder", join('folder', 'notes[1].txt')],
  ['Copy-Item -Path folder/draft.txt', 'draft.txt'],
  ['Move-Item folder/draft.txt', 'draft.txt'],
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

for (const command of [
  "Set-Content -Path 'notes[1].txt' hello",
  'Set-Content -LiteralPath "notes[$index].txt" hello',
  "Copy-Item -LiteralPath 'first.txt','second.txt' -Destination folder",
]) {
  test('keeps ambiguous PowerShell targets unresolved for ' + command, async t => {
    const { pre } = fixture(t)
    await pre(command, 'ask')
  })
}

for (const verb of ['Copy-Item', 'Move-Item']) {
  test(verb + ' verifies the file inside a newly declared directory', async t => {
    const { cwd, pre, write } = fixture(t)
    const command = 'New-Item -ItemType Directory -Path drafts; ' + verb + ' -Path seed.txt -Destination ./drafts/'
    const target = join('drafts', 'seed.txt')
    const failure = await (await pre(command))()
    assert.equal(failure.kind, 'block')
    assert.ok(failure.feedback[0].text.includes(target))
    const success = await pre(command)
    mkdirSync(join(cwd, 'drafts'))
    write(target)
    assert.equal((await success()).kind, 'accept')
  })
}

test('a preview or a later removal does not establish a directory', async t => {
  const { cwd } = fixture(t)
  for (const suffix of [' -WhatIf', '; Remove-Item drafts']) {
    const command = 'New-Item -ItemType Directory -Path drafts' + suffix + '; Copy-Item seed.txt drafts'
    assert.equal(extractShellWrites('pwsh', { command }, cwd).unknown[0].path, 'drafts')
  }
})

test('a destination already on disk as a file takes precedence over a planned directory', async t => {
  const { cwd, write } = fixture(t)
  write('drafts')
  const command = 'New-Item -ItemType Directory -Path drafts; Copy-Item seed.txt drafts'
  assert.equal(extractShellWrites('pwsh', { command }, cwd).unknown[0].path, 'drafts')
})

const start = 'Set-Content -Path temp.txt -Value hello; '
const move = 'Move-Item -Path temp.txt -Destination final.txt'
const rename = 'Rename-Item -Path temp.txt -NewName final.txt'

test('a move into a newly created directory still requires the final file', async t => {
  const { cwd, pre, write } = fixture(t)
  const command = start + 'New-Item -Path . -Name drafts -ItemType Directory; Move-Item temp.txt drafts'
  const final = join('drafts', 'temp.txt')
  const failure = await (await pre(command))()
  assert.equal(failure.kind, 'block')
  assert.ok(failure.feedback[0].text.includes(final))
  const success = await pre(command)
  mkdirSync(join(cwd, 'drafts'))
  write(final)
  assert.equal((await success()).kind, 'accept')
})

test('a rename checks the new name in the original parent directory', async t => {
  const { pre, write } = fixture(t)
  const command = "Set-Content folder/temp.txt hello; Rename-Item -LiteralPath folder/temp.txt -NewName 'final notes.txt'"
  const failure = await (await pre(command))()
  assert.equal(failure.kind, 'block')
  const final = join('folder', 'final notes.txt')
  assert.ok(failure.feedback[0].text.includes(final))
  const success = await pre(command)
  write(final)
  assert.equal((await success()).kind, 'accept')
})

test('a standalone rename verifies a pre-existing file in its original parent, but skips directories and previews', async t => {
  const { pre, cwd, write } = fixture(t)
  const command = "Rename-Item -LiteralPath 'folder/original.txt' -NewName final.txt"
  write(join('folder', 'original.txt'))
  const failure = await (await pre(command))()
  assert.equal(failure.kind, 'block')
  assert.ok(failure.feedback[0].text.includes(join('folder', 'final.txt')))
  await pre(command.replace('final.txt', 'final.ps1'), 'ask')
  assert.equal(extractShellWrites('pwsh', { command: command + ' -WhatIf' }, cwd), null)
  assert.equal(extractShellWrites('pwsh', { command: 'Rename-Item folder archive' }, cwd), null)
  const post = await pre(command)
  renameSync(join(cwd, 'folder', 'original.txt'), join(cwd, 'folder', 'final.txt'))
  assert.equal((await post()).kind, 'accept')
})

test('a rename retains the final extension check and requires a new destination', async t => {
  const { pre, write } = fixture(t)
  await pre(start + rename.replace('final.txt', 'final.ps1'), 'ask')
  write('final.txt')
  const failure = await (await pre(start + rename + ' -Force'))()
  assert.equal(failure.kind, 'block')
  assert.ok(failure.feedback[0].text.includes('temp.txt'))
})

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

const replace = "Set-Content -Path temp.txt -Value 'updated'; " + move + ' -Force'

for (const [description, command, bytes] of [
  ['platform newline', replace, 'updated' + EOL],
  ['UTF-16LE with BOM', replace.replace("'updated'", "'更新' -Encoding Unicode"), Buffer.from('\uFEFF更新' + EOL, 'utf16le')],
  ['UTF-8 with BOM', replace.replace("'updated'", "'更新' -Encoding utf8BOM"), '\uFEFF更新' + EOL],
  ['UTF-8 without newline', replace.replace("'updated'", "'更新' -Encoding utf8NoBOM -NoNewline"), '更新'],
]) {
  test('literal replacement requires a new regular file with exact bytes: ' + description, async t => {
    const { cwd, pre, write } = fixture(t)
    write('final.txt')
    const post = await pre(command)
    writeFileSync(join(cwd, 'temp.txt'), bytes)
    renameSync(join(cwd, 'temp.txt'), join(cwd, 'final.txt'))
    assert.equal((await post()).kind, 'accept')
  })
}

for (const [description, command, outcome] of [
  ['original already matches', replace, 'unchanged'],
  ['in-place edit matches', replace, 'in-place'],
  ['wrong replacement bytes', replace, 'different'],
  ['missing force', replace.replace(' -Force', ''), 'moved'],
  ['unsupported encoding', replace.replace("'updated'", "'updated' -Encoding ascii"), 'moved'],
  ['encoding mismatch', replace.replace("'updated'", "'updated' -Encoding unicode"), 'different'],
  ['a third command', replace + '; Write-Output done', 'moved'],
  ['a different directory', replace.replaceAll('temp.txt', 'folder/temp.txt'), 'moved'],
  ['an existing temporary file', replace, 'existing-source'],
]) {
  test('existing destination still blocks an unproven replacement: ' + description, async t => {
    const { cwd, pre } = fixture(t)
    const final = join(cwd, 'final.txt')
    const temp = join(cwd, command.includes('folder/') ? 'folder/temp.txt' : 'temp.txt')
    const text = 'updated' + EOL
    writeFileSync(final, outcome === 'unchanged' ? text : 'earlier')
    if (outcome === 'existing-source') writeFileSync(temp, 'previous')
    const post = await pre(command)
    if (outcome === 'in-place') writeFileSync(final, text)
    if (['moved', 'different', 'existing-source'].includes(outcome)) {
      writeFileSync(temp, outcome === 'different' ? 'wrong' : text)
      renameSync(temp, final)
    }
    const failure = await post()
    assert.equal(failure.kind, 'block')
    assert.ok(failure.feedback[0].text.includes(outcome === 'different' ? 'final.txt' : 'temp.txt'))
  })
}

test('a failed command does not compare an old destination with the proposed replacement', async t => {
  const { pre, write } = fixture(t)
  write('final.txt')
  const post = await pre(replace)
  assert.equal((await post({ isError: true })).kind, 'accept')
})

for (const [scenario, action, config] of [
  ['a copy', 'Copy-Item temp.txt final.txt'],
  ['a preview', move + ' -WhatIf'],
  ['a rename preview', rename + ' -WhatIf'],
  ['a disabled rename check', rename, { shellChecks: { copy: false } }],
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
