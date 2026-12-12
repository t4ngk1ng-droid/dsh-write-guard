/**
 * Benign workflow regression corpus. The plugin hooks are real. DSH and
 * approvals are simulated. --pwsh and --extra run only fixed local commands.
 *
 *   node scripts/check-workflows.mjs [--pwsh] [--json]
 *   node scripts/check-workflows.mjs --extra [--json]
 *
 * Run from a checkout. Exit nonzero on a changed verdict, a bad fixture,
 * unexpected readback coverage or an unavailable requested PowerShell.
 */
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { EOL, tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { parseArgs } from 'node:util'

const { values: options } = parseArgs({ options: {
  pwsh: { type: 'boolean' }, extra: { type: 'boolean' }, json: { type: 'boolean' }, help: { type: 'boolean', short: 'h' },
} })
if (options.help) {
  console.log('node scripts/check-workflows.mjs [--pwsh | --extra] [--json]\n' +
    'Runs 13 simulated host workflows by default. --pwsh adds 18 real local PowerShell 7 workflows.\n' +
    '--extra runs only 9 additional PowerShell cases, including known limitations. All asks simulate approval.')
  process.exit(0)
}

function write(id, file_path, content, expectedPre = 'allow') {
  return { id, name: 'write', args: { file_path, content }, files: { [file_path]: content }, expectedPre }
}

// Fixed one-line hunks. The simulated host writes the fixture's final state
// independently of how the plugin parses each patch or resolves its targets.
function patch(id, changes, expectedPre = 'allow') {
  const lines = ['*** Begin Patch'], before = {}, files = {}
  for (const [path, oldText, text, moveTo] of changes) {
    if (oldText === null) lines.push('*** Add File: ' + path)
    else {
      before[path] = oldText + '\n'
      lines.push('*** Update File: ' + path)
      if (moveTo) {
        files[path] = null
        lines.push('*** Move to: ' + moveTo)
      }
      lines.push('@@', '-' + oldText)
    }
    lines.push('+' + text)
    files[moveTo ?? path] = text + '\n'
  }
  lines.push('*** End Patch')
  return { id, name: 'apply_patch', args: { input: lines.join('\n') }, before, files, expectedPre, changes }
}

const host = [
  write('empty', 'scratch.txt', ''),
  write('markdown', 'folder/项目 记录.md', '# 进度\n\n已校对。\n'),
  write('json-crlf', 'settings.json', '{\r\n  "language": "zh-CN"\r\n}\r\n'),
  write('source', 'sum.js', 'export const sum = (a, b) => a + b\n'),
  write('script-comment', 'notes.ps1', '# Weekly summary\n', 'ask'),
  write('large-text', 'report.txt', 'Weekly report entry.\n'.repeat(26000), 'ask'),
  { id: 'edit', name: 'edit', args: { file_path: 'notes.md', old_string: '草稿', new_string: '已完成' },
    before: { 'notes.md': '# 状态\n草稿\n' }, files: { 'notes.md': '# 状态\n已完成\n' } },
  { id: 'edit-remove', name: 'edit', args: { file_path: 'list.txt', old_string: 'draft\n', new_string: '' },
    before: { 'list.txt': 'draft\nfinal\n' }, files: { 'list.txt': 'final\n' } },
  { id: 'replace', name: 'str_replace_editor', args: { command: 'str_replace', path: 'todo.txt', old_str: 'open', new_str: 'done' },
    before: { 'todo.txt': '1. open\n' }, files: { 'todo.txt': '1. done\n' } },
  patch('patch-add', [['first.txt', null, 'first'], ['folder/笔记.md', null, '# Notes']]),
  patch('patch-update', [['plan.md', 'draft', 'reviewed'], ['log.txt', null, 'done']]),
  patch('patch-move', [['draft.md', 'draft', 'reviewed', 'folder/final.md'], ['index.md', 'draft.md', 'folder/final.md']]),
  patch('patch-script', [['notes.md', null, 'Summary'], ['summary.ps1', null, '# Summary']], 'ask'),
]

// Check exact UTF-8 text including final newlines. A null entry must be absent.
// Unchanged inputs (such as the source of a copy) are checked separately.
const hello = 'hello' + EOL
const shell = [
  ['plain', "Set-Content -Path target.txt -Value 'hello'", { 'target.txt': hello }],
  ['unicode-space', "Set-Content -LiteralPath '测试 记录.txt' -Value 'hello'", { '测试 记录.txt': hello }],
  ['apostrophe', "Set-Content -LiteralPath 'Jack''s notes.txt' -Value 'hello'", { "Jack's notes.txt": hello }],
  ['append', "Add-Content -Path seed.txt -Value 'world'", { 'seed.txt': hello + 'world' + EOL }],
  ['pipe-out', "'hello' | Out-File -FilePath target.txt", { 'target.txt': hello }, 'ask'],
  ['pipe-tee', "'hello' | Tee-Object -FilePath target.txt", { 'target.txt': hello }, 'ask'],
  ['redirect', "Write-Output 'hello' > target.txt", { 'target.txt': hello }],
  ['new-full', "New-Item -Path folder/target.txt -ItemType File -Value 'hello'", { 'folder/target.txt': 'hello' }],
  ['new-folder-name', "New-Item -Path folder -Name target.txt -ItemType File -Value 'hello'", { 'folder/target.txt': 'hello' }],
  ['copy-full', 'Copy-Item -Path seed.txt -Destination folder/copy.txt', { 'folder/copy.txt': hello }],
  ['copy-folder', 'Copy-Item -Path seed.txt -Destination folder', { 'folder/seed.txt': hello }],
  ['move-full', 'Move-Item -LiteralPath seed.txt -Destination folder/move.txt', { 'folder/move.txt': hello, 'seed.txt': null }],
  ['move-folder', 'Move-Item -LiteralPath seed.txt -Destination folder', { 'folder/seed.txt': hello, 'seed.txt': null }],
  ['write-move', "Set-Content -Path temp.txt -Value 'hello'; Move-Item -Path temp.txt -Destination final.txt",
    { 'final.txt': hello, 'temp.txt': null }],
  ['write-copy', "Set-Content -Path temp.txt -Value 'hello'; Copy-Item -Path temp.txt -Destination final.txt",
    { 'final.txt': hello, 'temp.txt': hello }],
  ['write-append', "Set-Content -Path target.txt -Value 'hello'; Add-Content -Path target.txt -Value 'world'",
    { 'target.txt': hello + 'world' + EOL }],
  ['cd-write', "Set-Location folder; Set-Content -Path target.txt -Value 'hello'", { 'folder/target.txt': hello }, 'ask', ['folder/target.txt']],
  ['positional', "Set-Content target.txt 'hello'", { 'target.txt': hello }],
]

// Keep exploratory cases separate so the 18-case baseline stays comparable.
// Failures are reported as such, even for known parser limitations.
const extra = [
  ['replace-existing', "Set-Content -Path temp.txt -Value 'updated'; Move-Item -Path temp.txt -Destination seed.txt -Force",
    { 'temp.txt': null, 'seed.txt': 'updated' + EOL }],
  ['create-copy', 'New-Item -ItemType Directory -Path drafts; Copy-Item -Path seed.txt -Destination drafts',
    { 'drafts/seed.txt': hello }],
  ['create-move', 'New-Item -ItemType Directory -Path drafts; Move-Item -Path seed.txt -Destination drafts',
    { 'drafts/seed.txt': hello, 'seed.txt': null }],
  ['create-file', "New-Item -ItemType Directory -Path drafts; New-Item -Path drafts -Name note.txt -ItemType File -Value 'hello'",
    { 'drafts/note.txt': 'hello' }],
  ['literal-brackets', "Set-Content -LiteralPath 'notes[1].txt' -Value 'hello'", { 'notes[1].txt': hello }],
  ['comma-folder', "Set-Content -LiteralPath 'notes, 1.txt' -Value 'hello'; Copy-Item -LiteralPath 'notes, 1.txt' -Destination folder",
    { 'notes, 1.txt': hello, 'folder/notes, 1.txt': hello }],
  ['named-temp', "Set-Content -Path temp.txt -Value 'hello'; Rename-Item -Path temp.txt -NewName final.txt",
    { 'temp.txt': null, 'final.txt': hello }],
  ['default-copy', "Set-Content -Path folder/draft.txt -Value 'hello'; Copy-Item -Path folder/draft.txt",
    { 'folder/draft.txt': hello, 'draft.txt': hello }],
  ['copy-dotted', 'Copy-Item seed.txt -Destination ./folder/', { 'folder/seed.txt': hello }],
]

function pwsh(cwd, command) {
  const { PATH, SystemRoot, WINDIR, LANG, DSH_HOME } = process.env
  return execFileSync('pwsh', ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', "$ErrorActionPreference = 'Stop'; " + command], {
    cwd, windowsHide: true, encoding: 'utf8', timeout: 30000, stdio: ['ignore', 'pipe', 'pipe'],
    env: { PATH, SystemRoot, WINDIR, LANG, HOME: DSH_HOME, USERPROFILE: DSH_HOME, TEMP: DSH_HOME, TMP: DSH_HOME,
      TMPDIR: DSH_HOME, XDG_CACHE_HOME: DSH_HOME, XDG_CONFIG_HOME: DSH_HOME, XDG_DATA_HOME: DSH_HOME,
      POWERSHELL_TELEMETRY_OPTOUT: '1', POWERSHELL_UPDATECHECK: 'Off' },
  }).trim()
}

function execute(cwd, { name, args, changes }) {
  if (name === 'pwsh') pwsh(cwd, args.command)
  else if (name === 'write') writeFileSync(join(cwd, args.file_path), args.content)
  else if (name === 'apply_patch') {
    const operations = changes.map(([path, , text, moveTo], index) => {
      if (moveTo) renameSync(join(cwd, path), join(cwd, moveTo))
      writeFileSync(join(cwd, moveTo ?? path), text + '\n')
      return { index, status: 'completed' }
    })
    return { value: { phase: 'commit', operations } }
  } else {
    const file = join(cwd, args.file_path ?? args.path)
    const text = readFileSync(file, 'utf8').replace(args.old_string ?? args.old_str, args.new_string ?? args.new_str)
    writeFileSync(file, text)
  }
  return {}
}

async function run(root, hooks, tools, fixture) {
  const { id, name, args, files, before = {}, expectedPre = 'allow', expectedUnread = [] } = fixture
  const cwd = join(root, id)
  mkdirSync(join(cwd, 'folder'), { recursive: true })
  for (const [path, text] of Object.entries(before)) writeFileSync(join(cwd, path), text)
  const event = { name, arguments: args, callId: id, agent: { session: { id: 'benchmark', header: { cwd } } } }
  const status = () => tools.get('write_guard_status').execute({}, { agent: event.agent })
  const initial = await status()
  const newestId = Math.max(0, ...initial.recent.map(entry => entry.id))
  const pre = await hooks.get('tools/pre-execute')(event, async () => ({ kind: 'allow' }))
  const row = { id, name, command: name === 'pwsh' ? args.command : undefined, expectedPre, expectedUnread,
    pre: pre.kind, preReason: pre.reason, outputs: Object.keys(files).filter(path => files[path] !== null) }
  if (pre.kind === 'allow' || pre.kind === 'ask') {
    let result
    try {
      result = execute(cwd, fixture)
      row.mismatches = Object.entries({ ...before, ...files }).filter(([path, text]) => {
        const file = join(cwd, path)
        return text === null ? existsSync(file) : !existsSync(file) || readFileSync(file, 'utf8') !== text
      }).map(([path]) => path)
      row.correct = row.mismatches.length === 0
    } catch (error) {
      row.executionError = error.code ?? error.message
      result = { isError: true }
    }
    const post = await hooks.get('tools/post-execute')(event, result, async () => ({ kind: 'accept' }))
    row.post = post.kind
    row.postReason = post.feedback?.[0]?.text
  }
  // Cases are sequential. Limit observations to this call, even when several
  // fixtures use the same filename. A verification attempt alone proves nothing.
  const final = await status()
  row.attempts = final.stats.verified - initial.stats.verified
  row.checks = final.recent.filter(entry => entry.id > newestId).map(({ id, target, outcome }) =>
    ({ id, target: target.replaceAll('\\', '/'), outcome }))
  const covered = new Set(row.checks.filter(c => c.outcome === 'ok').map(c => c.target))
  row.unread = row.correct ? row.outputs.filter(path => !covered.has(path)) : []
  row.falseBlock = row.pre === 'deny' || (row.post === 'block' && row.correct === true)
  row.unexpectedAsk = row.pre === 'ask' && expectedPre === 'allow'
  row.passed = row.pre === row.expectedPre && row.post === 'accept' && row.correct === true &&
    JSON.stringify(row.unread) === JSON.stringify(row.expectedUnread)
  return row
}

function summarize(rows) {
  const count = predicate => rows.filter(predicate).length
  const finalFiles = rows.filter(r => r.correct).flatMap(r => r.outputs).length
  const unreadFiles = rows.flatMap(r => r.unread).length
  return {
    total: rows.length, passed: count(r => r.passed), correctOnDisk: count(r => r.correct),
    expectedAllow: count(r => r.expectedPre === 'allow'), expectedAsk: count(r => r.expectedPre === 'ask'),
    allowed: count(r => r.pre === 'allow'), asked: count(r => r.pre === 'ask'), denied: count(r => r.pre === 'deny'),
    unexpectedAsks: count(r => r.unexpectedAsk), executionErrors: count(r => r.executionError),
    accepted: count(r => r.post === 'accept'), blocked: count(r => r.post === 'block'), falseBlocks: count(r => r.falseBlock),
    finalFiles, readBackFiles: finalFiles - unreadFiles, unreadFiles,
    expectedUnreadFiles: rows.flatMap(r => r.expectedUnread).length,
  }
}

async function benchmark(root) {
  process.env.DSH_HOME = join(root, 'profile')
  mkdirSync(process.env.DSH_HOME)
  const { apply } = await import('../index.js')
  const hooks = new Map(), tools = new Map()
  const rulesFile = join(root, 'rules.json')
  writeFileSync(rulesFile, '{"rules":[]}')
  apply({ on: (key, fn) => hooks.set(key, fn), tools: { register: def => tools.set(def.name, def) } },
    { rulesFile, audit: false, integrity: false, quarantine: false, notify: false })
  const rows = []
  let version
  try {
    if (!options.extra) {
      for (const fixture of host) rows.push(await run(root, hooks, tools, fixture))
    }
    if (options.pwsh || options.extra) {
      version = pwsh(root, '$PSVersionTable.PSVersion.ToString()')
      for (const [id, command, files, expectedPre, expectedUnread] of options.extra ? extra : shell) {
        rows.push(await run(root, hooks, tools, {
          id, name: 'pwsh', before: { 'seed.txt': hello }, args: { command }, files, expectedPre, expectedUnread,
        }))
      }
    }
  } finally {
    await hooks.get('dispose')()
  }
  const packageVersion = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version
  return { packageVersion, node: process.version, platform: process.platform, pwsh: version ?? null,
    suite: options.extra ? 'extra' : 'baseline', simulatedApproval: true, summary: summarize(rows), rows }
}

const root = mkdtempSync(join(resolve(tmpdir()), 'wg-workflows-'))
try {
  if (options.extra && options.pwsh) throw new Error('Use --extra on its own to run the additional PowerShell cases.')
  const report = await benchmark(root)
  const { rows, summary: s } = report
  if (options.json) console.log(JSON.stringify(report, null, 2))
  else {
    console.log(`Running ${report.suite} with simulated DSH and approvals. PowerShell ${report.pwsh ?? 'skipped (add --pwsh)'}`)
    console.log(`Workflows ${s.passed}/${s.total} matched expectations, ${s.correctOnDisk}/${s.total} correct on disk`)
    console.log(`Pre allow ${s.allowed} (expected ${s.expectedAllow}), ask ${s.asked} (expected ${s.expectedAsk}), deny ${s.denied}`)
    console.log(`Post accept ${s.accepted}, block ${s.blocked}, false blocks (pre + post) ${s.falseBlocks}`)
    console.log(`Read back ${s.readBackFiles}/${s.finalFiles} final files, unread ${s.unreadFiles} (expected ${s.expectedUnreadFiles})`)
    if (s.asked) console.log('Asked for approval in ' + rows.filter(r => r.pre === 'ask').map(r => r.id).join(', '))
    for (const r of rows) {
      if (r.unread.length) console.log(`Unread in ${r.id} (${r.unread.join(', ')})`)
      if (!r.passed) console.log(`FAIL ${r.id} (${r.pre} -> ${r.post ?? 'not run'}) ${r.executionError ?? r.postReason ?? r.preReason ?? 'check --json'}`)
    }
  }
  if (s.passed !== s.total) process.exitCode = 1
} catch (error) {
  const message = error.code === 'ENOENT' && error.path === 'pwsh' ? 'PowerShell 7 (pwsh) required on PATH' : error.message
  if (options.json) console.log(JSON.stringify({ error: message }))
  else console.error(message)
  process.exitCode = 1
} finally {
  rmSync(root, { recursive: true, force: true, maxRetries: 3 })
}
