import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

test('the default workflow benchmark isolates user configuration and reports each final target', t => {
  const cwd = mkdtempSync(join(tmpdir(), 'wg-bench-test-'))
  t.after(() => rmSync(cwd, { recursive: true, force: true }))
  const config = join(cwd, 'write-guard', 'config.json')
  mkdirSync(join(cwd, 'write-guard'))
  writeFileSync(config, '{"mode":"off"}')

  const script = fileURLToPath(new URL('../scripts/check-workflows.mjs', import.meta.url))
  const report = JSON.parse(execFileSync(process.execPath, [script, '--json'], {
    cwd, encoding: 'utf8', windowsHide: true,
    env: { ...process.env, DSH_HOME: cwd, TMP: cwd, TEMP: cwd, TMPDIR: cwd },
  }))
  assert.equal(report.pwsh, null)
  assert.equal(report.summary.passed, report.rows.length)
  assert.equal(report.summary.falseBlocks, 0)
  assert.equal(report.summary.unreadFiles, 0)
  const patch = report.rows.find(row => row.id === 'patch-script')
  assert.equal(patch.pre, 'ask')
  assert.equal(patch.post, 'accept')
  assert.deepEqual(patch.checks.filter(item => item.outcome === 'ok').map(item => item.target).sort(),
    ['notes.md', 'summary.ps1'])
  assert.equal(readFileSync(config, 'utf8'), '{"mode":"off"}')
  assert.deepEqual(readdirSync(cwd), ['write-guard'])
})
