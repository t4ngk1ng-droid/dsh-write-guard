import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { createAudit, verifyChain } from '../lib/audit.js'

function auditFile(prefix) {
  return join(mkdtempSync(join(tmpdir(), prefix)), 'audit.jsonl')
}

test('rotation starts a new independently valid segment', async () => {
  const file = auditFile('wg-a-rotate-')
  const audit = createAudit({ file, maxBytes: 256, hashChain: true })
  audit.append({ event: 'a', text: 'x'.repeat(200) })
  audit.append({ event: 'b', text: 'y'.repeat(200) })
  audit.append({ event: 'c', text: 'z'.repeat(200) })
  await audit.close()

  assert.equal(verifyChain(file).ok, true)
  const segments = readdirSync(join(file, '..')).filter((name) => name.startsWith('audit.jsonl.'))
  assert.ok(segments.length >= 2)
  for (const segment of segments) assert.equal(verifyChain(join(file, '..', segment)).ok, true, segment)
})

test('closing and reopening resumes the previous head', async () => {
  const file = auditFile('wg-a-reopen-')
  const first = createAudit({ file, hashChain: true })
  first.append({ event: 'first' })
  await first.close()
  const second = createAudit({ file, hashChain: true })
  second.append({ event: 'second' })
  await second.close()
  const result = verifyChain(file)
  assert.equal(result.ok, true)
  assert.equal(result.records, 2)
})

test('changing chain mode preserves separate plain and independently verifiable segments', async () => {
  const file = auditFile('wg-a-switch-')
  const warnings = []
  const logger = { warn: message => warnings.push(message) }
  for (const [hashChain, events] of [[true, ['a']], [false, ['b']], [false, ['c']], [true, ['d', 'e']]]) {
    const audit = createAudit({ file, hashChain, logger })
    for (const event of events) audit.append({ event })
    await audit.close()
  }
  assert.deepEqual(warnings, [])
  const dir = join(file, '..')
  const segments = readdirSync(dir).map(name => join(dir, name))
  assert.equal(segments.length, 3)
  const events = segments.map(segment => {
    const rows = readFileSync(segment, 'utf8').trim().split('\n').map(JSON.parse)
    if (rows[0].event === 'b') {
      assert.ok(rows.every(row => !('hash' in row) && !('prev' in row)))
    } else {
      assert.equal(verifyChain(segment).ok, true)
    }
    return rows.map(row => row.event).join('')
  })
  assert.deepEqual(events.sort(), ['a', 'bc', 'de'])
  assert.equal(verifyChain(file).records, 2)
})

test('invalid chain tails cannot be mistaken for a mode change', async () => {
  const file = auditFile('wg-a-invalid-')
  const malformed = JSON.stringify({ event: 'incomplete', prev: '' }) + '\n'
  writeFileSync(file, malformed)
  const warnings = []
  const audit = createAudit({ file, hashChain: false, logger: { warn: message => warnings.push(message) } })
  audit.append({ event: 'next' })
  await audit.close()
  assert.equal(readFileSync(file, 'utf8'), malformed)
  assert.equal(warnings.length, 1)
  assert.match(warnings[0], /cannot resume audit chain/)
  assert.equal(audit.status().failed, 1)
  assert.equal(audit.status().lastSuccess, null)
  assert.match(audit.status().lastError, /cannot resume audit chain/)
})

test('a large final record without a trailing newline remains separate from the next append', async () => {
  const file = auditFile('wg-a-long-')
  writeFileSync(file, JSON.stringify({ event: 'first', text: '周报'.repeat(25_000) }))
  const audit = createAudit({ file, hashChain: false })
  audit.append({ event: 'second' })
  await audit.close()
  const rows = readFileSync(file, 'utf8').trim().split('\n').map(JSON.parse)
  assert.deepEqual(rows.map(row => row.event), ['first', 'second'])
})

test('independent instances sharing a file preserve one chain', async () => {
  const file = auditFile('wg-a-shared-')
  const first = createAudit({ file, hashChain: true })
  const second = createAudit({ file, hashChain: true })
  for (let i = 0; i < 20; i++) {
    first.append({ event: 'first', i })
    second.append({ event: 'second', i })
  }
  await Promise.all([first.close(), second.close()])
  const result = verifyChain(file)
  assert.equal(result.ok, true)
  assert.equal(result.records, 40)
})

test('a missing audit file is not reported as a verified empty chain', () => {
  const file = join(mkdtempSync(join(tmpdir(), 'wg-a-missing-')), 'none.jsonl')
  const result = verifyChain(file)
  assert.equal(result.ok, false)
  assert.match(result.reason, /does not exist/)
})

test('concurrent close calls share the same flush point', async () => {
  const file = auditFile('wg-a-close-')
  const audit = createAudit({ file, hashChain: true })
  audit.append({ event: 'one' })
  const first = audit.close()
  const second = audit.close()
  assert.equal(first, second)
  await Promise.all([first, second])
  assert.equal(readFileSync(file, 'utf8').trim().split('\n').length, 1)
  assert.equal(verifyChain(file).ok, true)
})
