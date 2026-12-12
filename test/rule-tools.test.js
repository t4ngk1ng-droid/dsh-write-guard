import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, unlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { apply } from '../index.js'
import { RULES_FILE_NAME } from '../lib/rules-file.js'

function projectTools(t, config = {}) {
  const root = mkdtempSync(join(tmpdir(), 'wg-projects-'))
  const previous = process.env.DSH_HOME
  process.env.DSH_HOME = root
  t.after(() => {
    if (previous === undefined) delete process.env.DSH_HOME
    else process.env.DSH_HOME = previous
    rmSync(root, { recursive: true, force: true })
  })
  const tools = new Map()
  apply({ on() {}, tools: { register: tool => tools.set(tool.name, tool) } },
    { audit: false, integrity: false, quarantine: false, ...config })
  return (name) => {
    const cwd = join(root, name)
    mkdirSync(cwd, { recursive: true })
    const file = join(cwd, RULES_FILE_NAME)
    const exec = { agent: { session: { header: { cwd } } } }
    return {
      file,
      configure(...ids) {
        const rules = ids.map(id => ({ id, patterns: ['weekly report'], severity: 10 }))
        writeFileSync(file, JSON.stringify({ rules }))
      },
      async hits() {
        const result = await tools.get('write_guard_scan').execute({ text: 'weekly report' }, exec)
        return result.hits.map(hit => hit.id)
      },
      reload: () => tools.get('write_guard_reload').execute({}, exec),
      status: async () => (await tools.get('write_guard_status').execute({}, exec)).rules,
    }
  }
}

test('explicit reload refreshes discovery after rule creation, relocation and removal', async t => {
  const project = projectTools(t, { watchRules: false })
  const parent = project('project')
  const child = project('project/nested')
  assert.deepEqual(await child.hits(), [])
  parent.configure('parent')
  assert.equal((await child.reload()).file, parent.file)
  assert.deepEqual(await child.hits(), ['parent'])
  child.configure('local')
  assert.equal((await child.reload()).file, child.file)
  assert.deepEqual(await child.hits(), ['local'])
  unlinkSync(child.file)
  assert.equal((await child.reload()).file, parent.file)
  assert.deepEqual(await child.hits(), ['parent'])
  unlinkSync(parent.file)
  assert.equal((await child.reload()).file, '')
  assert.deepEqual(await child.hits(), [])
  assert.equal((await child.status()).customLoaded, 0)
})

test('rule status reports the requesting session, independent of the last project scanned', async t => {
  const project = projectTools(t)
  const a = project('A')
  const b = project('B')
  const empty = project('C')
  a.configure('one')
  b.configure('two', 'three')
  assert.deepEqual(await a.hits(), ['one'])
  assert.deepEqual(await b.hits(), ['two', 'three'])
  assert.equal((await b.status()).customLoaded, 2)
  assert.equal((await a.status()).file, a.file)
  assert.equal((await a.status()).customLoaded, 1)
  assert.deepEqual(await empty.hits(), [])
  const status = await empty.status()
  assert.equal(status.customLoaded, 0)
  assert.match(status.file, /未找到/)
})
