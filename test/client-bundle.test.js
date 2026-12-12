import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { runInNewContext } from 'node:vm'
import { setImmediate } from 'node:timers/promises'
import { createActivity } from '../lib/activity.js'
import { normalizeConfig } from '../lib/config.js'

const source = readFileSync(new URL('../lib/client.js', import.meta.url), 'utf8')

function sandbox() {
  const loads = []
  const window = { __ModuleLoader__: { load: (registration) => loads.push(registration.id) } }
  return { window, loads, context: { window, console } }
}

test('the bundle does not touch window when imported without one', () => {
  assert.doesNotThrow(() => runInNewContext(source, { console }))
})

test('the bundle registers under the package name', () => {
  const box = sandbox()
  runInNewContext(source, box.context)
  // client-modules matches the registration against the loader entry's name,
  // which is the package name — not the shorter entry id.
  assert.deepEqual(box.loads, ['dsh-write-guard'])
})

test('activity filters, refresh and settings drafts work with the registered client', async () => {
  const ledger = createActivity()
  for (const dryRun of [false, true]) {
    const row = ledger.start({ tool: 'write', source: 'tool', target: 'note.txt', decision: 'allow', score: 0, dryRun })
    ledger.finish(row, dryRun ? 'ok' : 'missing', { blocked: !dryRun })
  }
  let render, bundle, offset, effect, failed = false
  const state = [], lock = { current: false }
  // Minimal hook adapter. The client has no production dependency on a DOM or React package.
  const react = {
    createElement: (type, props, ...children) => typeof type === 'function' ? type(props) : { type, props, children: children.flat() },
    useEffect(fn) { effect = fn },
    useRef: () => lock,
    useState(initial) {
      const index = offset++
      if (!(index in state)) state[index] = initial
      return [state[index], v => { state[index] = typeof v === 'function' ? v(state[index]) : v }]
    },
  }
  const window = { __ModuleLoader__: { load: value => { bundle = value } } }
  const fetch = async () => ({ json: () => failed ? { ok: false } :
    { ok: true, activity: ledger.snapshot(), config: normalizeConfig({}) } })
  runInNewContext(source, { window, fetch })
  bundle.factory(() => react).apply({ slots: {
    inject: (_, fn) => fn(), register: (_, fn) => { render = fn },
  } })
  const walk = node => !node || typeof node !== 'object' || node.props?.hidden ? [] : [node, ...node.children.flatMap(walk)]
  const visible = () => { offset = 0; return walk(render()) }
  const click = text => visible().find(n => n.type === 'button' && n.children.includes(text)).props.onClick()
  const rows = () => visible().filter(n => n.type === 'summary').length
  visible()
  effect()
  await setImmediate()
  assert.equal(rows(), 1)
  click('写前提醒')
  assert.equal(rows(), 0)
  click('写后异常')
  assert.equal(rows(), 1)
  click('试运行')
  click('写后异常')
  assert.equal(rows(), 0)
  click('策略设置')
  visible().find(n => n.type === 'select').props.onChange({ target: { value: 'dry-run' } })
  click('防护记录')
  failed = true
  await click('刷新记录')
  assert.ok(visible().some(n => n.props?.role === 'alert'))
  failed = false
  await click('刷新记录')
  assert.ok(!visible().some(n => n.props?.role === 'alert'))
  click('策略设置')
  assert.equal(visible().find(n => n.type === 'select').props.value, 'dry-run')
})

test('the panel lists every shell category the config defines', async () => {
  const { normalizeConfig } = await import('../lib/config.js')
  const config = normalizeConfig({})
  const block = source.slice(source.indexOf('var SHELL_CHECKS = ['), source.indexOf('var CONTENT_CHECKS'))
  const shown = [...block.matchAll(/\['([a-z-]+)'/g)].map((m) => m[1])
  assert.deepEqual(shown.sort(), Object.keys(config.shellChecks).sort())
})

test('the panel lists every content category the config defines', async () => {
  const { normalizeConfig } = await import('../lib/config.js')
  const config = normalizeConfig({})
  const block = source.slice(source.indexOf('var CONTENT_CHECKS = ['), source.indexOf('var SWITCHES'))
  const shown = [...block.matchAll(/\['([a-z-]+)'/g)].map((m) => m[1])
  assert.deepEqual(shown.sort(), Object.keys(config.contentChecks).sort())
})

test('every panel-editable key is in the host whitelist', async () => {
  const host = (await import('node:fs')).readFileSync(new URL('../index.js', import.meta.url), 'utf8')
  const block = host.slice(host.indexOf('const RUNTIME_KEYS = new Set(['), host.indexOf('])', host.indexOf('const RUNTIME_KEYS')))
  const hostKeys = new Set([...block.matchAll(/'([a-zA-Z]+)'/g)].map((m) => m[1]))
  const edit = source.slice(source.indexOf('var EDITABLE_KEYS = ['), source.indexOf(']', source.indexOf('var EDITABLE_KEYS')))
  const clientKeys = [...edit.matchAll(/'([a-zA-Z]+)'/g)].map((m) => m[1])
  const missing = clientKeys.filter((k) => !hostKeys.has(k))
  assert.deepEqual(missing, [], `panel writes keys the host rejects: ${missing.join(', ')}`)
})
