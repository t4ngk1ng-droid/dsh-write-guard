#!/usr/bin/env node
import { createInterface } from 'node:readline/promises'
import { isAbsolute, join } from 'node:path'
import { dshHome } from '../lib/audit.js'
import { sameWorkspace } from '../lib/recovery-io.js'
import { createSnapshotStore } from '../lib/snapshot-store.js'
import { createRecovery, snapshotDirectory } from '../lib/recovery.js'

const usage = 'dsh-write-guard-recover list | preview <id> [--original] | restore <id> [--original]'
const printable = text => JSON.stringify(text).replace(/[\x7f-\x9f\u202a-\u202e\u2066-\u2069]/g, '\ufffd')

async function main([action = 'list', key, flag, ...rest]) {
  if (action === '--help') { console.log(usage); return }
  const cwd = process.cwd(), home = dshHome()
  if (!isAbsolute(home) || rest.length || (flag !== undefined && flag !== '--original') ||
      (action === 'list' ? key !== undefined : !['preview', 'restore'].includes(action) || !/^[a-f0-9]{16,64}$/.test(key ?? ''))) {
    throw new Error(usage)
  }
  const store = createSnapshotStore(snapshotDirectory(home))
  const rows = store.list().filter(row => sameWorkspace(row.cwd, cwd))
  if (action === 'list') {
    if (!rows.length) console.log('当前工作目录没有有效快照。请核对 DSH_HOME 和原会话的工作目录。')
    for (const row of rows) console.log(row.id.slice(0, 16), new Date(row.createdAt).toISOString(),
      row.tool, row.outcome, row.beforeSize + ' B', printable(row.path))
    return
  }
  const found = rows.filter(row => row.id.startsWith(key))
  if (found.length !== 1) {
    console.error('未找到唯一的有效快照。请在原会话工作目录运行 list。')
    process.exitCode = 1
    return
  }
  const row = found[0]
  const recovery = createRecovery(home, { store })
  const original = flag === '--original'
  const plan = recovery.preview(row.id, cwd, original ? 'original' : 'copy')
  console.log('原文件', printable(join(cwd, row.path)))
  console.log('快照', row.id.slice(0, 16), new Date(row.createdAt).toISOString())
  console.log('旧版', plan.beforeSize + ' B', '当前', plan.currentSize === null ? '文件不存在' : plan.currentSize + ' B')
  console.log({
    conflict: '文件在写后又有变化。仅导出旧版，保留当前文件。',
    unchanged: '当前版本与写后记录一致。只会另存旧版。',
    deleted: '已核验过删除，原路径目前仍空闲。',
    unknown: '没有可靠的写后版本。仅可另存旧版。',
  }[plan.state])
  if (plan.change.kind === 'changed') {
    const { offset, oldSpan, currentSpan } = plan.change
    console.log('首个不同字节偏移', offset, '差异区间', oldSpan + ' B → ' + currentSpan + ' B')
  }
  console.log(original ? '补回缺失文件' : '另存新副本', printable(original ? join(cwd, row.path) : join(home, 'write-guard', plan.file)))
  if (action !== 'restore') return
  if (!process.stdin.isTTY || !process.stdout.isTTY) {
    console.error('请在交互式终端中预览并确认恢复。')
    process.exitCode = 1
    return
  }
  const rl = createInterface({ input: process.stdin, output: process.stdout })
  try {
    const code = plan.token.slice(-6)
    const answer = await rl.question('120 秒内输入 ' + code + ' 确认。其他输入取消 > ', { signal: AbortSignal.timeout(120000) })
    if (answer.trim() !== code) { console.log('已取消。'); return }
    const result = recovery.confirm(plan.token, row.id, cwd)
    console.log('新文件已创建并核对内容。', result.bytes + ' B')
  } finally {
    rl.close()
  }
}

main(process.argv.slice(2)).catch(error => {
  console.error(error.message === usage ? usage :
    '无法完成恢复或验证结果。请核对快照、原目录和副本是否已存在。原位补回仅限已确认删除且仍空闲的路径。')
  process.exitCode = 1
})
