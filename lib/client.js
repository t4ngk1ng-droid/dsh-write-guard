/**
 * dsh-write-guard — 浏览器半侧（设置页「写入防护」）
 * ----------------------------------------------------------------------------
 * 以 dsh.client bundle 格式加载（手写 ModuleLoader bundle，无需构建）。
 * 在 DSH 设置里注册一个 `settings.section`，用来改 write-guard 的全部开关。
 *
 * 数据不走 settings 命名空间，而是走 Host 半侧的 HTTP API
 * （GET/POST /dsh-write-guard/config），与 dsh-startup-screen 同款做法。
 * 注册 id 必须等于 loader entry 名（write-guard），否则 ModuleLoader 会报
 * "loaded without registering write-guard"。
 *
 * 没有 webServer 的 profile（Electron 走 file:// + IPC）拿不到这个端点，
 * 面板会显示错误提示；那种情况下用对话里的 write_guard_config 工具，
 * 或直接改 cordis.patch.yml。
 */
/*
 * The `typeof window` guard is required: the host imports this module to read
 * its metadata, and touching `window` there throws.
 *
 * There is deliberately no registration flag. client-modules skips a row that
 * is already registered or cached, so a replay is handled on its side. The
 * bundle id must equal the loader entry's *name* (the package name) — that is
 * what client-modules matches the registration against.
 */
if (
  typeof window !== 'undefined' &&
  window.__ModuleLoader__ &&
  typeof window.__ModuleLoader__.load === 'function'
) {
  window.__ModuleLoader__.load({
  id: 'dsh-write-guard',
  factory: (require) => {
    var module = { exports: {} }
    var exports = module.exports
    Object.defineProperty(exports, Symbol.toStringTag, { value: 'Module' })

    var react = require('react')
    var h = react.createElement

    var API = '/dsh-write-guard/config'

    /* ── 字段表 ──────────────────────────────────────────────────────────── */

    var MODES = [
      { value: 'enforce', label: 'enforce — 拦截' },
      { value: 'dry-run', label: 'dry-run — 只记录' },
      { value: 'off', label: 'off — 完全关闭' },
    ]

    var SHELL_CHECKS = [
      ['redirect', '重定向', '> / >> / &> 写入文件'],
      ['echo', 'echo / printf', '把内容写进文件'],
      ['heredoc', 'heredoc', 'heredoc 与 stdin 脚本正文'],
      ['tee', 'tee', 'tee / Tee-Object'],
      ['download', '下载', 'curl -o、iwr/irm -OutFile、certutil、bitsadmin'],
      ['extract', '解压', 'tar / unzip / 7z / Expand-Archive'],
      ['dotnet', '.NET 写文件', '[IO.File]::WriteAllText 等'],
      ['cmdlets', 'PowerShell cmdlet', 'Set-Content、Out-File、New-Item、Start-Process'],
      ['copy', '复制/移动', 'cp、mv、Copy-Item、Move-Item、dd of='],
    ]

    var CONTENT_CHECKS = [
      ['download-execute', '下载即执行', '下载到内存再运行'],
      ['encoded-payload', '编码载荷', 'base64/hex、高熵串'],
      ['obfuscation', '混淆', '字符串拼接、超长单行'],
      ['persistence', '持久化', 'Run 键、计划任务、服务'],
      ['credential-theft', '凭证窃取', '浏览器库、token、键盘记录'],
      ['reverse-shell', '反弹 Shell', 'nc / socat / 套接字'],
      ['defense-evasion', '防御规避', '改 AMSI/Defender、关日志'],
      ['privilege-escalation', '提权', 'UAC 绕过'],
      ['office-macro', 'Office 宏', 'VBA 自动执行、DDE'],
      ['archive', '归档执行', '解压后运行'],
      ['propagation', '传播', '拷贝到共享/USB、自传播'],
      ['magic', '文件头', 'PE/ELF/Mach-O/ZIP'],
      ['binary', '二进制内容', 'NUL 与控制字节'],
      ['double-extension', '双扩展名', 'invoice.pdf.exe'],
    ]

    /* Everything the panel may write. Save diffs against the server baseline
       so untouched values never get frozen into the override file. */
    var EDITABLE_KEYS = [
      'mode',
      'scriptPolicy',
      'docPolicy',
      'verifyPolicy',
      'shellUnknownPolicy',
      'blockBinaries',
      'verifyWrites',
      'snapshots',
      'entropy',
      'homoglyph',
      'shellGuard',
      'quarantine',
      'audit',
      'integrity',
      'notify',
      'shellChecks',
      'contentChecks',
    ]

    var SWITCHES = [
      ['scriptPolicy', '裸脚本', [['ask', '转人工'], ['allow', '放行'], ['deny', '拒绝']]],
      ['docPolicy', '文档里的命令示例', [['downgrade', '降级'], ['enforce', '照常拦截']]],
      ['verifyPolicy', '写后哈希不符', [['block', '阻断'], ['audit', '只记录']]],
      ['shellUnknownPolicy', '内容不可检查的 shell 写入', [['ask', '转人工'], ['allow', '放行']]],
      ['blockBinaries', '写可执行后缀', null],
      ['verifyWrites', '写后校验', null],
      ['entropy', '高熵串检测', null],
      ['homoglyph', '全角/零宽/西里尔折叠', null],
      ['shellGuard', '解析 shell 写入', null],
      ['quarantine', '隔离被拒载荷', null],
      ['audit', '写审计日志', null],
      ['integrity', '插件自校验', null],
      ['notify', '外部告警通知', null],
    ]

    /* ── 样式 ────────────────────────────────────────────────────────────── */

    var CSS = [
      '.__wg_root{max-width:620px;display:flex;flex-direction:column;gap:12px;font-size:13px;color:var(--dsw-alias-label-primary)}',
      '.__wg_head{display:flex;align-items:baseline;gap:10px;flex-wrap:wrap}',
      '.__wg_ver{font-family:ui-monospace,Consolas,monospace;font-size:12px;letter-spacing:.04em;color:var(--dsw-alias-label-tertiary)}',
      '.__wg_group{border:1px solid var(--dsw-alias-border-l2);border-radius:10px;padding:12px 14px;display:flex;flex-direction:column;gap:9px}',
      '.__wg_title{font-size:11px;font-weight:600;letter-spacing:.08em;text-transform:uppercase;color:var(--dsw-alias-label-tertiary)}',
      '.__wg_row{display:flex;align-items:flex-start;gap:8px}',
      '.__wg_row input[type=checkbox]{margin-top:3px;accent-color:var(--dsw-alias-state-business-primary)}',
      '.__wg_text{display:flex;flex-direction:column;gap:1px}',
      '.__wg_name{font-size:12.5px;font-weight:600}',
      '.__wg_hint{font-size:11px;line-height:1.5;color:var(--dsw-alias-label-tertiary)}',
      '.__wg_off .__wg_name{opacity:.55;font-weight:500}',
      '.__wg_select{border:1px solid var(--dsw-alias-border-l2);background:var(--dsw-alias-bg-layer-3);color:var(--dsw-alias-label-primary);border-radius:8px;padding:5px 8px;font:inherit;font-size:12.5px;min-width:200px}',
      '.__wg_line{display:flex;align-items:center;gap:10px;flex-wrap:wrap}',
      '.__wg_label{font-size:12px;font-weight:600;min-width:150px}',
      '.__wg_actions{position:sticky;bottom:-2px;z-index:3;display:flex;gap:8px;align-items:center;flex-wrap:wrap;padding:9px 0 7px;background:var(--dsw-alias-bg-layer-1,transparent);border-top:1px solid var(--dsw-alias-border-l2)}',
      '.__wg_btn{border:1px solid var(--dsw-alias-border-l2);background:var(--dsw-alias-bg-layer-3);color:var(--dsw-alias-label-primary);border-radius:8px;padding:6px 14px;font:inherit;font-size:13px;cursor:pointer}',
      '.__wg_btn:hover:not(:disabled){border-color:var(--dsw-alias-state-business-primary)}',
      '.__wg_btn:disabled{opacity:.5;cursor:default}',
      '.__wg_primary{border-color:var(--dsw-alias-state-business-primary,#3964fe);background:var(--dsw-alias-state-business-primary,#3964fe);color:#fff}',
      '.__wg_note{font-size:11.5px;color:var(--dsw-alias-label-tertiary)}',
      '.__wg_ok{font-size:12px;color:var(--dsw-alias-state-business-primary)}',
      '.__wg_err{font-size:12px;color:var(--dsw-alias-state-error-primary,#f85149)}',
      '.__wg_dirty{font-size:12px;font-weight:600;color:var(--dsw-alias-state-warning-primary,#c26a00)}',
      '.__wg_root{--wg-main:var(--dsw-alias-label-primary,#192c39);--wg-muted:var(--dsw-alias-label-secondary,#5e707c);--wg-line:var(--dsw-alias-border-l2,#d9e0e5);--wg-accent:var(--dsw-alias-state-business-primary,#006c65);--wg-warn:var(--dsw-alias-state-warning-primary,#955408);--wg-alert:var(--dsw-alias-state-error-primary,#b2362e);width:100%;min-width:0;color:var(--wg-main);line-height:1.55}',
      '.__wg_root *{box-sizing:border-box}',
      '.__wg_root button{font:inherit;cursor:pointer}',
      '.__wg_root button:disabled{cursor:default;opacity:.6}',
      '.__wg_spread{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap}',
      '.__wg_tabs{display:flex;gap:20px;border-bottom:1px solid var(--wg-line)}',
      '.__wg_tabs button,.__wg_link{padding:7px 1px;background:none;border:0;color:var(--wg-muted)}',
      '.__wg_tabs button[aria-pressed=true]{color:var(--wg-main);font-weight:650;border-bottom:2px solid var(--wg-accent)}',
      '.__wg_root .__wg_link{color:var(--wg-accent);font-size:12px;font-weight:550}',
      '.__wg_root button:hover{color:var(--wg-accent)}',
      '.__wg_root .__wg_primary:hover{color:#fff}',
      '.__wg_overview{display:grid;gap:12px;min-width:0;font-variant-numeric:tabular-nums}',
      '.__wg_overview h3{font-size:15px;line-height:1.5;margin:0;font-weight:650}',
      '.__wg_overview .__wg_note{color:var(--wg-muted);font-size:12px;line-height:1.6}',
      '.__wg_switch{display:flex;gap:3px;flex-wrap:wrap}',
      '.__wg_switch button{background:none;border:0;border-radius:6px;color:var(--wg-muted);padding:4px 9px;font-size:12px}',
      '.__wg_switch button[aria-pressed=true]{background:color-mix(in srgb,var(--wg-accent) 10%,transparent);color:var(--wg-accent);font-weight:650}',
      '.__wg_stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(110px,47%),1fr));gap:12px 6px;margin:0;padding:14px;border:1px solid var(--wg-line);border-radius:10px}',
      '.__wg_stats dt{font-size:12px;color:var(--wg-muted)}',
      '.__wg_stats dd{margin:0;font-weight:650;font-size:24px;line-height:1.4;letter-spacing:-.02em}',
      '.__wg_stats footer{grid-column:1/-1;border-top:1px solid var(--wg-line);padding-top:10px}',
      '.__wg_stream{border-block:1px solid var(--wg-line);min-width:0}',
      '.__wg_stream details+details{border-top:1px solid var(--wg-line)}',
      '.__wg_stream summary{list-style:none;cursor:pointer;display:grid;grid-template-columns:auto minmax(0,1fr) auto auto;gap:10px;align-items:center;padding:11px 3px}',
      '.__wg_stream summary::-webkit-details-marker{display:none}',
      '.__wg_stream summary:after{content:"⌄";font:18px/1 system-ui;color:var(--wg-muted);align-self:center}',
      '.__wg_stream details[open] summary:after{transform:rotate(180deg)}',
      '.__wg_stream strong{font-weight:600;overflow-wrap:anywhere}',
      '.__wg_signal{width:7px;height:7px;background:currentColor;border-radius:50%}',
      '.__wg_good{color:var(--wg-accent)}.__wg_attention{color:var(--wg-warn)}.__wg_problem{color:var(--wg-alert)}',
      '.__wg_more{margin:0 0 12px 20px;border-left:2px solid var(--wg-line);padding-left:12px;display:grid;gap:5px;font-size:12px}',
      '.__wg_empty{padding:16px;border:1px dashed var(--wg-line);border-radius:8px;color:var(--wg-muted)}',
      '.__wg_mode{color:var(--wg-accent);font-weight:600;font-size:12px}',
      '.__wg_root [hidden]{display:none}',
      '.__wg_options{display:grid;gap:12px}',
      '.__wg_restore{display:grid;gap:7px;justify-items:start;padding:12px;border:1px solid var(--wg-line);border-radius:9px;margin:6px 0;overflow-wrap:anywhere}',
      '.__wg_restore strong{font-size:13px}',
      '.__wg_restore code{font-size:12px;white-space:normal;overflow-wrap:anywhere;user-select:all}',
      '.__wg_restore button{padding:5px 12px}',
      '.__wg_restore .__wg_btn{background:var(--wg-accent);color:var(--dsw-alias-bg-layer-1,#fff)}',
      '.__wg_restore .__wg_btn:hover{color:var(--dsw-alias-bg-layer-1,#fff);filter:brightness(.94)}',
      '.__wg_root .__wg_group{border-color:var(--wg-line)}',
      '.__wg_root .__wg_btn,.__wg_root .__wg_select{border-color:var(--wg-line)}',
      '.__wg_root .__wg_hint,.__wg_root .__wg_title,.__wg_root .__wg_ver{color:var(--wg-muted)}',
    ]

    var STYLE_ID = 'dsh-write-guard-settings-css'

    function ensureCss() {
      try {
        if (document.getElementById(STYLE_ID)) return
        var style = document.createElement('style')
        style.id = STYLE_ID
        // Ownership markers let the host's HMR style sweep find and drop this
        // sheet when the plugin reloads; without them it survives as a stray.
        style.dataset.plugin = 'dsh-write-guard'
        style.dataset.pluginCss = 'dsh-write-guard/settings'
        style.textContent = CSS.join('\n')
        document.head.appendChild(style)
      } catch (e) {
        /* 样式失败不影响功能 */
      }
    }

    /* ── 面板 ────────────────────────────────────────────────────────────── */

    function Row(props) {
      return h(
        'label',
        { className: '__wg_row ' + (props.on ? '' : '__wg_off') },
        h('input', {
          type: 'checkbox',
          checked: !!props.on,
          disabled: !!props.disabled,
          onChange: (e) => props.onChange(e.target.checked),
        }),
        h(
          'span',
          { className: '__wg_text' },
          h('span', { className: '__wg_name' }, props.name),
          props.hint ? h('span', { className: '__wg_hint' }, props.hint) : null,
        ),
      )
    }

    // All labels are local. Never display a filename, command or rule text from a project.
    var OUTCOMES = {
      pending: '未收到结果', ok: '核验通过', deleted: '已确认删除', denied: '写前已拒绝',
      'not-run': '未执行', dynamic: '路径未确定', unsupported: '未安排读回', grouped: '合并核验',
      'scan-failed': '写前扫描失败',
      disabled: '校验关闭', interrupted: '核验中断', moved: '已移动', skipped: '已跳过',
      missing: '目标缺失', tampered: '内容不一致', unverified: '无法核验', oversize: '超过上限',
      rescan: '复扫风险升高', 'scan-error': '复扫失败', untracked: '未关联核验',
    }
    var ACTIONS = {
      missing: '核对命令是否完成，以及文件的最终位置。',
      tampered: '先停止后续操作。用原工具调用和版本历史核对差异，确认文件是否被再次修改。',
      oversize: '文件超过当前读回上限，未完成全文核验。请单独检查内容。',
      rescan: '请检查完整文件，留意多次编辑合并后出现的变化。',
      dynamic: '执行目录或目标需在运行时确定。请在宿主中核对实际输出位置。',
      'not-run': '工具未执行，原审批或预检结果已保留。',
      'scan-failed': '写前检查未完成，请核对项目规则和本次工具调用。',
      grouped: '同一调用内重复写入同一路径，最终结果合并核验。',
      denied: '本次调用在执行前停止，其他目标也不会执行。',
      moved: '这是移动前的临时路径，另查最终文件的核验结果。',
    }
    var TOOLS = { write: '写入', edit: '编辑', str_replace_editor: '编辑', apply_patch: '补丁',
      pwsh: 'PowerShell', powershell: 'PowerShell', bash: 'Bash', cmd: '命令行' }
    var CHANGES = { move: '移动', update: '更新', delete: '删除', add: '新增', 'replace-all': '批量替换' }
    function moment(at) {
      return new Date(at).toLocaleTimeString('zh-CN', { hour12: false })
    }
    function choices(label, items, selected, select, tabs) {
      return h('div', { className: tabs ? '__wg_tabs' : '__wg_switch', role: 'group', 'aria-label': label },
        items.map(([value, text]) => h('button', { key: value, type: 'button', 'aria-pressed': selected === value,
          onClick: () => select(value) }, text)))
    }

    var SNAPSHOTS = {
      absent: '原路径不存在，没有旧版。', excluded: '此目标不在快照范围内。', pending: '正在等待工具结果。',
      skipped: '没有保存旧版。', unchanged: '内容未变，没有重复保存。', limit: '待核验的快照已达到上限。',
      unavailable: '未取得快照。文件可能过大、路径不受支持或正在变化。', failed: '快照保存失败，无法从此记录恢复。',
    }
    function Restore({ row }) {
      var [plan, setPlan] = react.useState(null)
      var [result, setResult] = react.useState(null)
      var [error, setError] = react.useState('')
      var [working, setWorking] = react.useState(false)
      var lock = react.useRef(false)
      function send(action) {
        if (lock.current) return
        lock.current = true
        setWorking(true)
        setError('')
        var request = { action, key: row.snapshotKey, recordId: row.id }
        if (action === 'copy') request.token = plan.token
        setPlan(null)
        fetch(API, { method: 'POST', headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ recovery: request }) })
          .then(r => r.json())
          .then(j => {
            if (!j?.ok || !j.recovery) throw new Error('unavailable')
            if (action === 'copy') setResult(j.recovery)
            else setPlan(j.recovery)
          })
          .catch(() => setError('未能确认恢复结果。请检查文件是否又有变化、副本是否已存在或快照是否过期，再重新预览。'))
          .finally(() => { lock.current = false; setWorking(false) })
      }
      var state = {
        conflict: '检测到后续变动，保留当前文件。', unchanged: '当前文件与写后记录一致。',
        deleted: '已确认删除，原路径仍空闲。', unknown: '缺少可靠的写后版本。',
      }
      var change = plan?.change
      return h('div', { className: '__wg_restore' },
        h('strong', {}, '写前快照　', h('code', {}, row.snapshotKey)),
        plan ? h('div', { className: plan.state === 'conflict' ? '__wg_attention' : '' }, state[plan.state]) : null,
        plan ? h('div', {}, '旧版 ' + plan.beforeSize + ' B　·　当前 ' +
          (plan.currentSize === null ? '不存在' : plan.currentSize + ' B')) : null,
        change?.kind === 'changed' ? h('div', {}, '差异区间从偏移 ' + change.offset + ' 开始，旧版 ' +
          change.oldSpan + ' B，当前 ' + change.currentSpan + ' B。') : null,
        change?.kind === 'same' ? h('div', {}, '当前内容与旧版相同。') : null,
        result ? h('div', { role: 'status' }, '已另存并核验 ' + result.bytes + ' B。原文件未改动。') : null,
        plan || result ? h('code', {}, '<DSH_HOME>/write-guard/' + (result || plan).file) : null,
        !result ? h('div', { className: '__wg_note' }, plan
          ? '仅创建新副本，保留原文件。请在两分钟内确认，若文件又有变化需重新预览。副本需自行保管和清理。'
          : '在原会话核对目标。旧版仅可另存到本地防护目录。') : null,
        error ? h('div', { className: '__wg_problem', role: 'alert' }, error) : null,
        result ? null : h('div', { className: '__wg_switch' },
          h('button', { type: 'button', className: '__wg_btn', disabled: working,
            onClick: () => send(plan ? 'copy' : 'preview') }, working ? '正在核对…' : plan ? '确认另存旧版' : '预览恢复'),
          plan ? h('button', { type: 'button', onClick: () => setPlan(null) }, '取消') : null))
    }

    function ActivityRow({ row }) {
      var dry = row.mode === 'dry-run'
      var reason = row.reasons.join('、') || '未触发额外复核'
      var decision = { ask: '建议复核', deny: '建议拒绝', allow: '写前通过' }[row.decision]
      var tone = row.issue || row.decision === 'deny' ? '__wg_problem' :
        row.decision === 'ask' || !['ok', 'deleted'].includes(row.outcome) ? '__wg_attention' : '__wg_good'
      var title = (TOOLS[row.tool] || '文件操作') + (CHANGES[row.change] ? ' · ' + CHANGES[row.change] : '')
      var notice = row.blocked ? '已阻断后续，文件未自动回滚。' :
        row.issue ? (row.reviewOnly ? '试运行仅记录。' : '仅记录，未阻断。') : ''
      return h('details', {},
        h('summary', {},
          h('i', { className: '__wg_signal ' + tone, 'aria-hidden': true }),
          h('div', {}, h('strong', {}, title),
            h('div', { className: '__wg_note' }, '#' + row.id + ' · ' + moment(row.at) + ' · ' + decision)),
          h('span', { className: tone }, OUTCOMES[row.outcome] || '结果未知')),
        h('div', { className: '__wg_more' },
          h('div', {}, '写前评分 ' + row.score + ' / 100　' + reason),
          row.added === undefined ? null : h('div', {}, '补丁计划增加 ' + row.added + ' 行，移除 ' + row.removed + ' 行'),
          row.bytes === undefined ? null : h('div', {}, row.before === undefined
            ? '拟写入内容 ' + row.bytes + ' B' : '替换片段 ' + row.before + ' B → ' + row.bytes + ' B（单处）'),
          row.afterScore === undefined ? null : h('div', {}, '复扫评分 ' + row.afterScore + ' / 100　' +
            (row.afterReasons.join('、') || '文件策略')),
          h('div', {}, notice + (ACTIONS[row.outcome] || (row.issue ? '请人工核对文件与工具执行结果。' :
            dry ? '此项为模拟判断，未执行拦截。' : '请对照原工具调用查看实际改动。'))),
          h('div', { className: '__wg_note' }, '在原会话用 write_guard_status 查询 recordId=' + row.id + '，核对目标。'),
          row.snapshot === 'saved' ? h(Restore, { row, key: row.snapshotKey }) :
            row.snapshot ? h('div', { className: '__wg_note' }, SNAPSHOTS[row.snapshot]) : null))
    }

    function Overview({ data, effective, refresh, busy }) {
      var [selection, setSelection] = react.useState(null)
      var [filter, setFilter] = react.useState('all')
      var [limit, setLimit] = react.useState(5)
      var mode = selection || (effective === 'dry-run' ? 'dry-run' : 'enforce')
      var totals = data.counts[mode]
      var dry = mode === 'dry-run'
      var results = data.rows.filter(r => r.mode === mode && (filter === 'all' ||
        (filter === 'issues' ? r.issue : r.decision !== 'allow')))
      var metrics = [['写前目标', totals.targets], ['建议复核', totals.ask],
        ['核验通过', totals.checked], ['写后异常', totals.issues]]
      var advice = data.audit?.activeError ? '审计写入失败。请查看 write_guard_status 后检查日志目录。' : ''
      return h('section', { className: '__wg_overview', 'aria-label': '防护记录' },
        h('div', { className: '__wg_spread' },
          choices('查看模式', [['enforce', '执行'], ['dry-run', '试运行']], mode, value => {
            setSelection(value); setFilter('all'); setLimit(5)
          }),
          h('button', { className: '__wg_link', type: 'button', onClick: refresh, disabled: busy }, '刷新记录')),
        h('div', { className: '__wg_stats' },
          metrics.map(([name, count]) => h('dl', { key: name, style: { margin: 0 } },
            h('dt', {}, name), h('dd', { className: name === '写后异常' && count ? '__wg_problem' : '' }, count))),
          h('footer', { className: '__wg_note' },
            dry ? '模拟判断 · 建议拒绝 ' + totals.deny + ' 个目标 · 不发起审批或拦截' :
              '请求审批 ' + totals.requests + ' 次 · 写前拒绝 ' + totals.blockedCalls + ' 次 · 跳过核验 ' + totals.skipped + ' 项',
            h('br'), '自 ' + new Date(data.started).toLocaleString('zh-CN', { hour12: false }) +
              ' 启动起，汇总所有会话。一批写入可涉及多个目标。')),
        advice ? h('div', { className: '__wg_problem', role: 'alert' }, advice) : null,
        h('div', { className: '__wg_spread' }, h('h3', {}, '最近记录'),
          choices('筛选记录', [['all', '全部'], ['attention', '写前提醒'], ['issues', '写后异常']], filter,
            value => { setFilter(value); setLimit(5) })),
        results.length ? h('div', { className: '__wg_stream' },
          results.slice(0, limit).map(row => h(ActivityRow, { row, key: row.id }))) :
          h('div', { className: '__wg_empty' }, totals.targets ? '最近记录里没有符合条件的项目。' :
            '此模式暂无记录。完成一次文件操作后，点击“刷新记录”。'),
        results.length > limit ? h('button', { className: '__wg_link', type: 'button', onClick: () => setLimit(limit + 10) },
          '查看更多（剩余 ' + (results.length - limit) + '）') : null,
        h('div', { className: '__wg_note' }, '只展示本次启动以来最近 ' + data.limit + ' 个目标，执行和试运行共用记录上限。' +
          (data.audit ? '审计失败 ' + data.audit.failed + ' 次。' : '磁盘审计已关闭。')))
    }

    function Panel() {
      var [page, setPage] = react.useState('overview')
      var [activity, setActivity] = react.useState(null)
      var [effective, setEffective] = react.useState('')
      var [draft, setDraft] = react.useState(null)
      var [error, setError] = react.useState(null)
      var [notice, setNotice] = react.useState(null)
      var [reminder, setReminder] = react.useState('')
      var [busy, setBusy] = react.useState(false)
      var [file, setFile] = react.useState('')
      var [restartOnly, setRestartOnly] = react.useState([])
      var [dirty, setDirty] = react.useState(false)
      /* Server baseline. Save sends only the diff against it, so untouched
         defaults and profile values never get frozen into the override file. */
      var [saved, setSaved] = react.useState(null)
      var lock = react.useRef(false)

      /* One in-flight request at a time: React state updates are async, so a
         `busy` flag alone still lets a fast double click send two POSTs. */
      function begin() {
        if (lock.current) return false
        lock.current = true
        setBusy(true)
        return true
      }

      function finish() {
        lock.current = false
        setBusy(false)
      }

      function accept(j, message) {
        if (j.activity) setActivity(j.activity)
        setEffective((j.effective || j.config).mode)
        setDraft(j.config)
        setSaved(j.config)
        if (Array.isArray(j.restartOnly)) setRestartOnly(j.restartOnly)
        var pending = Array.isArray(j.pendingRestart) ? j.pendingRestart : []
        setReminder(pending.length ? '重启后生效：' + pending.join('、') : '')
        setNotice(message)
        setDirty(false)
      }

      function load(force) {
        if (!force && dirty && !window.confirm('重新读取会放弃未保存的修改，继续吗？')) return
        if (!begin()) return
        setError(null)
        setNotice(null)
        return fetch(API, { headers: { Accept: 'application/json' } })
          .then((r) => r.json())
          .then((j) => {
            if (!j || j.ok !== true) throw new Error((j && j.error) || 'load failed')
            accept(j)
            if (j.file) setFile(j.file)
          })
          .catch((e) =>
            setError(
              '读取配置失败：' +
                String((e && e.message) || e) +
                '（这个环境可能没有设置端点，改用对话里的 write_guard_config）',
            ),
          )
          .finally(finish)
      }

      // Refresh the process view without accepting a new settings baseline.
      function refresh() {
        if (!begin()) return
        setError(null)
        return fetch(API, { headers: { Accept: 'application/json' } })
          .then(r => r.json())
          .then(j => {
            if (!j?.ok || !j.activity) throw new Error('记录暂不可用')
            setActivity(j.activity)
            setEffective((j.effective || j.config).mode)
          })
          .catch(e => setError('刷新失败，保留上次数据。' + String(e.message || e)))
          .finally(finish)
      }

      /* Only what actually changed, so an untouched default is never written. */
      function makePatch(base, next) {
        var set = {}
        for (var i = 0; i < EDITABLE_KEYS.length; i++) {
          var key = EDITABLE_KEYS[i]
          if (key === 'shellChecks' || key === 'contentChecks') {
            var group = {}
            var names = Object.keys(next[key] || {})
            for (var n = 0; n < names.length; n++) {
              var name = names[n]
              if (!base || !base[key] || next[key][name] !== base[key][name]) group[name] = next[key][name]
            }
            if (Object.keys(group).length) set[key] = group
          } else if (!base || next[key] !== base[key]) {
            set[key] = next[key]
          }
        }
        return set
      }

      // `apply()` already installs the sheet; this is a safety net for the case
      // where the section mounts before the plugin's apply runs.
      react.useEffect(() => {
        ensureCss()
        load()
      }, [])

      function patch(fn) {
        setDraft((prev) => {
          var next = JSON.parse(JSON.stringify(prev))
          fn(next)
          // Derive dirtiness from the data: changing a value back to the saved
          // one should clear the marker rather than leave it stuck on.
          setDirty(Object.keys(makePatch(saved, next)).length > 0)
          return next
        })
        setNotice(null)
      }

      function save() {
        if (!draft) return
        if (!begin()) return
        setError(null)
        setNotice(null)
        fetch(API, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ set: makePatch(saved, draft) }),
        })
          .then((r) => r.json())
          .then((j) => {
            if (!j || j.ok !== true) throw new Error((j && j.error) || 'save failed')
            accept(j, '已保存')
          })
          .catch((e) => setError('保存失败：' + String((e && e.message) || e)))
          .finally(finish)
      }

      function reset() {
        if (!begin()) return
        setError(null)
        setNotice(null)
        fetch(API, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ clear: EDITABLE_KEYS }),
        })
          .then((r) => r.json())
          .then((j) => {
            if (!j || j.ok !== true) throw new Error((j && j.error) || 'reset failed')
            accept(j, '已清除本面板的覆盖，其他设置保留')
          })
          .catch((e) => setError('清除失败：' + String((e && e.message) || e)))
          .finally(finish)
      }

      if (error && !draft) {
        return h(
          'div',
          { className: '__wg_root' },
          h('div', { className: '__wg_err', role: 'alert' }, error),
          h(
            'button',
            { className: '__wg_btn', disabled: busy, onClick: () => load(true) },
            busy ? '读取中…' : '重试',
          ),
        )
      }
      if (!draft) return h('div', { className: '__wg_root' }, h('div', { className: '__wg_note' }, '读取中…'))

      var restart = (key) => restartOnly.indexOf(key) >= 0

      return h(
        'div',
        { className: '__wg_root' },
        h(
          'div',
          { className: '__wg_head' },
          h('span', { className: '__wg_ver' }, 'dsh-write-guard'),
          h('span', { className: '__wg_mode' }, '当前' + ({ enforce: '执行防护', 'dry-run': '试运行', off: '已关闭' }[effective] || '状态未知')),
          dirty ? h('span', { className: '__wg_dirty' }, '有未保存的改动') : null,
        ),
        activity ? choices('写入防护', [['overview', '防护记录'], ['settings', '策略设置']], page, setPage, true) : null,
        activity && page === 'overview' ? h(Overview, { data: activity, effective, refresh, busy }) : null,
        activity && page === 'overview' && error ? h('div', { className: '__wg_err', role: 'alert' }, error) : null,
        h('div', { className: '__wg_options', hidden: !!activity && page !== 'settings' },
        h(
          'div',
          { className: '__wg_group' },
          h('span', { className: '__wg_title' }, '判定模式'),
          h(
            'div',
            { className: '__wg_line' },
            h('span', { className: '__wg_label' }, '模式'),
            h(
              'select',
              {
                className: '__wg_select',
                value: draft.mode,
                disabled: busy,
                onChange: (e) => patch((d) => { d.mode = e.target.value }),
              },
              MODES.map((m) => h('option', { key: m.value, value: m.value }, m.label)),
            ),
          ),
          h('span', { className: '__wg_hint' }, 'dry-run 记录写前判断。启用写后校验时也会读回可定位的文件，不拦截、不隔离、不发通知。'),
        ),

        h(
          'div',
          { className: '__wg_group' },
          h('span', { className: '__wg_title' }, 'Shell 写入检测'),
          SHELL_CHECKS.map(([key, name, hint]) =>
            h(Row, {
              key,
              name,
              hint,
              on: draft.shellChecks[key] !== false,
              disabled: busy,
              onChange: (on) => patch((d) => { d.shellChecks[key] = on }),
            }),
          ),
        ),

        h(
          'div',
          { className: '__wg_group' },
          h('span', { className: '__wg_title' }, '内容检测'),
          CONTENT_CHECKS.map(([key, name, hint]) =>
            h(Row, {
              key,
              name,
              hint,
              on: draft.contentChecks[key] !== false,
              disabled: busy,
              onChange: (on) => patch((d) => { d.contentChecks[key] = on }),
            }),
          ),
        ),

        h(
          'div',
          { className: '__wg_group' },
          h('span', { className: '__wg_title' }, '安全恢复'),
          h(Row, {
            name: '保留写前快照（默认关闭）', on: draft.snapshots === true, disabled: busy,
            hint: '仅执行防护且开启写后校验时生效。保留直接写入、编辑及部分补丁的原文件。Shell 不留快照。',
            onChange: on => patch(d => { d.snapshots = on }),
          }),
          h('div', { className: '__wg_note' }, '原文在本机未加密保存，可能包含敏感信息。单文件最多 1 MiB，合计 16 MiB、50 份，7 天过期。关闭后停止采集，已有快照不会立即删除。'),
          h('div', { className: '__wg_note' }, '同一 DSH_HOME 的实例共享快照开关。展开防护记录可以预览并另存旧版。补回已删除的文件请在原项目终端使用 dsh-write-guard-recover。')),
        h(
          'div',
          { className: '__wg_group' },
          h('span', { className: '__wg_title' }, '其他'),
          SWITCHES.map(([key, name, options]) => {
            if (Array.isArray(options)) {
              return h(
                'div',
                { className: '__wg_line', key },
                h('span', { className: '__wg_label' }, name),
                h(
                  'select',
                  {
                    className: '__wg_select',
                    value: draft[key],
                    disabled: busy,
                    onChange: (e) => patch((d) => { d[key] = e.target.value }),
                  },
                  options.map(([value, label]) => h('option', { key: value, value }, label)),
                ),
              )
            }
            return h(
              'div',
              { key },
              h(Row, {
                name: name + (restart(key) ? '（需重启）' : ''),
                on: draft[key] !== false,
                disabled: busy,
                onChange: (on) => patch((d) => { d[key] = on }),
              }),
            )
          }),
        ),

        h(
          'div',
          { className: '__wg_actions' },
          h(
            'button',
            { className: '__wg_btn __wg_primary', disabled: busy || !dirty, onClick: save },
            busy ? '保存中…' : '保存',
          ),
          h('button', { className: '__wg_btn', disabled: busy, onClick: reset }, '清除本面板的覆盖'),
          h('button', { className: '__wg_btn', disabled: busy, onClick: () => load(false) }, '重新读取'),
          notice ? h('span', { className: '__wg_ok' }, notice) : null,
          reminder ? h('span', { className: '__wg_note' }, reminder) : null,
          error ? h('span', { className: '__wg_err' }, error) : null,
        ),

        file ? h('span', { className: '__wg_note', style: { wordBreak: 'break-all' } }, '配置文件：' + file) : null,
        h('span', { className: '__wg_note' }, '关闭外部告警后，符合条件的提醒仍会在本地 alerts.jsonl 记录文件名与规则标题。'),
        h('span', { className: '__wg_note' }, '清除范围仅限本面板中的设置。阈值和扫描上限等其他覆盖可用 write_guard_config 清除。'),
        ),
      )
    }

    /* ── 插件 ────────────────────────────────────────────────────────────── */

    var inject = ['slots']

    function apply(ctx) {
      ensureCss()
      ctx.slots.inject('settings.section', function () {
        return ctx.slots.register(
          { name: 'settings.section', id: 'write-guard', order: 27, label: '写入防护' },
          function () {
            return h(Panel, {})
          },
        )
      })
    }

    exports.apply = apply
    exports.inject = inject
    return module.exports
  },
})
}
