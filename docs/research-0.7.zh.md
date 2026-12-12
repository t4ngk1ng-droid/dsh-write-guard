# 写入防护 0.7 的设计依据和验证方法

本轮研究聚焦三个问题。开发者能否看懂一次审批，插件能否区分核验通过和未核验，以及恢复文件时怎样保护用户后续的修改。这里区分研究结论、同类实现和本项目实测。

## 1. 开发者会逐次检查审批吗

[Wu 等人的编码代理调查（预印本）](https://arxiv.org/abs/2611.10058)覆盖 203 名开发者。在自述会仔细检查大部分或全部生成代码的受访者中，61% 仍表示经常未经细看就批准至少一类代理动作。这个数字描述特定群体的自述习惯，无法推算任一插件中有多少次审批没被看过。

[Vance 等人的 SOUPS 2019 实验](https://www.usenix.org/conference/soups2019/presentation/vance)研究了警告习惯化。外观相似的普通通知也可能影响用户对安全警告的注意和遵从。实验场景与 DSH 有区别，本项目还需观察真实用户能否更快识别异常。

[DSH 审批文档](https://github.com/deepseek-ai/deepseek-harness/blob/bb6cdc38265d7e445b9ae6e18ff025cc918a9b87/docs/subsystems/approval.zh.md#L51-L88)区分工具调用、审批请求和宿主最终决定。0.7 通过 `displayReason` 提供本地化摘要，并保留原始 `reason`。一份补丁若涉及三个受检目标，其中两个要复核，计为三个目标、两个复核建议、最多一次审批请求。宿主可以直接处理请求，插件无法据此计算用户实际点击次数。

## 2. 写后检查能告诉用户什么

[Dhanorkar 等人的访谈（预印本）](https://arxiv.org/abs/2606.05391)涉及 17 位有经验的开发者，归纳出事前控制、共同规划、实时监控和事后回顾四类监督工作。这给了我们一个具体问题。用户回来查看记录时，能否判断文件是否已经写入，以及哪里还需要人工核对？

- 记录按执行和试运行分组，列出写前判断、写后结果与建议动作。复扫评分升高时可以对照两次评分。核验通过包括成功读回并完成复扫的文件和确认已删除的目标。核验尝试、跳过和异常各有记录。
- 常规编辑给出单处替换片段的 UTF-8 字节数。补丁统计明确标记为增加或移除的行，不把上下文算作新增行。整文件删除不估算行数。精确差异仍需对照原工具调用。
- 设置页汇总当前插件实例的各会话。浏览器只收到最近 50 个受检目标的摘要，不展示文件名、项目规则原文、命令、文件内容或隔离路径。汇总仍可反映时间、工具类别和改动规模。原会话可用 `write_guard_status` 的 `recordId` 查具体目标。编号在插件重启后重置。审计日志和隔离文件有独立的存储与隐私边界。

## 3. 哪些正常操作容易误拦

在 Windows 和 PowerShell 7.7 上，用 0.6.13 行为作对照。9 个扩展用例都能生成预期文件，但原先有 4 次写后误拦和 2 次额外审批。0.7 在同组用例中这两项均为零，11 个最终文件全部读回。这是针对已知问题的回归集，不能外推为实际用户的误报率。

- 新建目录后再复制或移动、同一调用内重命名，以及带方括号、逗号的字面路径需要按命令语义处理。插件仍核验最终文件。对于单独重命名一个已存在的普通文件，按源文件的父目录定位新文件。
- [PowerShell 的 Set-Content 编码选项](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/set-content?view=powershell-7.5#-encoding)影响最终字节。可确定的 PowerShell 7 直写替换支持 UTF-8、带字节序标记的 UTF-8 和 `Unicode`（UTF-16LE）。比对覆盖字节序标记和换行。
- 对于直接用 `Set-Content` 写临时文件再用 `Move-Item -Force` 覆盖旧文件的有限形式，要求临时文件之前不存在，目标在同目录、同设备，普通单链接文件身份已变，实际字节匹配预期 SHA-256，并做完整复扫。单凭原文件还在无法证明移动成功。编码或执行顺序不明确时保留严格检查。
- `Set-Location folder; Set-Content -Path target.txt -Value 'hello'` 中，第一条命令失败后第二条仍可能在原目录执行。标准组把它列为需审批且未读回。若意图明确，可以直接写 `Set-Content -LiteralPath 'folder/target.txt' -Value 'hello'`。

从仓库根目录运行，以下命令各自独立。工作流在临时目录使用合成文件，模拟许可和宿主文件工具。含 PowerShell 的分组运行真实的 `pwsh` 子进程。每组均可追加 `--json`。

| 命令 | 覆盖范围 |
| --- | --- |
| `node --test` | 全量自动化回归，包括默认工作流隔离检查 |
| `node scripts/smoke.mjs` | 注册和调用插件工具 |
| `node scripts/check-workflows.mjs` | 13 个基础场景，无需 PowerShell |
| `node scripts/check-workflows.mjs --pwsh` | 同一组基础场景加 18 个真实 PowerShell 场景，共 31 个 |
| `node scripts/check-workflows.mjs --extra` | 另 9 个真实 PowerShell 边界场景 |

标准组预期 25 次放行、6 次审批、0 次拒绝，36 个最终文件中 35 个能由插件确认。脚本独立比对磁盘上的预期文件，另用插件状态核对每个目标。两项必须分别达标。重复执行用来检查稳定性，不能增加独立样本数。

## 4. 恢复功能要先处理哪些冲突

[DSH 文件系统设计](https://github.com/deepseek-ai/deepseek-harness/blob/bb6cdc38265d7e445b9ae6e18ff025cc918a9b87/packages/fs/fs/README.zh.md#L69-L84)描述了目标、版本检查和单文件提交。[dsh-filesnap 的恢复流程](https://github.com/extracurricular-ai/dsh-filesnap/blob/832387bb8605be9ed6cd83c977bea954634e5653/src/recovery.ts#L179-L215)包含冲突判断与限时确认。[dsh-guard 的快照实现](https://github.com/netcatty/dsh-guard/blob/7e026078829675f794f1eca844795aa0517d8f2a/lib/snapshots.js#L1-L25)区分原先不存在、跳过备份与保留内容等情况。[FAST 2004 的 Versionfs 论文](https://www.usenix.org/legacy/event/fast04/tech/full_papers/muniswamy/muniswamy.pdf)区分版本保留策略与存储策略。

**0.7 不会自动备份、恢复或删除用户文件。** 写后阻断时文件可能已经改变。隔离副本可能是风险内容，不能当作写入前的原件。

下一步优先验证只读的冲突预览。候选设计需要显式启用快照，给单文件、总容量和保留期设限，区分没有旧文件与没有可用备份。人工确认后还需重新检查路径身份和当前版本。期间若用户又修改文件，应停下并保留两份内容。多文件操作需要逐项报告，不能承诺跨文件原子恢复。
