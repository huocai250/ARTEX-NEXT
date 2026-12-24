# test-results.md

> **历史文档标注（第十一轮）**：本文为历史阶段记录，内容反映当时状态，可能已被后续修复取代；当前行为以代码、CHANGELOG 与 USER-GUIDE 为准。


作者：火柴(huocai250) · 参考项目：ARTEX / ARTEX-Pro / artex-Intranet-Extended-Edition / ARTEX-Pro-wpsec · 许可证：AGPL-3.0

> 状态口径（2026-12-24 文档修正轮）：本轮补完项标“修复中/待验证”，待主对话终核；真实 PG/Docker/LLM/工具联调为环境阻塞。不虚报完成。

- 当前口径：`go test ./next/ -count=1 -v` = **214 条 PASS、0 FAIL（第十三轮口径：第十一轮 201 条 + 第十二轮新增 6 = 207 条 + 第十三轮新增 7）**（统计方式：`--- PASS` 行数，2026-12-24 第十三轮修复后本机实跑；193/189/183/169/156/142/138/128/116 分别为第十轮/第九轮/第八轮/第七轮/第六轮/第五轮/第三轮/第二轮/终核轮历史口径，不再作为当前数字）。`go vet ./next/ ./server/ ./cmd/...` PASS；前端 `tsc --noEmit` PASS。
- 历史快照：Phase 2–9 当时 `next` 测试由 9 增至 31 条；各 Phase 报告数字为当时记录，不再作为当前口径。
- Phase 8：`tsc --noEmit` PASS，静态构建成功，8 个 NEXT 路由预渲染（补完后待终核重跑）。
- Phase 10：linux/amd64、linux/arm64、windows/amd64、darwin/amd64、darwin/arm64 交叉编译 PASS。
- Phase 11：全仓 24 包 PASS（补完轮后待终核重跑）；agent fixture 真 bug 已修；server 47 测试因无 PG 未跑通，traffic 1 测试因网络超时（环境阻塞）。
- 漏洞扫描：govulncheck 仅 `./next/` 无漏洞；npm audit 未完成（registry 403），见 vuln-scan-20261224.md。
