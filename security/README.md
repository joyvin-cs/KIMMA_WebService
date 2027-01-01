# Security Gate（GitHub PR 门禁 + 定时全量扫描）

本目录是 `KIMMA_WebService` 接入的安全扫描门禁：PR 合入 `master` 前在华为云 Devbox 沙箱内做离线确定性扫描，另支持每日全量扫描。

## 方案要点

- **控制面**：GitHub Actions runner（`pull_request_target`，始终使用 base 分支的 workflow/配置/脚本）。PR 代码只作为被扫描的数据，不在 runner 上执行，也不执行仓库里的构建脚本。
- **执行面**：华为云 Devbox 沙箱（生产管理面、默认模板 `default`：openEuler 24.03 aarch64 / 1C2G）。源码、工具、漏洞库都在沙箱内；扫描器全部在沙箱内离线运行；扫完即销毁（`with` + TTL）。
- **工具链**：由 `security-kit` workflow 在 GitHub runner 上按锁定版本构建成 `linux/arm64` 离线包（工具二进制 + JDK + 离线 Trivy DB + Retire.js 漏洞库 + vendored Semgrep/Opengrep 规则），发布为 release 资产，扫描时校验 SHA256 后上传进沙箱。
- **确定性优先**：门禁结论 100% 由工具 + 脚本给出（`normalize.py` → `gate.py`）。不使用 AI/模型做扫描或放行。
- **严格门禁**：`gate.json` 中 `policy=strict, block_on_any=true, allow_waivers=false, fail_closed=true` —— 任意 finding（含规范类、低危）或任一必需工具未成功执行，均判定失败并阻断合入；不设基线豁免。

## 扫描项与工具

| 类别 | 工具 | 说明 |
|---|---|---|
| 密钥 | gitleaks 8.30.1 | 扫描当前源码树，默认规则 + 公司配置，`--redact` 脱敏 |
| SAST | Opengrep 2.3.0（Semgrep 规则语法） | vendored `semgrep-rules/java` + 自写 JSP XSS、Spring XML 明文口令规则 |
| 代码规范 | Checkstyle 14.6.0 | `google_checks.xml`，扫描 `src/` 与 `test/` |
| 代码质量 | PMD 7.31.0 | `rulesets/java/quickstart.xml` |
| 字节码安全 | SpotBugs 4.10.5 + FindSecBugs 1.14.0 | 先离线 `javac --release 8` 编译 `src/`（不执行构建脚本），再扫字节码 |
| 二方件漏洞 / SBOM | Trivy 0.77.0 | 扫描 `WebContent/WEB-INF/lib/*.jar`，离线 DB（含 Java DB），输出 CycloneDX 1.6 |
| 前端三方 JS | Retire.js 6.1.3 | 离线 `jsrepository-v5.json`，扫描 `WebContent` 下 JS（jquery 1.11.1 等） |
| 企业/官方 EOL 清单 | `security/advisories/advisories.json` | 按 SBOM 组件名+版本匹配确定性规则 |

## 产物（沙箱内生成）

```text
out/
  merged.sarif      # SARIF 2.1.0，上传 GitHub Code Scanning
  sbom.cdx.json     # CycloneDX 1.6 SBOM（Trivy）
  findings.json     # 归一化发现（含 fingerprint、incremental、changed_file）
  verdict.json      # 门禁结论（strict：任意 finding 或工具失败即 fail）
  summary.md        # PR 评论 / job summary
  tool_status.json  # 每个工具的 ok/error 与覆盖告警
  raw/              # 各工具原始输出
  logs/             # 各工具日志
```

## 仓库配置

1. `Settings → Secrets and variables → Actions` 增加 `DEVBOX_API_KEY`（Devbox 生产 API Key）。
2. `Settings → Branches → master` 保护：要求状态检查 `security-gate`（`publish.py` 用 `POST /repos/{repo}/statuses/{head_sha}` 上下文 `security-gate` 上报结果，这样即使 workflow 由 `pull_request_target` 触发，也能挂在 PR head 上被分支保护识别）。建议同时用 CODEOWNERS 保护 `.github/workflows/**` 与 `security/**`，并开启 "Require approvals"。
3. 首次接入：先合入本目录（此时 base 尚无 workflow，不会触发门禁），再 `workflow_dispatch` 触发 `security-kit` 构建工具包，把输出的 SHA256 填进 `security/tool_versions.json` 的 `kit.sha256`（也可留空，运行时从 release 的 `scan-kit.sha256` 读取）。
4. 之后任何指向 `master` 的 PR 都会触发 `security-gate`。

## 触发方式

- PR：`pull_request_target`（`opened/synchronize/reopened/ready_for_review`，base=`master`）。
- 全量：`security-full.yml`，每日 `0 18 * * *`（UTC，北京时间 02:00）+ 手动 `workflow_dispatch`。
- 工具包：`security-kit.yml`，手动触发，输入 release tag（默认 `sec-kit-v1`）。换 tag 时要同步更新 `security/tool_versions.json`。

## 关键安全属性

- workflow、脚本、规则、门禁策略一律取自 **base 分支**（`actions/checkout` 显式 `ref: base.sha`）；PR 修改 `security/**` 或 `.github/workflows/**` 不会影响本次门禁。
- 扫描前会从沙箱内临时源码副本删除 PR 可控的 `.gitleaksignore/.semgrepignore/.opengrepignore/.trivyignore/.retireignore/.gitignore`，防止 PR 通过忽略文件“静音”。
- 工具包按 SHA256 校验；gitleaks/trivy/JDK 使用官方校验文件，其余记录在 `manifest.json` 和 release 中（production 建议再加签名校验）。
- 沙箱不接收任何 GitHub 写入凭据；源码通过 `codeload.github.com` 以提交 SHA 拉取（公开仓）。沙箱扫完即销毁，TTL 兜底。
- 扫描器全部离线：`SEMGREP_SEND_METRICS=off`，Trivy `--skip-db-update --skip-java-db-update --offline-scan`，Retire.js 本地漏洞库，Opengrep 仅用本地规则目录。

## 已知边界

- 严格模式下，KIMMA_WebService 的存量问题（48 个 jar 的 CVE、明文数据库口令、大量规范/质量问题）会阻断任何 PR，直到全部整改完成。这是按要求采取的“有问题就不准入”的结果；`summary.md` / `findings.json` 可作为整改清单。
- 由于沙箱访问 GitHub 的 git 协议很慢，本实现用 codeload tarball 拉取源码树（无 `.git` 历史），因此 gitleaks 扫描当前源码树，不做全历史扫描。历史密钥扫描可在后续用 runner 端 `git bundle` 方案补充。
- 私有仓库的 codeload 需要鉴权，当前流程面向公开仓；私有仓需改为 runner 端拉取后打成 bundle/tarball 传给沙箱。
- 沙箱为 aarch64 默认 1C2G；Set 模板支持 2C4G（`hermes-2u4g`）时可通过 `DEVBOX_TEMPLATE` 切换。
- AI/模型辅助未接入（按确认默认关闭）。

## 本地验证

```bash
python3 security/tests/test_gate.py      # normalize/gate 单元测试（无网络、无沙箱）
bash -n security/scripts/*.sh
```

## 工具版本升级

修改 `security/scripts/build_kit.sh` 顶部版本常量与 `security/tool_versions.json`，用新的 tag 触发 `security-kit`，更新 `tool_versions.json` 中的 `kit.sha256`，再提交 PR。