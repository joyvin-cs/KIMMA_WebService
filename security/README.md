# Security Gate（GitHub PR 门禁 + 定时全量扫描）

本目录是 `KIMMA_WebService` 接入的安全扫描门禁：PR 合入 `master` 前在华为云 Devbox 沙箱内做离线确定性扫描，另支持每日全量扫描。

## 方案要点

- **控制面**：GitHub Actions runner（`pull_request`，检出 base 提交中的 workflow/配置/脚本）。PR 代码只作为被扫描的数据，不在 runner 上执行，也不执行仓库里的构建脚本。
- **执行面**：华为云 Devbox 沙箱（生产管理面、默认模板 `default`：openEuler 24.03 aarch64 / 1C2G）。源码、工具、漏洞库都在沙箱内；扫描器全部在沙箱内离线运行；扫完即销毁（`with` + TTL）。
- **工具链**：由 `security-kit` workflow 在 GitHub runner 上按锁定版本构建成 `linux/arm64` 离线包（工具二进制 + JDK + OSV Maven 漏洞库 + Retire.js 漏洞库 + vendored Semgrep/Opengrep 规则），发布为 release 资产，扫描时校验 SHA256 后分块上传进沙箱（带 5xx 重试）。
- **确定性优先**：门禁结论 100% 由工具 + 脚本给出（`normalize.py` → `gate.py`）。不使用 AI/模型做扫描或放行。
- **严格门禁**：`gate.json` 中 `policy=strict, block_on_any=true, allow_waivers=false, fail_closed=true` —— 任意 finding（含规范类、低危）或任一必需工具未成功执行，均判定失败并阻断合入；不设基线豁免。

## 扫描项与工具

| 类别 | 工具 | 说明 |
|---|---|---|
| 密钥 | gitleaks 8.30.1 | 扫描当前源码树，默认规则，`--redact` 脱敏 |
| SAST | Opengrep 2.3.0（Semgrep 规则语法） | vendored `semgrep-rules/java` + 自写 JSP XSS、Spring XML 明文口令规则 |
| 代码规范 | Checkstyle 14.6.0 | `google_checks.xml`，扫描 `src/` 与 `test/` |
| 代码质量 | PMD 7.31.0 | `rulesets/java/quickstart.xml` |
| 字节码安全 | SpotBugs 4.10.5 + FindSecBugs 1.14.0 | 先离线 `javac --release 8` 编译 `src/`（不执行构建脚本），再扫字节码；编译依赖 Servlet API 与 JavaFX（仓库未内置） |
| SBOM | `make_sbom.py`（确定性脚本） | 从 JAR 的 `pom.properties` / `MANIFEST.MF` / 文件名 + 评审过的 group 映射生成 CycloneDX 1.6；坐标无法确定的 JAR 记为 finding |
| 二方件漏洞 | OSV-Scanner 2.8.1（离线） | 用 OSV Maven 离线库（约 11MB）扫描 SBOM，输出漏洞 ID / CVSS / 修复版本 |
| 前端三方 JS | Retire.js 6.1.3 | 离线 `jsrepository-v5.json`，扫描 `WebContent` 下 JS（jquery 1.11.1 等） |
| 企业/官方 EOL 清单 | `security/advisories/advisories.json` | 按 SBOM 组件名+版本匹配确定性规则 |

> 早期试验过的 Trivy `fs` 在 0.77.0 中显式禁用了 JAR 分析（`TypeJar` 属于 `TypeIndividualPkgs`），且 2027 年的 Trivy DB + Java DB 达 3.5GB、上传耗时约 12 分钟；因此切换为 `make_sbom.py` + OSV-Scanner 离线 Maven DB，工具包从 1.6GB 降到约 0.5GB。

## 产物（沙箱内生成）

```text
out/
  merged.sarif      # SARIF 2.1.0，上传 GitHub Code Scanning
  sbom.cdx.json     # CycloneDX 1.6 SBOM（make_sbom.py）
  sbom_unresolved.json   # 坐标无法确定的 JAR 清单
  findings.json     # 归一化发现（含 fingerprint、incremental、changed_file）
  verdict.json      # 门禁结论（strict：任意 finding 或工具失败即 fail）
  summary.md        # PR 评论 / job summary
  tool_status.json  # 每个工具的 ok/error 与覆盖告警
  raw/              # 各工具原始输出
  logs/             # 各工具日志
```

## 仓库配置

1. `Settings → Secrets and variables → Actions` 增加 `DEVBOX_API_KEY`（Devbox 生产 API Key）。
2. `Settings → Branches → master` 保护：要求状态检查 `security-gate`（`publish.py` 用 `POST /repos/{repo}/statuses/{head_sha}` 上下文 `security-gate` 上报结果）。建议同时用 CODEOWNERS 保护 `.github/workflows/**` 与 `security/**`，并开启 "Require approvals"。
3. 首次接入：先合入本目录（base 尚无 workflow 时 PR 不触发门禁），再 `workflow_dispatch` 触发 `security-kit` 构建工具包，把输出的 SHA256 填进 `security/tool_versions.json` 的 `kit.sha256`（也可留空，运行时从 release 的 `scan-kit.sha256` 读取）。
4. 之后任何指向 `master` 的 PR 都会触发 `security-gate`。

## 触发方式

- PR：`pull_request`（`opened/synchronize/reopened/ready_for_review`，base=`master`）。
- 全量：`security-full.yml`，每日 `0 18 * * *`（UTC，北京时间 02:00）+ 手动 `workflow_dispatch`。
- 工具包：`security-kit.yml`，手动触发，输入 release tag（默认 `sec-kit-v1`）。换 tag 时要同步更新 `security/tool_versions.json`。

> 说明：本仓库中 `pull_request_target` 事件启动即 `startup_failure`（连最小示例也失败），故门禁改用 `pull_request`。代价是 workflow 文件来自 PR 的合并提交，PR 理论上可修改门禁 workflow；因此必须配合 CODEOWNERS + 分支保护的 Code Owner 审批，且扫描脚本/策略/规则、基线均显式检出并取自 **PR base 提交**。Fork PR 拿不到 `DEVBOX_API_KEY`，会 fail-closed 红灯。

## 关键安全属性

- workflow、脚本、规则、门禁策略一律取自 **base 分支**（`actions/checkout` 显式 `ref: base.sha`）；PR 修改 `security/**` 不会影响本次门禁的扫描逻辑与阈值。
- 扫描前会从沙箱内临时源码副本删除 PR 可控的 `.gitleaksignore/.semgrepignore/.opengrepignore/.trivyignore/.retireignore/.gitignore`，防止 PR 通过忽略文件“静音”。
- 扫描树的构建是白名单式的：`src/`、`test/` + `WebContent` 下 `.jsp`/`.xml`，排除 `WEB-INF/classes`、`lib`、`js`、`css`、`img`，避免重复扫描编译产物与三方文件。
- 工具包按 SHA256 校验；gitleaks/JDK 使用官方校验文件，其余记录在 `manifest.json` 和 release 中。
- 沙箱不接收任何 GitHub 写入凭据；源码通过 `codeload.github.com` 以提交 SHA 拉取（公开仓）。沙箱扫完即销毁，TTL 兜底。
- 扫描器全部离线：`SEMGREP_SEND_METRICS=off`，OSV-Scanner `--offline` + 本地 Maven DB，Retire.js 本地漏洞库，Opengrep 仅用本地规则目录。
- 沙箱上传分块（16MB）+ 5xx 重试，避免 Devbox relay 瞬时 503 导致整次失败。

## 已知边界

- 严格模式下，KIMMA_WebService 的存量问题（JAR 的 CVE、明文数据库口令、大量规范/质量问题、`aopalliance.jar` 版本无法识别）会阻断任何 PR，直到全部整改完成。这是按要求采取的“有问题就不准入”的结果；`summary.md` / `findings.json` 可作为整改清单。
- JAR 漏洞匹配依赖 `make_sbom.py` 解析出的 Maven 坐标：`pom.properties` → `MANIFEST.MF` → 文件名 + `advisories/maven-groups.json`。坐标不完整的 JAR 不会静默跳过，会以 finding 形式阻断；新增第三方 JAR 若不在 group 映射中需补充映射。
- 由于沙箱访问 GitHub 的 git 协议很慢，本实现用 codeload tarball 拉取源码树（无 `.git` 历史），因此 gitleaks 扫描当前源码树，不做全历史扫描。历史密钥扫描可在后续用 runner 端 `git bundle` 方案补充。
- 私有仓库的 codeload 需要鉴权，当前流程面向公开仓；私有仓需改为 runner 端拉取后打成 bundle/tarball 传给沙箱。
- 沙箱为 aarch64 默认 1C2G；支持 2C4G 模板（`hermes-2u4g`）时可通过 `DEVBOX_TEMPLATE` 切换。
- AI/模型辅助未接入（按确认默认关闭）。

## 本地验证

```bash
python3 security/tests/test_gate.py      # normalize/gate 单元测试（无网络、无沙箱）
python3 security/scripts/make_sbom.py --repo-dir . --out /tmp/sbomtest \
  --group-map security/advisories/maven-groups.json
bash -n security/scripts/*.sh
```

## 工具版本升级

修改 `security/scripts/build_kit.sh` 顶部版本常量与 `security/tool_versions.json`，用新的 tag 触发 `security-kit`，更新 `tool_versions.json` 中的 `kit.tag` 与 `kit.sha256`，再提交 PR。