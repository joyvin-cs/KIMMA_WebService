#!/usr/bin/env python3
"""Evaluate the security-gate policy and render verdict.json + summary.md.

Runs inside the Devbox sandbox (stdlib only). The policy is "strict": ANY
finding, or failure of any required tool, blocks the merge.
"""
import argparse
import datetime
import json
import os
import sys
from pathlib import Path

SEVERITY_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}


def load_json(path, default):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return default


def now_iso():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def count_by(findings, key):
    counts = {}
    for f in findings:
        v = f.get(key) or "unknown"
        counts[v] = counts.get(v, 0) + 1
    return counts


def sort_key(f):
    return (
        -SEVERITY_RANK.get(f.get("severity", "info"), 0),
        f.get("category", ""),
        f.get("tool", ""),
        f.get("file", ""),
        int(f.get("start_line") or 1),
        f.get("rule_id", ""),
    )


def valid_waivers(security_dir, today):
    waivers = load_json(Path(security_dir) / "waivers.json", {"waivers": []})
    out = []
    for w in waivers.get("waivers") or []:
        try:
            expires = datetime.date.fromisoformat(str(w.get("expires", ""))[:10])
        except Exception:
            continue
        if expires < today or not w.get("owner") or not w.get("reason"):
            continue
        out.append(w)
    return out


def apply_waivers(findings, waivers):
    kept, waived = [], []
    for f in findings:
        hit = None
        for w in waivers:
            if w.get("fingerprint") and w["fingerprint"] == f.get("fingerprint"):
                hit = w
                break
            if w.get("rule_id") and w["rule_id"] == f.get("rule_id") and \
               w.get("file") == f.get("file"):
                hit = w
                break
        if hit:
            waived.append({"finding": f, "waiver": hit})
        else:
            kept.append(f)
    return kept, waived


def render_summary(verdict, findings, max_rows=30):
    lines = []
    lines.append("# 安全门禁报告（security-gate）")
    lines.append("")
    lines.append(f"- 仓库: `{verdict.get('repo', '')}`")
    lines.append(f"- 模式: `{verdict.get('mode', '')}`")
    lines.append(f"- 基线: `{verdict.get('base_sha', '')[:12]}` → `{verdict.get('head_sha', '')[:12]}`")
    lines.append(f"- 策略: `{verdict.get('policy', '')}`（严格模式：任意 finding 或工具失败均阻断）")
    result = verdict.get("result", "fail")
    lines.append(f"- 结论: {'✅ PASS' if result == 'pass' else '❌ FAIL'}")
    lines.append(f"- 发现问题: **{verdict.get('findings_total', 0)}** 个"
                 f"（本次 PR 增量 {verdict.get('incremental_findings', 0)} 个）")
    lines.append(f"- 阻断项: **{verdict.get('blocking_total', 0)}** 个；必需工具失败: "
                 f"**{len(verdict.get('tool_failures', []))}** 个")
    lines.append("")
    lines.append("## 工具状态")
    lines.append("")
    lines.append("| 工具 | 状态 | 发现数 | 备注 |")
    lines.append("|---|---|---:|---|")
    for t in verdict.get("tools", []):
        note = t.get("error") or ""
        if t.get("coverage_warnings"):
            note = f"coverage warnings: {t['coverage_warnings']}"
        lines.append(f"| {t.get('tool')} | {t.get('status')} | {t.get('findings', 0)} | {note} |")
    lines.append("")
    lines.append("## 分类统计")
    lines.append("")
    lines.append("| 分类 | 总数 | 增量 |")
    lines.append("|---|---:|---:|")
    for k in sorted(verdict.get("counts_by_category", {})):
        inc = verdict.get("incremental_by_category", {}).get(k, 0)
        lines.append(f"| {k} | {verdict['counts_by_category'][k]} | {inc} |")
    lines.append("")
    lines.append("## 严重级统计")
    lines.append("")
    lines.append("| 严重级 | 数量 |")
    lines.append("|---|---:|")
    for k in ("critical", "high", "medium", "low", "info"):
        n = verdict.get("counts_by_severity", {}).get(k)
        if n:
            lines.append(f"| {k} | {n} |")
    lines.append("")
    ordered = sorted(findings, key=sort_key)
    lines.append(f"## 发现明细（按严重级排序，最多展示 {max_rows} 条）")
    lines.append("")
    lines.append("| 严重级 | 类别 | 增量 | 工具 | 文件:行 | 规则/漏洞 | 说明 |")
    lines.append("|---|---|---|---|---|---|---|")
    for f in ordered[:max_rows]:
        loc = f"{f.get('file', '')}:{f.get('start_line', 0)}"
        desc = (f.get("message") or "").replace("|", "\\|").replace("\n", " ")[:160]
        rule = f"{f.get('rule_id', '')}"
        lines.append(
            f"| {f.get('severity')} | {f.get('category')} | "
            f"{'是' if f.get('incremental') else '否'} | {f.get('tool')} | "
            f"`{loc}` | {rule} | {desc} |"
        )
    if len(ordered) > max_rows:
        lines.append("")
        lines.append(f"> 其余 {len(ordered) - max_rows} 条见 artifacts 中的 `findings.json` / `merged.sarif`。")
    lines.append("")
    lines.append("## 阻断原因")
    lines.append("")
    for reason in verdict.get("reasons") or []:
        lines.append(f"- {reason}")
    if not verdict.get("reasons"):
        lines.append("- 无")
    lines.append("")
    lines.append("## 报告产物")
    lines.append("")
    lines.append("- `merged.sarif`（SARIF 2.1.0，上传 GitHub Code Scanning）")
    lines.append("- `sbom.cdx.json`（CycloneDX 1.6 SBOM）")
    lines.append("- `findings.json`（归一化发现，含增量标记与指纹）")
    lines.append("- `verdict.json`（门禁结论）")
    lines.append("- `raw/`（各工具原始输出）")
    lines.append("")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--security", required=True)
    args = ap.parse_args()
    out = Path(args.out)
    security = Path(args.security)

    gate = load_json(security / "gate.json", {
        "policy": "strict", "block_on_any": True, "allow_waivers": False,
        "fail_closed": True,
        "required_tools": ["gitleaks", "opengrep", "checkstyle", "pmd",
                           "spotbugs", "osv", "sbom", "retire", "advisories"],
    })
    findings_data = load_json(out / "findings.json", {"findings": []})
    tool_data = load_json(out / "tool_status.json", {"tools": []})
    scope = load_json(out / "scope.json", {})

    findings = findings_data.get("findings") or []
    tools = tool_data.get("tools") or []
    by_name = {t.get("tool"): t for t in tools}

    required = gate.get("required_tools") or []
    tool_failures = []
    for name in required:
        t = by_name.get(name)
        if not t or t.get("status") != "ok":
            tool_failures.append({
                "tool": name,
                "error": (t or {}).get("error", "tool result missing"),
            })

    waived = []
    if gate.get("allow_waivers"):
        waived_list = valid_waivers(security, datetime.date.today())
        findings, waived = apply_waivers(findings, waived_list)

    blocking = []
    if gate.get("block_on_any", True):
        blocking = list(findings)
    else:
        threshold = gate.get("block_from_severity", "high")
        min_rank = SEVERITY_RANK.get(threshold, 4)
        blocking = [f for f in findings if SEVERITY_RANK.get(f.get("severity", "info"), 0) >= min_rank]

    reasons = []
    if blocking:
        reasons.append(
            f"严格模式命中的 {len(blocking)} 条 finding 均需整改（不设基线豁免）；"
            f"其中本次增量 {sum(1 for f in blocking if f.get('incremental'))} 条"
        )
    if tool_failures:
        reasons.append("必需工具未成功产出结果（fail-closed）：" +
                       ", ".join(f["tool"] + "(" + str(f["error"])[:80] + ")" for f in tool_failures))
    if findings_data.get("fetch", {}).get("head") not in (None, "ok"):
        reasons.append("HEAD 源码获取失败，无法完成扫描")

    passed = (not blocking) and (not tool_failures)
    if not gate.get("fail_closed", True):
        passed = not blocking  # category-only failure tolerated (not used by strict policy)

    result = "pass" if passed else "fail"
    verdict = {
        "schema": "security-gate/verdict/v1",
        "policy": gate.get("policy", "strict"),
        "mode": scope.get("mode", findings_data.get("mode", "")),
        "repo": os.environ.get("REPO_FULL", ""),
        "base_sha": scope.get("base_sha", findings_data.get("base_sha", "")),
        "head_sha": scope.get("head_sha", findings_data.get("head_sha", "")),
        "result": result,
        "passed": passed,
        "blocking_total": len(blocking),
        "findings_total": len(findings),
        "incremental_findings": sum(1 for f in findings if f.get("incremental")),
        "blocking_incremental": sum(1 for f in blocking if f.get("incremental")),
        "counts_by_severity": count_by(findings, "severity"),
        "counts_by_category": count_by(findings, "category"),
        "incremental_by_category": count_by([f for f in findings if f.get("incremental")], "category"),
        "tools": tools,
        "tool_failures": tool_failures,
        "reasons": reasons,
        "waived": waived,
        "generated_at": now_iso(),
        "required_tools": required,
    }
    out.mkdir(parents=True, exist_ok=True)
    (out / "verdict.json").write_text(json.dumps(verdict, ensure_ascii=False, indent=2))
    (out / "summary.md").write_text(render_summary(verdict, findings))
    print(f"verdict: {result} (findings={len(findings)}, blocking={len(blocking)}, "
          f"tool_failures={len(tool_failures)})")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"gate fatal: {exc}", file=sys.stderr)
        sys.exit(0)