#!/usr/bin/env python3
"""Normalize raw scanner outputs into findings.json + SARIF 2.1.0.

Runs inside the Devbox sandbox (stdlib only).
"""
import argparse
import difflib
import hashlib
import json
import os
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import quote

SEVERITY_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
BINARY_EXTS = {
    ".jar", ".class", ".zip", ".war", ".ear", ".png", ".jpg", ".jpeg", ".gif",
    ".ico", ".woff", ".woff2", ".ttf", ".eot", ".pdf", ".so", ".a", ".bin",
}


class RawError(Exception):
    pass


def sha256_text(text):
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def read_json(path):
    p = Path(path)
    if not p.is_file():
        raise RawError(f"missing {p.name}")
    if p.stat().st_size == 0:
        raise RawError(f"empty {p.name}")
    try:
        return json.loads(p.read_text(encoding="utf-8", errors="replace"))
    except Exception as exc:
        raise RawError(f"invalid json {p.name}: {exc}")


def local(tag):
    return tag.split("}", 1)[-1] if "}" in tag else tag


def norm_path(path, roots):
    if not path:
        return ""
    s = str(path).replace("\\", "/")
    for root in list(roots) + ["/work/head", "/work/base", "/work/scan"]:
        r = str(root).rstrip("/") + "/"
        if s.startswith(r):
            s = s[len(r):]
    if s.startswith("./"):
        s = s[2:]
    return s.lstrip("/")


def make_finding(tool, rule_id, category, severity, file, line, message, **extra):
    f = {
        "tool": tool,
        "rule_id": str(rule_id or "").strip()[:300] or "unknown",
        "category": category,
        "severity": severity if severity in SEVERITY_RANK else "info",
        "file": file or "",
        "start_line": int(line) if line else 1,
        "message": (message or "").strip()[:1500],
    }
    f.update(extra)
    return f


# ------------------------- raw output parsers -------------------------

def parse_gitleaks(out_dir, roots, state):
    data = read_json(Path(out_dir) / "raw" / "gitleaks.json")
    if not isinstance(data, list):
        raise RawError("gitleaks report is not a list")
    findings = []
    for item in data:
        rule = item.get("RuleID") or item.get("RuleID".lower()) or "secret"
        fp = item.get("Fingerprint") or ""
        msg = item.get("Description") or "potential secret detected"
        f = make_finding(
            "gitleaks", rule, "secret", "high",
            norm_path(item.get("File", ""), roots),
            item.get("StartLine") or 1,
            msg + "（值已脱敏）",
            cve="",
            fp_extra=str(fp),
            redacted=True,
        )
        findings.append(f)
    state["gitleaks"] = {"tool": "gitleaks", "status": "ok", "findings": len(findings)}
    return findings


def parse_opengrep(out_dir, roots, state):
    data = read_json(Path(out_dir) / "raw" / "opengrep.json")
    if not isinstance(data, dict) or "results" not in data:
        raise RawError("opengrep report has no results")
    findings = []
    for r in data.get("results") or []:
        extra = r.get("extra") or {}
        sev_raw = str(extra.get("severity") or "INFO").upper()
        sev = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}.get(sev_raw, "low")
        md = extra.get("metadata") or {}
        cwe = md.get("cwe") or md.get("CWE") or []
        if isinstance(cwe, str):
            cwe = [cwe]
        start = (r.get("start") or {}).get("line") or 1
        findings.append(make_finding(
            "opengrep", r.get("check_id") or "opengrep-rule", "sast", sev,
            norm_path(r.get("path", ""), roots), start,
            extra.get("message") or "semantic rule matched",
            cwe=list(cwe), fp_extra="",
        ))
    errors = data.get("errors") or []
    state["opengrep"] = {
        "tool": "opengrep", "status": "ok", "findings": len(findings),
        "coverage_warnings": len(errors),
        "coverage_error_sample": [str(e)[:200] for e in errors[:5]],
    }
    return findings


def parse_checkstyle(out_dir, roots, state):
    path = Path(out_dir) / "raw" / "checkstyle.xml"
    if not path.is_file() or path.stat().st_size == 0:
        raise RawError("missing checkstyle.xml")
    try:
        root = ET.parse(path).getroot()
    except Exception as exc:
        raise RawError(f"invalid checkstyle xml: {exc}")
    if local(root.tag) != "checkstyle":
        raise RawError(f"unexpected checkstyle root {root.tag}")
    findings = []
    for file_el in root:
        if local(file_el.tag) != "file":
            continue
        fname = norm_path(file_el.get("name", ""), roots)
        for err in file_el:
            if local(err.tag) != "error":
                continue
            src = err.get("source", "checkstyle")
            rule = src.split(".")[-1]
            sev_raw = (err.get("severity") or "warning").lower()
            sev = {"error": "medium", "warning": "low", "info": "info"}.get(sev_raw, "low")
            findings.append(make_finding(
                "checkstyle", rule, "style", sev, fname, err.get("line") or 1,
                err.get("message") or "checkstyle violation", fp_extra=err.get("column") or "",
            ))
    state["checkstyle"] = {"tool": "checkstyle", "status": "ok", "findings": len(findings)}
    return findings


def parse_pmd(out_dir, roots, state):
    path = Path(out_dir) / "raw" / "pmd.xml"
    if not path.is_file() or path.stat().st_size == 0:
        raise RawError("missing pmd.xml")
    try:
        root = ET.parse(path).getroot()
    except Exception as exc:
        raise RawError(f"invalid pmd xml: {exc}")
    if local(root.tag) != "pmd":
        raise RawError(f"unexpected pmd root {root.tag}")
    findings = []
    for file_el in root.iter():
        if local(file_el.tag) != "file":
            continue
        fname = norm_path(file_el.get("name", ""), roots)
        for v in file_el:
            if local(v.tag) != "violation":
                continue
            prio = str(v.get("priority") or "3")
            sev = {"1": "medium", "2": "medium", "3": "low", "4": "low", "5": "info"}.get(prio, "low")
            msg = (v.text or "").strip()
            findings.append(make_finding(
                "pmd", v.get("rule") or "pmd-rule", "style", sev, fname,
                v.get("beginline") or 1, msg or "pmd violation",
                fp_extra=v.get("ruleset") or "",
            ))
    state["pmd"] = {"tool": "pmd", "status": "ok", "findings": len(findings)}
    return findings


def resolve_java_source(sourcepath, classname, head_dir):
    cands = []
    sp = (sourcepath or "").replace("\\", "/").lstrip("/")
    if sp:
        cands += [sp, f"src/{sp}", f"test/{sp}"]
    if classname:
        rel = classname.replace(".", "/") + ".java"
        cands += [f"src/{rel}", f"test/{rel}", rel]
    for c in cands:
        if (Path(head_dir) / c).is_file():
            return c
    return cands[0] if cands else ""


def parse_spotbugs(out_dir, roots, state):
    head_dir = state.get("head_dir", "")
    compile_info = {}
    cpath = Path(out_dir) / "compile.json"
    if cpath.is_file():
        try:
            compile_info = json.loads(cpath.read_text())
        except Exception:
            compile_info = {}
    if compile_info.get("status") != "ok":
        raise RawError("javac compile failed; spotbugs had no bytecode")
    path = Path(out_dir) / "raw" / "spotbugs.xml"
    if not path.is_file() or path.stat().st_size == 0:
        raise RawError("missing spotbugs.xml")
    try:
        root = ET.parse(path).getroot()
    except Exception as exc:
        raise RawError(f"invalid spotbugs xml: {exc}")
    findings = []
    for bi in root:
        if local(bi.tag) != "BugInstance":
            continue
        btype = bi.get("type") or "spotbugs-bug"
        category = (bi.get("category") or "").upper()
        cat = "sast" if category in ("SECURITY", "MALICIOUS_CODE") else "quality"
        prio = str(bi.get("priority") or "2")
        sev = {"1": "high", "2": "medium", "3": "low", "4": "low", "5": "info"}.get(prio, "low")
        msg = ""
        source_line = None
        for child in bi:
            nm = local(child.tag)
            if nm == "LongMessage" and child.text:
                msg = child.text.strip()
            elif nm == "ShortMessage" and child.text and not msg:
                msg = child.text.strip()
            elif nm == "SourceLine" and source_line is None:
                source_line = child
        if source_line is None:
            for el in bi.iter():
                if local(el.tag) == "SourceLine" and (el.get("sourcepath") or el.get("start")):
                    source_line = el
                    break
        sourcepath = source_line.get("sourcepath", "") if source_line is not None else ""
        classname = source_line.get("classname", "") if source_line is not None else ""
        line = int(source_line.get("start") or 1) if source_line is not None else 1
        fname = resolve_java_source(sourcepath, classname, head_dir)
        findings.append(make_finding(
            "spotbugs", btype, cat, sev, fname, line,
            msg or "spotbugs/FindSecBugs bug", fp_extra=classname,
        ))
    state["spotbugs"] = {"tool": "spotbugs", "status": "ok", "findings": len(findings)}
    return findings


def parse_osv(out_dir, roots, state):
    data = read_json(Path(out_dir) / "raw" / "osv.json")
    if not isinstance(data, dict) or "results" not in data:
        raise RawError("osv report has no results")
    sbom = read_json(Path(out_dir) / "sbom.cdx.json")
    path_by_purl = {}
    for c in sbom.get("components") or []:
        purl = c.get("purl") or ""
        paths = []
        for prop in c.get("properties") or []:
            if prop.get("name") == "security-gate:jarPaths":
                paths = [p for p in (prop.get("value") or "").split(";") if p]
        if purl and paths:
            path_by_purl[purl] = paths

    def sev_from_score(score):
        try:
            v = float(score)
        except Exception:
            return None
        if v >= 9.0:
            return "critical"
        if v >= 7.0:
            return "high"
        if v >= 4.0:
            return "medium"
        return "low"

    findings = []
    for res in data.get("results") or []:
        for pkg in res.get("packages") or []:
            p = pkg.get("package") or {}
            purl = p.get("purl") or ""
            name = p.get("name") or ""
            version = p.get("version") or ""
            paths = path_by_purl.get(purl) or [""]
            vulns = pkg.get("vulnerabilities") or []
            groups = pkg.get("groups") or []
            by_id = {}
            for v in vulns:
                for i in [v.get("id")] + list(v.get("aliases") or []):
                    if i:
                        by_id[i] = v
            if not groups:
                groups = [{"ids": [v.get("id")], "aliases": list(v.get("aliases") or []),
                           "max_severity": ""} for v in vulns if v.get("id")]
            for g in groups:
                ids = list(g.get("ids") or [])
                aliases = list(g.get("aliases") or [])
                all_ids = ids + [a for a in aliases if a not in ids]
                cve = next((x for x in all_ids if str(x).startswith("CVE-")), "")
                rule = cve or (ids[0] if ids else (aliases[0] if aliases else "OSV"))
                vrec = next((by_id[i] for i in all_ids if i in by_id), {}) or {}
                sev = sev_from_score(g.get("max_severity"))
                if not sev:
                    ds = str((vrec.get("database_specific") or {}).get("severity") or "").lower()
                    sev = ds if ds in SEVERITY_RANK else "medium"
                summary = vrec.get("summary") or vrec.get("details") or "OSV vulnerability"
                fixes = []
                for aff in vrec.get("affected") or []:
                    for rng in aff.get("ranges") or []:
                        for ev in rng.get("events") or []:
                            if ev.get("fixed"):
                                fixes.append(str(ev["fixed"]))
                fix = ", ".join(sorted(set(fixes)))
                msg = summary + (f"（修复版本: {fix}）" if fix else "（请升级到不受影响版本）")
                main_id = ids[0] if ids else (aliases[0] if aliases else rule)
                for path in paths:
                    findings.append(make_finding(
                        "osv", rule, "sca", sev, norm_path(path, roots), 1, msg,
                        component=name, version=version, fix_version=fix,
                        cve=cve, cves=sorted({x for x in all_ids if str(x).startswith("CVE-")}),
                        url=f"https://osv.dev/vulnerability/{main_id}",
                        fp_extra=str(g.get("max_severity") or ""),
                    ))
    state["osv"] = {"tool": "osv", "status": "ok", "findings": len(findings)}
    return findings


def parse_sbom(out_dir, roots, state):
    sbom = read_json(Path(out_dir) / "sbom.cdx.json")
    comps = sbom.get("components")
    if not isinstance(comps, list):
        raise RawError("SBOM components missing")
    unresolved = []
    upath = Path(out_dir) / "sbom_unresolved.json"
    if upath.is_file():
        try:
            unresolved = json.loads(upath.read_text()).get("unresolved") or []
        except Exception:
            unresolved = []
    findings = []
    for u in unresolved:
        findings.append(make_finding(
            "sbom", "unidentifiable-jar", "sca", "medium",
            norm_path(u.get("jarPath", ""), roots), 1,
            "JAR 的 Maven 坐标无法确定（" + str(u.get("reason") or "unknown") +
            "），无法匹配漏洞库；请固定并补充可识别的 Maven 元数据",
            component=u.get("artifact", ""), version=u.get("version", ""),
            fp_extra=str(u.get("reason") or ""),
        ))
    state["sbom"] = {"tool": "sbom", "status": "ok", "findings": len(findings),
                     "components": len(comps), "unresolved_jars": len(unresolved)}
    return findings


def parse_retire(out_dir, roots, state):
    data = read_json(Path(out_dir) / "raw" / "retire.json")
    if isinstance(data, dict):
        items = data.get("data") or []
        errors = data.get("errors") or []
    elif isinstance(data, list):
        items = data
        errors = []
    else:
        raise RawError("unexpected retire json")
    findings = []
    for item in items:
        fname = norm_path(item.get("file", ""), roots)
        for res in item.get("results") or []:
            comp = res.get("component") or ""
            version = res.get("version") or ""
            for v in res.get("vulnerabilities") or []:
                ids = v.get("identifiers") or {}
                cves = ids.get("CVE") or []
                if isinstance(cves, str):
                    cves = [cves]
                issue = ids.get("issue") or ""
                rule = cves[0] if cves else (issue or f"retire-{comp}")
                sev = str(v.get("severity") or "medium").lower()
                if sev not in SEVERITY_RANK:
                    sev = "medium"
                info = v.get("info") or []
                if isinstance(info, list):
                    msg = "; ".join(str(x) for x in info)
                else:
                    msg = str(info)
                findings.append(make_finding(
                    "retire", rule, "sca", sev, fname, 1,
                    msg or f"{comp} {version} has a known vulnerability",
                    component=comp, version=version, cve=cves[0] if cves else "",
                    cves=list(cves), url="", fp_extra="",
                ))
    state["retire"] = {
        "tool": "retire", "status": "ok", "findings": len(findings),
        "warnings": len(errors),
    }
    return findings


def parse_advisories(out_dir, roots, state, existing):
    sbom = read_json(Path(out_dir) / "sbom.cdx.json")
    comps = sbom.get("components") or []
    adv_path = Path(state["security_dir"]) / "advisories" / "advisories.json"
    try:
        advisories = json.loads(adv_path.read_text(encoding="utf-8")).get("advisories") or []
    except Exception as exc:
        raise RawError(f"invalid advisories file: {exc}")
    findings = []
    for adv in advisories:
        name = str(adv.get("component") or "").lower()
        version = str(adv.get("version") or "")
        if not name or not version:
            continue
        for c in comps:
            cname = str(c.get("name") or "").lower()
            cver = str(c.get("version") or "")
            if cver != version:
                continue
            if not (cname == name or cname.endswith(":" + name) or cname.split("/")[-1] == name):
                continue
            cve = adv.get("cve") or ""
            dup = False
            if cve:
                for f in existing:
                    if f.get("category") == "sca" and f.get("cve") == cve and \
                       f.get("component", "").lower() == cname and f.get("version") == cver:
                        dup = True
                        break
            if dup:
                continue
            findings.append(make_finding(
                "advisories", adv.get("id") or "policy-advisory", "sca",
                adv.get("severity") or "medium", "", 1,
                adv.get("title") or "official/policy advisory",
                component=c.get("name") or "", version=cver,
                cve=cve, cves=[cve] if cve else [], url=adv.get("url") or "",
                fp_extra=str(adv.get("type") or "policy"),
            ))
    state["advisories"] = {"tool": "advisories", "status": "ok", "findings": len(findings)}
    return findings


# ------------------------- incremental diff -------------------------

def collect_files(root):
    out = {}
    root = Path(root)
    if not root.is_dir():
        return out
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in (".git",)]
        for name in filenames:
            p = Path(dirpath) / name
            rel = p.relative_to(root).as_posix()
            out[rel] = p
    return out


def added_ranges(old_text, new_text):
    old_lines = old_text.splitlines()
    new_lines = new_text.splitlines()
    ranges = []
    new_line = 0
    for line in difflib.unified_diff(old_lines, new_lines, n=0, lineterm=""):
        if line.startswith("@@"):
            m = re.search(r"\+(\d+)(?:,(\d+))?", line)
            if m:
                new_line = int(m.group(1))
            continue
        if line.startswith(("+++", "---")):
            continue
        if line.startswith("+"):
            ranges.append((new_line, new_line))
            new_line += 1
        elif line.startswith(" "):
            new_line += 1
    merged = []
    for s, e in ranges:
        if merged and s <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], e))
        else:
            merged.append((s, e))
    return merged


def compute_changes(base_dir, head_dir):
    base = collect_files(base_dir)
    head = collect_files(head_dir)
    changed = set()
    ranges = {}
    for rel, p in head.items():
        if rel not in base:
            changed.add(rel)
            ranges[rel] = [(1, 10 ** 9)]
            continue
        bp = base[rel]
        try:
            if p.stat().st_size == bp.stat().st_size and p.read_bytes() == bp.read_bytes():
                continue
        except OSError:
            pass
        changed.add(rel)
        if p.suffix.lower() in BINARY_EXTS:
            ranges[rel] = [(1, 10 ** 9)]
            continue
        try:
            ranges[rel] = added_ranges(
                bp.read_text(encoding="utf-8", errors="replace"),
                p.read_text(encoding="utf-8", errors="replace"),
            )
        except OSError:
            ranges[rel] = [(1, 10 ** 9)]
    for rel in base:
        if rel not in head:
            changed.add(rel)  # deleted files are not findings, keep the set for reporting
    return changed, ranges


# ------------------------- finalize + SARIF -------------------------

def finalize_findings(findings, changed, ranges):
    seen = set()
    result = []
    for f in findings:
        f = dict(f)
        file = f.get("file") or ""
        f["changed_file"] = file in changed if file else False
        inc = False
        if file in changed:
            rng = ranges.get(file)
            if rng is None:
                inc = True
            elif rng and any(s <= f["start_line"] <= e for s, e in rng):
                inc = True
        f["incremental"] = inc
        f["cve"] = f.get("cve") or ""
        f["cves"] = f.get("cves") or ([f["cve"]] if f["cve"] else [])
        f["component"] = f.get("component") or ""
        f["version"] = f.get("version") or ""
        f["fix_version"] = f.get("fix_version") or ""
        f["url"] = f.get("url") or ""
        f["cwe"] = f.get("cwe") or []
        fp_src = "|".join([
            f["tool"], f["rule_id"], file, str(f.get("start_line", 1)),
            f.get("component", ""), f.get("version", ""), f.get("cve", ""),
            str(f.get("fp_extra", "")),
        ])
        f["fingerprint"] = "sha256:" + sha256_text(fp_src)
        f.pop("fp_extra", None)
        key = (f["tool"], f["rule_id"], file, f["start_line"], f.get("component", ""),
               f.get("version", ""), f.get("cve", ""), f["message"])
        if key in seen:
            continue
        seen.add(key)
        result.append(f)
    result.sort(key=lambda x: (
        -SEVERITY_RANK.get(x["severity"], 0),
        x["category"], x["tool"], x["file"], x["start_line"], x["rule_id"],
    ))
    return result


def sarif_level(sev):
    if sev in ("critical", "high"):
        return "error"
    if sev == "medium":
        return "warning"
    return "note"


def security_severity(sev):
    return {"critical": "9.0", "high": "7.0", "medium": "5.0", "low": "3.0", "info": "0.0"} \
        .get(sev, "0.0")


def build_sarif(findings, meta):
    rules = {}
    results = []
    for f in findings[:20000]:
        rid = f"{f['tool']}/{f['rule_id']}"
        if rid not in rules:
            rules[rid] = {
                "id": rid,
                "name": f["rule_id"],
                "shortDescription": {"text": f"{f['tool']} rule {f['rule_id']}"},
                "defaultConfiguration": {"level": sarif_level(f["severity"])},
                "properties": {
                    "category": f["category"],
                    "severity": f["severity"],
                    "security-severity": security_severity(f["severity"]),
                    "tags": [f["category"]],
                },
            }
        region = {"startLine": max(1, int(f.get("start_line") or 1))}
        loc = {"physicalLocation": {
            "artifactLocation": {"uri": quote(f["file"] or ".", safe="/")},
            "region": region,
        }}
        result = {
            "ruleId": rid,
            "level": sarif_level(f["severity"]),
            "message": {"text": f["message"]},
            "locations": [loc],
            "partialFingerprints": {"primaryLocationLineHash": f["fingerprint"]},
            "properties": {
                "category": f["category"],
                "severity": f["severity"],
                "tool": f["tool"],
                "incremental": f["incremental"],
                "component": f.get("component", ""),
                "version": f.get("version", ""),
                "fixVersion": f.get("fix_version", ""),
            },
        }
        results.append(result)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "security-gate",
                    "version": meta.get("gate_version", "1.0.0"),
                    "informationUri": meta.get("repo_url", "https://github.com/"),
                    "rules": list(rules.values()),
                },
            },
            "results": results,
            "invocations": [{
                "executionSuccessful": True,
                "commandLine": "security/scripts/run_scans.sh",
                "properties": {
                    "mode": meta.get("mode", ""),
                    "head_sha": meta.get("head_sha", ""),
                    "base_sha": meta.get("base_sha", ""),
                    "truncatedResults": len(findings) > 20000,
                },
            }],
        }],
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--security", required=True)
    ap.add_argument("--repo-dir", required=True)
    ap.add_argument("--base-dir", required=True)
    args = ap.parse_args()

    out_dir = Path(args.out)
    security_dir = Path(args.security)
    head_dir = args.repo_dir
    base_dir = args.base_dir
    roots = [head_dir, base_dir]

    scope = {}
    try:
        scope = json.loads((out_dir / "scope.json").read_text())
    except Exception:
        pass

    state = {"head_dir": head_dir, "security_dir": security_dir}
    all_findings = []

    def run_tool(name, func, *args):
        try:
            fs = func(*args)
            all_findings.extend(fs)
        except Exception as exc:
            state[name] = {"tool": name, "status": "error", "findings": 0,
                           "error": str(exc)[:500]}

    run_tool("gitleaks", parse_gitleaks, out_dir, roots, state)
    run_tool("opengrep", parse_opengrep, out_dir, roots, state)
    run_tool("checkstyle", parse_checkstyle, out_dir, roots, state)
    run_tool("pmd", parse_pmd, out_dir, roots, state)
    run_tool("spotbugs", parse_spotbugs, out_dir, roots, state)
    run_tool("retire", parse_retire, out_dir, roots, state)
    run_tool("sbom", parse_sbom, out_dir, roots, state)
    run_tool("osv", parse_osv, out_dir, roots, state)
    # advisories depends on the findings collected so far (for dedupe)
    try:
        all_findings.extend(parse_advisories(out_dir, roots, state, list(all_findings)))
    except Exception as exc:
        state["advisories"] = {"tool": "advisories", "status": "error", "findings": 0,
                               "error": str(exc)[:500]}

    changed, ranges = set(), {}
    changes_file = out_dir / "scope_changes.json"
    if changes_file.is_file():
        try:
            cdata = json.loads(changes_file.read_text(encoding="utf-8"))
            for fn, rngs in (cdata.get("files") or {}).items():
                changed.add(fn)
                ranges[fn] = [(int(a), int(b)) for a, b in (rngs or [])]
        except Exception as exc:
            print(f"scope_changes load failed: {exc}", file=sys.stderr)
    elif scope.get("mode") == "pr" and Path(base_dir).is_dir() and any(Path(base_dir).iterdir()):
        try:
            changed, ranges = compute_changes(base_dir, head_dir)
        except Exception as exc:
            print(f"incremental diff failed: {exc}", file=sys.stderr)

    findings = finalize_findings(all_findings, changed, ranges)

    meta = {
        "gate_version": "1.0.0",
        "repo_url": os.environ.get("REPO_URL", "https://github.com/"),
        "mode": scope.get("mode", ""),
        "head_sha": scope.get("head_sha", ""),
        "base_sha": scope.get("base_sha", ""),
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "findings.json").write_text(json.dumps({
        "schema": "security-gate/findings/v1",
        "mode": scope.get("mode", ""),
        "base_sha": scope.get("base_sha", ""),
        "head_sha": scope.get("head_sha", ""),
        "fetch": scope.get("fetch", {}),
        "changed_files": sorted(changed),
        "findings": findings,
    }, ensure_ascii=False, indent=2))
    (out_dir / "merged.sarif").write_text(json.dumps(
        build_sarif(findings, meta), ensure_ascii=False))
    tool_status = {
        "schema": "security-gate/tool-status/v1",
        "tools": [state[t] for t in (
            "gitleaks", "opengrep", "checkstyle", "pmd", "spotbugs",
            "osv", "sbom", "retire", "advisories") if t in state],
    }
    (out_dir / "tool_status.json").write_text(json.dumps(tool_status, ensure_ascii=False, indent=2))
    print(f"normalized: {len(findings)} findings, "
          f"{sum(1 for f in findings if f['incremental'])} incremental")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"normalize fatal: {exc}", file=sys.stderr)
        sys.exit(1)