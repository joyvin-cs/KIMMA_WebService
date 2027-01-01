#!/usr/bin/env python3
"""Publish gate results: commit status, PR comment, SARIF upload, job summary.

Runs on the GitHub Actions runner with the read/write GITHUB_TOKEN scoped by
the workflow's `permissions:` block.
"""
import base64
import gzip
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

MARKER = "<!-- security-gate -->"


def log(msg):
    print(f"[publish] {msg}", flush=True)


def api(method, path, payload=None, timeout=60, body_bytes=None, content_type="application/json"):
    base = os.environ.get("GITHUB_API_URL", "https://api.github.com").rstrip("/")
    url = base + path
    token = os.environ.get("GITHUB_TOKEN", "")
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "security-gate/1.0",
    }
    data = None
    if body_bytes is not None:
        data = body_bytes
        headers["Content-Type"] = content_type
    elif payload is not None:
        data = json.dumps(payload).encode()
        headers["Content-Type"] = content_type
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            return resp.status, raw.decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", "replace")
        return exc.code, raw
    except Exception as exc:
        return -1, f"{type(exc).__name__}: {exc}"


def main():
    repo_root = Path(__file__).resolve().parents[2]
    out_dir = Path(os.environ.get("GATE_OUT_DIR", str(repo_root / "out")))
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    mode = os.environ.get("MODE", os.environ.get("GATE_MODE", "full"))
    pr_number = os.environ.get("PR_NUMBER", "")
    head_sha = os.environ.get("HEAD_SHA", "")
    server_url = os.environ.get("GITHUB_SERVER_URL", "https://github.com").rstrip("/")
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    token = os.environ.get("GITHUB_TOKEN", "")

    verdict = {}
    try:
        verdict = json.loads((out_dir / "verdict.json").read_text(encoding="utf-8"))
    except Exception as exc:
        log(f"verdict unreadable: {exc}")
    summary = ""
    try:
        summary = (out_dir / "summary.md").read_text(encoding="utf-8")
    except Exception:
        summary = "# 安全门禁报告（security-gate）\n\n- 结论: ❌ FAIL\n- 原因: 缺少 verdict.json\n"

    result = verdict.get("result", "fail")
    passed = bool(verdict.get("passed")) and result == "pass"
    if not verdict:
        summary = summary.replace("- 结论: ❌ FAIL", "- 结论: ❌ FAIL\n- 原因: verdict.json 缺失或无法解析（fail-closed）")
        result, passed = "fail", False

    context = "security-gate" if mode == "pr" else "security-gate-full"
    state = "success" if passed else "failure"
    description = (
        f"{'passed' if passed else 'blocked'}: "
        f"{verdict.get('findings_total', 0)} findings"
        f" ({verdict.get('incremental_findings', 0)} incremental), "
        f"{len(verdict.get('tool_failures') or [])} tool failures"
    )[:140]
    target_url = f"{server_url}/{repo}/actions/runs/{run_id}" if run_id else ""

    # 1. commit status (this is what branch protection requires)
    status_sha = head_sha
    if token and repo and status_sha:
        code, body = api("POST", f"/repos/{repo}/statuses/{status_sha}", {
            "state": state, "context": context, "description": description,
            "target_url": target_url,
        })
        log(f"commit status {context}@{status_sha[:10]} -> HTTP {code}")
        if code not in (200, 201):
            log(f"status error: {body[:300]}")

    # 2. PR comment (upsert)
    if mode == "pr" and pr_number and token:
        body_text = MARKER + "\n" + summary
        if len(body_text) > 60000:
            body_text = body_text[:59000] + "\n\n...（报告过长已截断，完整内容见 Actions artifacts）"
        code, body = api("GET", f"/repos/{repo}/issues/{pr_number}/comments?per_page=100")
        existing = None
        if code == 200:
            try:
                for c in json.loads(body):
                    if MARKER in (c.get("body") or ""):
                        existing = c.get("id")
                        break
            except Exception:
                pass
        if existing:
            code2, b2 = api("PATCH", f"/repos/{repo}/issues/comments/{existing}", {"body": body_text})
            log(f"PR comment update -> HTTP {code2}")
        else:
            code2, b2 = api("POST", f"/repos/{repo}/issues/{pr_number}/comments", {"body": body_text})
            log(f"PR comment create -> HTTP {code2}")
        if code2 not in (200, 201):
            log(f"comment error: {b2[:300]}")

    # 3. SARIF upload to GitHub Code Scanning (best effort; artifact is the fallback)
    sarif_path = out_dir / "merged.sarif"
    if token and repo and sarif_path.is_file() and head_sha:
        try:
            raw = sarif_path.read_bytes()
            packed = base64.b64encode(gzip.compress(raw)).decode("ascii")
            ref = os.environ.get("SARIF_REF", "")
            if not ref:
                ref = f"refs/pull/{pr_number}/head" if mode == "pr" else (
                    os.environ.get("GITHUB_REF", "refs/heads/master"))
            payload = {
                "commit_sha": head_sha, "ref": ref, "sarif": packed,
                "tool_name": "security-gate",
                "analysis_key": f"security-gate-{mode}",
                "environment": "github-actions",
                "category": mode,
            }
            code, body = api("POST", f"/repos/{repo}/code-scanning/sarifs", payload, timeout=120)
            log(f"code scanning upload -> HTTP {code}")
            if code not in (200, 201, 202):
                log(f"code scanning note: {body[:300]}")
        except Exception as exc:
            log(f"code scanning upload skipped: {exc}")

    # 4. job summary
    step_summary = os.environ.get("GITHUB_STEP_SUMMARY", "")
    if step_summary:
        try:
            with open(step_summary, "a", encoding="utf-8") as f:
                f.write(summary)
        except Exception as exc:
            log(f"step summary failed: {exc}")

    log(f"final: {result}")
    sys.exit(0 if passed else 1)


if __name__ == "__main__":
    main()