#!/usr/bin/env python3
"""GitHub Actions runner side orchestrator for the Devbox security gate.

- Runs only on the trusted control plane (base-branch workflow).
- Downloads the pinned offline scan kit, verifies its SHA256, uploads it to a
  Devbox sandbox, runs the scanners there (source code stays in the sandbox),
  and downloads the generated reports.
- Never executes repository build/test code.
"""
import hashlib
import json
import os
import re
import shutil
import sys
import tarfile
import time
import urllib.error
import urllib.request
from pathlib import Path


def log(msg):
    print(f"[run_gate] {msg}", flush=True)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def download(url, dest, timeout=900):
    log(f"download {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "security-gate/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp, open(dest, "wb") as out:
        shutil.copyfileobj(resp, out, 1 << 20)


def fetch_source_tarball(repo, refs, dest):
    """Download the first available source tarball from GitHub codeload."""
    last_error = None
    for ref in refs:
        if not ref:
            continue
        url = f"https://codeload.github.com/{repo}/tar.gz/{ref}"
        try:
            download(url, dest, timeout=300)
            if dest.stat().st_size > 100:
                log(f"source tarball ready: {ref} ({dest.stat().st_size} bytes)")
                return ref
        except Exception as exc:
            last_error = exc
            log(f"source tarball {ref} failed: {exc}")
    raise RuntimeError(f"cannot download source tarball: {last_error}")


def write_failure(out_dir, reason, extra=None):
    out_dir.mkdir(parents=True, exist_ok=True)
    verdict = {
        "schema": "security-gate/verdict/v1",
        "policy": "strict",
        "mode": os.environ.get("MODE", ""),
        "repo": os.environ.get("GITHUB_REPOSITORY", ""),
        "base_sha": os.environ.get("BASE_SHA", ""),
        "head_sha": os.environ.get("HEAD_SHA", ""),
        "result": "fail",
        "passed": False,
        "blocking_total": 0,
        "findings_total": 0,
        "incremental_findings": 0,
        "blocking_incremental": 0,
        "counts_by_severity": {},
        "counts_by_category": {},
        "incremental_by_category": {},
        "tools": [],
        "tool_failures": [{"tool": "orchestrator", "error": reason}],
        "reasons": [f"门禁执行失败（fail-closed）：{reason}"],
        "waived": [],
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "required_tools": [],
        "error": reason,
    }
    if extra:
        verdict.update(extra)
    (out_dir / "verdict.json").write_text(json.dumps(verdict, ensure_ascii=False, indent=2))
    (out_dir / "summary.md").write_text(
        "# 安全门禁报告（security-gate）\n\n"
        "- 结论: ❌ FAIL\n"
        f"- 原因: 门禁执行失败（fail-closed）：{reason}\n"
    )


def main():
    repo_root = Path(__file__).resolve().parents[2]
    security = repo_root / "security"
    out_dir = Path(os.environ.get("GATE_OUT_DIR", str(repo_root / "out"))).resolve()
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    mode = os.environ.get("MODE", "full")
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    base_sha = os.environ.get("BASE_SHA", "")
    head_sha = os.environ.get("HEAD_SHA", "")
    pr_number = os.environ.get("PR_NUMBER", "")
    server_url = os.environ.get("GITHUB_SERVER_URL", "https://github.com").rstrip("/")
    ttl = int(os.environ.get("DEVBOX_TTL", "1800" if mode == "pr" else "3600"))
    template = os.environ.get("DEVBOX_TEMPLATE", "default")
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    base_ref = os.environ.get("BASE_REF", "")
    started = time.time()

    # For pull_request events, event.pull_request.base.sha may be stale (the
    # base commit at PR creation). Resolve the real merge base via the compare
    # API so incremental labelling covers only the PR's own changes. Trusted
    # scripts/config are checked out from the base branch tip by the workflow.
    event_base_sha = base_sha
    scan_ref = ""
    scan_changes = None
    if mode == "pr" and base_ref and head_sha:
        try:
            cmp_url = (f"https://api.github.com/repos/{repo}/compare/"
                       f"{base_ref}...{head_sha}")
            req = urllib.request.Request(cmp_url, headers={
                "Authorization": f"Bearer {os.environ.get('GITHUB_TOKEN', '')}",
                "Accept": "application/vnd.github+json",
                "User-Agent": "security-gate/1.0",
            })
            with urllib.request.urlopen(req, timeout=60) as resp:
                cmp_data = json.loads(resp.read().decode())
            base_tip = (cmp_data.get("base_commit") or {}).get("sha")
            merge_base = (cmp_data.get("merge_base_commit") or {}).get("sha")
            if base_tip:
                base_sha = base_tip
            if pr_number:
                scan_ref = f"refs/pull/{pr_number}/merge"
                log(f"base tip {base_sha[:12]}, merge base {(merge_base or '')[:12]}, "
                    f"scan ref {scan_ref}")
            files = cmp_data.get("files")
            if isinstance(files, list):
                changes = {}
                for item in files:
                    fn = item.get("filename")
                    if not fn:
                        continue
                    status = item.get("status") or ""
                    patch = item.get("patch") or ""
                    ranges = []
                    if status == "removed":
                        ranges = []
                    elif patch:
                        new_line = 0
                        for line in patch.splitlines():
                            m = re.match(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", line)
                            if m:
                                new_line = int(m.group(1))
                                continue
                            if line.startswith("+"):
                                ranges.append([new_line, new_line])
                                new_line += 1
                            elif line.startswith("-"):
                                pass
                            else:
                                new_line += 1
                        merged = []
                        for a, b in ranges:
                            if merged and a <= merged[-1][1] + 1:
                                merged[-1][1] = max(merged[-1][1], b)
                            else:
                                merged.append([a, b])
                        ranges = merged
                    else:
                        # binary or too-large patch: mark the whole file as changed
                        ranges = [[1, 10 ** 9]] if status in ("added", "renamed", "modified", "copied", "") else []
                    changes[fn] = ranges
                scan_changes = {
                    "schema": "security-gate/scope-changes/v1",
                    "base_ref": base_ref, "base_sha": base_sha, "head_sha": head_sha,
                    "files": changes,
                }
                log(f"compare API changed files: {len(changes)}")
        except Exception as exc:
            log(f"compare API unavailable, using event base sha: {exc}")

    meta = {
        "schema": "security-gate/run-meta/v1",
        "mode": mode, "repo": repo, "base_sha": base_sha,
        "event_base_sha": event_base_sha, "head_sha": head_sha,
        "scan_ref": scan_ref,
        "pr_number": pr_number, "kit": {}, "sandbox": {}, "host": {},
    }

    if not os.environ.get("DEVBOX_API_KEY"):
        write_failure(out_dir, "DEVBOX_API_KEY secret is missing")
        return 0

    try:
        versions = json.loads((security / "tool_versions.json").read_text(encoding="utf-8"))
    except Exception as exc:
        write_failure(out_dir, f"cannot read security/tool_versions.json: {exc}")
        return 0

    kit = versions.get("kit") or {}
    kit_tag = kit.get("tag", "")
    kit_asset = kit.get("asset", "scan-kit-linux-arm64.tar.gz")
    kit_sha = str(kit.get("sha256", "") or "")
    kit_url = f"{server_url}/{repo}/releases/download/{kit_tag}/{kit_asset}"
    meta["kit"] = {"tag": kit_tag, "asset": kit_asset, "url": kit_url,
                   "sha256": kit_sha, "tools": versions.get("tools", {})}

    kit_path = Path("/tmp") / kit_asset
    try:
        if not kit_sha:
            sha_url = f"{server_url}/{repo}/releases/download/{kit_tag}/scan-kit.sha256"
            download(sha_url, Path("/tmp/scan-kit.sha256"))
            kit_sha = Path("/tmp/scan-kit.sha256").read_text().split()[0].strip()
            meta["kit"]["sha256"] = kit_sha
        download(kit_url, kit_path)
        actual = sha256_file(kit_path)
        if actual != kit_sha:
            raise RuntimeError(f"kit sha256 mismatch: expected {kit_sha}, got {actual}")
        log(f"kit verified: {actual[:16]}... ({kit_path.stat().st_size} bytes)")
    except Exception as exc:
        write_failure(out_dir, f"scan kit unavailable/verification failed: {exc}")
        return 0

    # Fetch the source tree on the runner (fast from GitHub) and upload it, so
    # the scan does not depend on the sandbox's variable GitHub download speed.
    head_tar = Path("/tmp/head-src.tar.gz")
    try:
        if mode == "pr":
            refs = [scan_ref or "", head_sha, f"refs/pull/{pr_number}/head" if pr_number else ""]
        else:
            refs = [head_sha]
        resolved_ref = fetch_source_tarball(repo, refs, head_tar)
        meta["source_ref"] = resolved_ref
    except Exception as exc:
        log(f"runner source prefetch failed (sandbox will fall back): {exc}")
        head_tar = None

    config_tar = Path("/tmp/security-config.tar.gz")
    try:
        with tarfile.open(config_tar, "w:gz") as tf:
            tf.add(security, arcname="security")
    except Exception as exc:
        write_failure(out_dir, f"cannot package security config: {exc}")
        return 0

    last_exc = None
    for sb_attempt in range(1, 3):
        log(f"sandbox attempt {sb_attempt}/2")
        last_exc = None
        sandbox = None
        try:
            from devbox import Sandbox  # installed on the runner

            log(f"creating sandbox template={template} timeout={ttl} metadata=({repo},{mode},{pr_number or head_sha[:12]})")
            sandbox = Sandbox.create(
                template, timeout=ttl, request_timeout=900,
                metadata={"source": "github-actions-security-gate", "repo": repo,
                          "mode": mode, "pr": str(pr_number), "head": head_sha[:40],
                          "run_id": run_id},
            )
            sandbox_id = getattr(sandbox, "sandbox_id", "")
            meta["sandbox"]["id"] = sandbox_id
            log(f"sandbox created: {sandbox_id}")

            # wait until envd is reachable
            ready = False
            for attempt in range(20):
                try:
                    r = sandbox.commands.run("mkdir -p /work /opt/seckit && uname -m",
                                             timeout=30, check=False)
                    if r.exit_code == 0 and r.stdout.strip():
                        log(f"sandbox ready: {r.stdout.strip()}")
                        meta["sandbox"]["arch"] = r.stdout.strip()
                        ready = True
                        break
                except Exception as exc:
                    log(f"wait attempt {attempt + 1}: {type(exc).__name__}: {str(exc)[:120]}")
                time.sleep(5)
            if not ready:
                raise RuntimeError("sandbox envd did not become ready in time")

            # upload kit in chunks to stay well below single-request size/time limits.
            # Retry transient 5xx / stream resets: the relay path can return 503.
            def upload_retry(local_path, remote_path, attempts=6):
                last = None
                for i in range(attempts):
                    try:
                        sandbox.files.upload(local_path, remote_path)
                        return
                    except Exception as exc:
                        last = exc
                        log(f"upload retry {i + 1}/{attempts} ({Path(remote_path).name}): "
                            f"{type(exc).__name__}: {str(exc)[:120]}")
                        time.sleep(min(30, 3 * (i + 1)))
                raise last

            chunk_size = 16 * 1024 * 1024
            parts = []
            with open(kit_path, "rb") as f:
                index = 0
                while True:
                    chunk = f.read(chunk_size)
                    if not chunk:
                        break
                    part_local = Path(f"/tmp/kit-part-{index:03d}")
                    part_local.write_bytes(chunk)
                    remote = f"/work/kit-part-{index:03d}"
                    upload_retry(part_local, remote)
                    part_local.unlink()
                    parts.append(remote)
                    index += 1
                    if index % 10 == 0:
                        log(f"uploaded {index} kit parts")
            def run_retry(command, *, timeout, attempts=4):
                last = None
                for i in range(attempts):
                    try:
                        return sandbox.commands.run(command, timeout=timeout, check=False)
                    except Exception as exc:
                        last = exc
                        log(f"command retry {i + 1}/{attempts}: {type(exc).__name__}: {str(exc)[:120]}")
                        time.sleep(min(20, 4 * (i + 1)))
                raise last

            join_cmd = ("cat " + " ".join(parts) + " > /work/scan-kit.tar.gz && "
                        "sha256sum /work/scan-kit.tar.gz")
            r = run_retry(join_cmd, timeout=300)
            if r.exit_code != 0 or kit_sha not in r.stdout:
                raise RuntimeError(f"kit upload verify failed: {r.stdout[-300:]} {r.stderr[-300:]}")
            sandbox.commands.run("rm -f /work/kit-part-*", timeout=120, check=False)
            log("kit uploaded and verified inside sandbox")

            upload_retry(config_tar, "/work/security-config.tar.gz")
            if head_tar is not None and head_tar.is_file():
                upload_retry(head_tar, "/work/head-src.tar.gz")
            if scan_changes is not None:
                changes_path = Path("/tmp/scope_changes.json")
                changes_path.write_text(json.dumps(scan_changes, ensure_ascii=False))
                upload_retry(changes_path, "/work/scope_changes.json")

            try:
                sandbox.refresh(1200)
            except Exception as exc:
                log(f"refresh skipped: {exc}")

            setup = (
                "set -e; rm -rf /opt/seckit /work/security /work/out /work/head /work/base; "
                "mkdir -p /opt/seckit /work/out; "
                "tar xzf /work/scan-kit.tar.gz -C /opt/seckit; "
                "tar xzf /work/security-config.tar.gz -C /work; "
                "bash /work/security/scripts/bootstrap.sh"
            )
            r = run_retry(setup, timeout=300)
            log("bootstrap output:\n" + (r.stdout or "")[-2000:])
            if r.exit_code != 0:
                raise RuntimeError(f"bootstrap failed: {(r.stderr or '')[-500:]}")

            envs = {
                "MODE": mode, "PR_NUMBER": str(pr_number), "BASE_SHA": base_sha,
                "HEAD_SHA": head_sha, "REPO_FULL": repo,
                "SECURITY_DIR": "/work/security", "KIT_DIR": "/opt/seckit",
                "OUT_DIR": "/work/out", "HEAD_DIR": "/work/head", "BASE_DIR": "/work/base",
                "SCAN_REF": scan_ref,
                "INCREMENTAL_PROVIDED": "1" if scan_changes is not None else "0",
                "HEAD_TARBALL": "/work/head-src.tar.gz" if (head_tar is not None and head_tar.is_file()) else "",
                "REPO_URL": f"https://github.com/{repo}",
            }
            log("running scanners inside sandbox")
            scan_started = time.time()
            r = sandbox.commands.run(
                "bash /work/security/scripts/run_scans.sh",
                envs=envs, timeout=1800, check=False,
                on_stdout=lambda chunk: print(chunk, end="", flush=True),
                on_stderr=lambda chunk: print(chunk, end="", flush=True),
            )
            log(f"scan finished exit={r.exit_code} in {round(time.time() - scan_started, 1)}s")

            # collect reports (even on non-zero exit, collect what exists)
            tar_cmd = ("tar czf /work/out.tar.gz -C /work/out . 2>/dev/null || "
                       "mkdir -p /work/out && tar czf /work/out.tar.gz -C /work/out .")
            sandbox.commands.run(tar_cmd, timeout=180, check=False)
            report_tar = Path("/tmp/gate-out.tar.gz")
            sandbox.files.download("/work/out.tar.gz", report_tar)
            with tarfile.open(report_tar, "r:gz") as tf:
                members = [m for m in tf.getmembers()
                           if not m.name.startswith("/") and ".." not in Path(m.name).parts]
                tf.extractall(out_dir, members=members, filter="data")
            log(f"reports downloaded to {out_dir}")

            # keep orchestrator logs inside the artifact
            (out_dir / "logs").mkdir(parents=True, exist_ok=True)
            (out_dir / "logs" / "run_gate.log").write_text(
                f"mode={mode}\nrepo={repo}\nbase={base_sha}\nhead={head_sha}\n"
                f"sandbox={sandbox_id}\nscan_exit={r.exit_code}\n"
            )

            if not (out_dir / "verdict.json").is_file():
                write_failure(out_dir, f"verdict.json missing (scan exit={r.exit_code})")
        except Exception as exc:
            last_exc = exc
            log(f"orchestration error on attempt {sb_attempt}: {type(exc).__name__}: {exc}")
        finally:
            if sandbox is not None:
                try:
                    sandbox.kill()
                    log("sandbox killed")
                except Exception as exc:
                    log(f"sandbox kill warning: {exc}")

        if last_exc is None:
            break
        log("sandbox attempt failed; retrying with a fresh sandbox")
    if last_exc is not None:
        write_failure(out_dir, f"{type(last_exc).__name__}: {last_exc}")

    meta["duration_seconds"] = round(time.time() - started, 1)
    meta["host"] = {"runner": os.environ.get("RUNNER_NAME", ""),
                    "github_run_id": run_id}
    try:
        (out_dir / "meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2))
    except Exception:
        pass

    verdict_path = out_dir / "verdict.json"
    summary_path = out_dir / "summary.md"
    try:
        verdict = json.loads(verdict_path.read_text())
        log(f"verdict={verdict.get('result')} findings={verdict.get('findings_total')} "
            f"blocking={verdict.get('blocking_total')}")
    except Exception:
        log("verdict missing/unreadable at runner side")
    if summary_path.is_file():
        print(summary_path.read_text()[:8000])
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(f"[run_gate] fatal: {exc}", file=sys.stderr)
        sys.exit(1)