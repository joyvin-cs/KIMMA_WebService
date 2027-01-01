#!/usr/bin/env bash
# Runs inside the Devbox sandbox. Downloads the immutable source trees from
# GitHub codeload (fast from Huawei Cloud), runs all offline scanners, then
# builds the normalized SARIF/SBOM/verdict reports.
set -u

MODE="${MODE:-full}"
PR_NUMBER="${PR_NUMBER:-}"
BASE_SHA="${BASE_SHA:-}"
HEAD_SHA="${HEAD_SHA:-}"
REPO_FULL="${REPO_FULL:-}"
SECURITY_DIR="${SECURITY_DIR:-/work/security}"
KIT_DIR="${KIT_DIR:-/opt/seckit}"
OUT_DIR="${OUT_DIR:-/work/out}"
HEAD_DIR="${HEAD_DIR:-/work/head}"
BASE_DIR="${BASE_DIR:-/work/base}"
MAX_DOWNLOAD_SECONDS="${MAX_DOWNLOAD_SECONDS:-300}"

mkdir -p "$OUT_DIR/raw" "$OUT_DIR/logs" "$HEAD_DIR" "$BASE_DIR"

JAVA_BIN="$(find "$KIT_DIR/jdk" -path '*/bin/java' -type f 2>/dev/null | head -1 || true)"
if [ -n "$JAVA_BIN" ]; then
  JAVA_HOME="$(dirname "$(dirname "$JAVA_BIN")")"
  export JAVA_HOME
  export PATH="$KIT_DIR/bin:$JAVA_HOME/bin:$PATH"
else
  export PATH="$KIT_DIR/bin:$PATH"
fi
export SEMGREP_SEND_METRICS=off
export TRIVY_NO_PROGRESS=true
export TRIVY_SKIP_DB_UPDATE=true
export TRIVY_SKIP_JAVA_DB_UPDATE=true
export TRIVY_CACHE_DIR="$KIT_DIR/db/trivy"
export HOME=/root

log() { echo "[run_scans] $*"; }

fetch_tree() { # <url> <dest> <label>
  local url="$1" dest="$2" label="$3"
  local tgz="/tmp/${label}.tgz"
  rm -rf "$dest"
  mkdir -p "$dest"
  if curl -fsSL --retry 2 --connect-timeout 20 --max-time "$MAX_DOWNLOAD_SECONDS" -o "$tgz" "$url"; then
    if tar xzf "$tgz" -C "$dest" --strip-components=1 2>>"$OUT_DIR/logs/fetch.log"; then
      echo ok
      return 0
    fi
    echo "tar failed for $url" >>"$OUT_DIR/logs/fetch.log"
  else
    echo "download failed for $url" >>"$OUT_DIR/logs/fetch.log"
  fi
  echo error
  return 1
}

# ---- Fetch HEAD tree (and BASE tree for PR incremental labelling) ----
head_status="error"
base_status="error"

head_url="https://codeload.github.com/${REPO_FULL}/tar.gz/${HEAD_SHA}"
head_status="$(fetch_tree "$head_url" "$HEAD_DIR" head || true)"
if [ "$head_status" != "ok" ] && [ "$MODE" = "pr" ] && [ -n "$PR_NUMBER" ]; then
  log "head sha tarball unavailable (fork PR?), retrying refs/pull/${PR_NUMBER}/head"
  head_status="$(fetch_tree "https://codeload.github.com/${REPO_FULL}/tar.gz/refs/pull/${PR_NUMBER}/head" "$HEAD_DIR" head || true)"
fi

if [ "$MODE" = "pr" ] && [ "$head_status" = "ok" ] && [ -n "$BASE_SHA" ]; then
  base_status="$(fetch_tree "https://codeload.github.com/${REPO_FULL}/tar.gz/${BASE_SHA}" "$BASE_DIR" base || true)"
else
  # Full scans have no incremental base; reuse HEAD as the base tree.
  if [ "$head_status" = "ok" ]; then
    rm -rf "$BASE_DIR"; mkdir -p "$BASE_DIR"
    cp -a "$HEAD_DIR/." "$BASE_DIR/"
    base_status="ok"
  fi
fi

python3 - "$OUT_DIR/scope.json" "$MODE" "$PR_NUMBER" "$BASE_SHA" "$HEAD_SHA" "$head_status" "$base_status" <<'PY'
import json, sys
out, mode, pr, base, head, hs, bs = sys.argv[1:8]
json.dump({
  "mode": mode, "pr_number": pr, "base_sha": base, "head_sha": head,
  "fetch": {"head": hs, "base": bs},
}, open(out, "w"), ensure_ascii=False, indent=2)
PY

if [ "$head_status" != "ok" ]; then
  log "head tree fetch failed; skipping scanners (gate will fail closed)"
  python3 "$SECURITY_DIR/scripts/normalize.py" --out "$OUT_DIR" --security "$SECURITY_DIR" --repo-dir "$HEAD_DIR" --base-dir "$BASE_DIR" || true
  python3 "$SECURITY_DIR/scripts/gate.py" --out "$OUT_DIR" --security "$SECURITY_DIR" || true
  exit 0
fi

# Remove PR-controlled ignore/waiver files from the disposable scan copy so a
# pull request cannot silence scanners by editing ignore files.
python3 - "$SECURITY_DIR/profile.json" "$HEAD_DIR" <<'PY' || true
import json, os, sys
profile = json.load(open(sys.argv[1]))
root = sys.argv[2]
for rel in profile.get("sanitize_files", []):
    for dirpath, _dirs, files in os.walk(root):
        for name in files:
            if name == rel:
                try: os.remove(os.path.join(dirpath, name))
                except OSError: pass
PY

cd "$HEAD_DIR" || exit 0

# ---- 1. gitleaks (secrets, current tree) ----
log "gitleaks"
gitleaks dir "$HEAD_DIR" \
  --config "$SECURITY_DIR/rules/gitleaks.toml" \
  --report-format json --report-path "$OUT_DIR/raw/gitleaks.json" \
  --redact --no-banner --exit-code 0 \
  >"$OUT_DIR/logs/gitleaks.log" 2>&1 || true

# ---- 2. Opengrep (SAST, Java rules + custom JSP/Spring XML rules) ----
log "opengrep"
opengrep scan \
  --config "$KIT_DIR/rules/semgrep/java" \
  --config "$SECURITY_DIR/rules/semgrep" \
  --json --output "$OUT_DIR/raw/opengrep.json" \
  --force-exclude \
  --exclude 'WebContent/WEB-INF/classes/**' \
  --exclude 'WebContent/WEB-INF/lib/**' \
  --exclude 'WebContent/WEB-INF/js/**' \
  --exclude 'WebContent/WEB-INF/css/**' \
  --exclude 'WebContent/WEB-INF/img/**' \
  --exclude 'build/**' \
  src test WebContent \
  >"$OUT_DIR/logs/opengrep.log" 2>&1 || true

# ---- 3. Checkstyle (Java coding standard, google_checks) ----
log "checkstyle"
CS_JAR="$(find "$KIT_DIR/java/checkstyle" -name 'checkstyle-*-all.jar' -type f 2>/dev/null | head -1 || true)"
if [ -n "$CS_JAR" ]; then
  java -Xmx512m -jar "$CS_JAR" -c /google_checks.xml -f xml \
    -o "$OUT_DIR/raw/checkstyle.xml" src test \
    >"$OUT_DIR/logs/checkstyle.log" 2>&1 || true
else
  echo "checkstyle jar missing" >"$OUT_DIR/logs/checkstyle.log"
fi

# ---- 4. PMD (rulesets/java/quickstart.xml) ----
log "pmd"
PMD_BIN="$(find "$KIT_DIR/java/pmd" -path '*/bin/pmd' -type f 2>/dev/null | head -1 || true)"
if [ -n "$PMD_BIN" ]; then
  "$PMD_BIN" check -d src -d test -R rulesets/java/quickstart.xml \
    -f xml -r "$OUT_DIR/raw/pmd.xml" \
    >"$OUT_DIR/logs/pmd.log" 2>&1 || true
else
  echo "pmd binary missing" >"$OUT_DIR/logs/pmd.log"
fi

# ---- 5. javac (offline compile, no build tool) + SpotBugs/FindSecBugs ----
log "compile + spotbugs"
mkdir -p /work/classes
find src -name '*.java' > /work/sources.txt
CP="$(find WebContent/WEB-INF/lib -name '*.jar' -type f 2>/dev/null | sort | tr '\n' ':' || true)"
if [ -s /work/sources.txt ]; then
  javac -encoding UTF-8 -proc:none -nowarn --release 8 -cp "$CP" -d /work/classes \
    @/work/sources.txt >"$OUT_DIR/logs/javac.log" 2>&1
  javac_rc=$?
else
  javac_rc=1
  echo "no java sources found" >"$OUT_DIR/logs/javac.log"
fi
python3 - "$OUT_DIR/compile.json" "$javac_rc" <<'PY'
import json, sys
json.dump({"status": "ok" if int(sys.argv[2]) == 0 else "error", "exit_code": int(sys.argv[2])},
          open(sys.argv[1], "w"))
PY

if [ "$javac_rc" -eq 0 ]; then
  SPOT_BIN="$(find "$KIT_DIR/java/spotbugs" -path '*/bin/spotbugs' -type f 2>/dev/null | head -1 || true)"
  FSB_PLUGIN="$(find "$KIT_DIR/java/findsecbugs" -name 'findsecbugs-plugin-*.jar' -type f 2>/dev/null | head -1 || true)"
  if [ -n "$SPOT_BIN" ]; then
    PLUGIN_ARGS=()
    if [ -n "$FSB_PLUGIN" ]; then
      PLUGIN_ARGS=(-pluginList "$FSB_PLUGIN")
    fi
    "$SPOT_BIN" -textui -effort:max -low -xml:withMessages \
      -outputFile "$OUT_DIR/raw/spotbugs.xml" \
      -auxclasspath "$CP" "${PLUGIN_ARGS[@]}" /work/classes \
      >"$OUT_DIR/logs/spotbugs.log" 2>&1 || true
  else
    echo "spotbugs binary missing" >"$OUT_DIR/logs/spotbugs.log"
  fi
else
  echo "compile failed; spotbugs skipped" >"$OUT_DIR/logs/spotbugs.log"
fi

# ---- 6. Trivy (offline DB): JAR/SCA vulnerabilities + CycloneDX SBOM ----
log "trivy"
trivy fs \
  --scanners vuln \
  --skip-db-update --skip-java-db-update --offline-scan \
  --cache-dir "$TRIVY_CACHE_DIR" \
  --skip-dirs .git \
  --format json --output "$OUT_DIR/raw/trivy.json" \
  --exit-code 0 --timeout 5m . \
  >"$OUT_DIR/logs/trivy.log" 2>&1 || true
trivy fs \
  --scanners vuln \
  --skip-db-update --skip-java-db-update --offline-scan \
  --cache-dir "$TRIVY_CACHE_DIR" \
  --skip-dirs .git \
  --format cyclonedx --output "$OUT_DIR/sbom.cdx.json" \
  --exit-code 0 --timeout 5m . \
  >"$OUT_DIR/logs/trivy-sbom.log" 2>&1 || true

# ---- 7. Retire.js (vendored JavaScript libraries) ----
log "retire"
node "$KIT_DIR/javascript/node_modules/retire/lib/cli.js" \
  --path WebContent \
  --outputformat json --outputpath "$OUT_DIR/raw/retire.json" \
  --jsrepo "$KIT_DIR/db/retire/jsrepository.json" \
  --cachedir /tmp/.retire-cache \
  >"$OUT_DIR/logs/retire.log" 2>&1 || true

# ---- 8. Normalize + gate (all inside the sandbox) ----
log "normalize"
python3 "$SECURITY_DIR/scripts/normalize.py" \
  --out "$OUT_DIR" --security "$SECURITY_DIR" \
  --repo-dir "$HEAD_DIR" --base-dir "$BASE_DIR" \
  >"$OUT_DIR/logs/normalize.log" 2>&1 || true

log "gate"
python3 "$SECURITY_DIR/scripts/gate.py" --out "$OUT_DIR" --security "$SECURITY_DIR" \
  >"$OUT_DIR/logs/gate.log" 2>&1 || true

log "done"; ls -la "$OUT_DIR"