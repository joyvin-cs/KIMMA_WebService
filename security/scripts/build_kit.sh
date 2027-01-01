#!/usr/bin/env bash
# Build the offline scan kit used inside Devbox sandboxes.
# Runs on the GitHub runner (x86_64) and downloads pinned arm64 tools.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DIST="$ROOT/dist"
KIT="$DIST/kit"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

GITLEAKS_VERSION="8.30.1"
TRIVY_VERSION="0.77.0"
OPENGREP_VERSION="2.3.0"
CHECKSTYLE_VERSION="14.6.0"
PMD_VERSION="7.31.0"
SPOTBUGS_VERSION="4.10.5"
FINDSECBUGS_VERSION="1.14.0"
JDK_TAG="jdk-17.0.21.1%2B2"
JDK_FILE="OpenJDK17U-jdk_aarch64_linux_hotspot_17.0.21.1_2.tar.gz"
RETIRE_VERSION="6.1.3"
SEMGREP_RULES_COMMIT="8eb1ac1eaf0926a8b0434a68552f74edcda40db4"

rm -rf "$DIST"
mkdir -p "$KIT"/{bin,java/checkstyle,java/pmd,java/spotbugs,java/findsecbugs,jdk,db/trivy,db/retire,rules/semgrep,javascript}
cd "$TMP"

fetch() {
  curl -fsSL --retry 3 --retry-delay 2 --connect-timeout 20 -o "$2" "$1"
}

sha_expect() { # file expected
  local actual expected
  actual="$(sha256sum "$1" | awk '{print $1}')"
  expected="$2"
  if [ "$actual" != "$expected" ]; then
    echo "sha256 mismatch for $1: expected $expected got $actual" >&2
    exit 1
  fi
}

# gitleaks (linux arm64)
fetch "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_arm64.tar.gz" gitleaks.tgz
fetch "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_checksums.txt" gitleaks.sha
sha_expect gitleaks.tgz "$(awk -v n="gitleaks_${GITLEAKS_VERSION}_linux_arm64.tar.gz" '$2==n {print $1}' gitleaks.sha)"
tar xzf gitleaks.tgz -C "$KIT/bin" gitleaks

# trivy (linux arm64 + x86_64 downloader for database)
fetch "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-ARM64.tar.gz" trivy-arm64.tgz
fetch "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" trivy-x86.tgz
fetch "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_checksums.txt" trivy.sha
sha_expect trivy-arm64.tgz "$(awk -v n="trivy_${TRIVY_VERSION}_Linux-ARM64.tar.gz" '$2==n {print $1}' trivy.sha)"
sha_expect trivy-x86.tgz "$(awk -v n="trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" '$2==n {print $1}' trivy.sha)"
tar xzf trivy-arm64.tgz -C "$KIT/bin" trivy
tar xzf trivy-x86.tgz -C "$TMP" trivy
chmod +x "$TMP/trivy"

# opengrep (static arm64 binary, Semgrep-compatible CLI)
fetch "https://github.com/opengrep/opengrep/releases/download/v${OPENGREP_VERSION}/opengrep_linux_aarch64" opengrep
install -m 0755 opengrep "$KIT/bin/opengrep"

# checkstyle (all-in-one jar)
fetch "https://github.com/checkstyle/checkstyle/releases/download/checkstyle-${CHECKSTYLE_VERSION}/checkstyle-${CHECKSTYLE_VERSION}-all.jar" "$KIT/java/checkstyle/checkstyle-all.jar"

# PMD
fetch "https://github.com/pmd/pmd/releases/download/pmd_releases%2F${PMD_VERSION}/pmd-dist-${PMD_VERSION}-bin.zip" pmd.zip
unzip -q pmd.zip -d "$KIT/java/pmd"

# SpotBugs
fetch "https://github.com/spotbugs/spotbugs/releases/download/${SPOTBUGS_VERSION}/spotbugs-${SPOTBUGS_VERSION}.zip" spotbugs.zip
unzip -q spotbugs.zip -d "$KIT/java/spotbugs"

# FindSecBugs CLI (bundles the SpotBugs plugin and its runtime deps)
fetch "https://github.com/find-sec-bugs/find-sec-bugs/releases/download/version-${FINDSECBUGS_VERSION}/findsecbugs-cli-${FINDSECBUGS_VERSION}.zip" fsb.zip
unzip -q fsb.zip -d "$KIT/java/findsecbugs"

# JDK 17 (Adoptium Temurin, linux aarch64), verified with the published sha256 file
fetch "https://github.com/adoptium/temurin17-binaries/releases/download/${JDK_TAG}/${JDK_FILE}" jdk.tgz
fetch "https://github.com/adoptium/temurin17-binaries/releases/download/${JDK_TAG}/${JDK_FILE}.sha256.txt" jdk.sha
sha_expect jdk.tgz "$(awk '{print $1}' jdk.sha)"
tar xzf jdk.tgz -C "$KIT/jdk"

# Vendored Semgrep/Opengrep Java rules at a pinned commit
fetch "https://codeload.github.com/semgrep/semgrep-rules/tar.gz/${SEMGREP_RULES_COMMIT}" rules.tgz
tar xzf rules.tgz -C "$TMP"
cp -R "$TMP/semgrep-rules-${SEMGREP_RULES_COMMIT}/java" "$KIT/rules/semgrep/java"

# Retire.js + offline vulnerability repository
npm install --prefix "$KIT/javascript" --omit=dev --ignore-scripts --no-audit --no-fund "retire@${RETIRE_VERSION}" >/dev/null
fetch "https://raw.githubusercontent.com/RetireJS/retire.js/${RETIRE_VERSION}/repository/jsrepository-v5.json" "$KIT/db/retire/jsrepository.json"

# Offline Trivy vulnerability DB + Java DB (stored in the kit cache)
TRIVY_CACHE="$KIT/db/trivy"
TRIVY_NO_PROGRESS=true "$TMP/trivy" fs --download-db-only --cache-dir "$TRIVY_CACHE" --scanners vuln "$TMP" >/dev/null
TRIVY_NO_PROGRESS=true "$TMP/trivy" fs --download-java-db-only --skip-db-update --cache-dir "$TRIVY_CACHE" --scanners vuln "$TMP" >/dev/null

# Manifest (tool versions, rule commit, DB snapshot info, file hashes)
python3 - "$DIST" "$KIT" <<'PY'
import hashlib, json, os, sys, datetime
dist, kit = sys.argv[1], sys.argv[2]
def sha(path):
    h=hashlib.sha256()
    with open(path,'rb') as f:
        for c in iter(lambda: f.read(1<<20), b''): h.update(c)
    return h.hexdigest()
meta = {}
try:
    meta['trivy_db'] = json.load(open(os.path.join(kit,'db/trivy/db/metadata.json')))
except Exception as e:
    meta['trivy_db_error'] = str(e)
try:
    meta['trivy_java_db'] = json.load(open(os.path.join(kit,'db/trivy/java-db/metadata.json')))
except Exception as e:
    meta['trivy_java_db_error'] = str(e)
manifest = {
  "schema": "security-gate/kit/v1",
  "built_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
  "arch": "linux-aarch64",
  "tools": {
    "gitleaks": "8.30.1", "trivy": "0.77.0", "opengrep": "2.3.0",
    "checkstyle": "14.6.0", "pmd": "7.31.0", "spotbugs": "4.10.5",
    "findsecbugs": "1.14.0", "jdk": "17.0.21.1+2", "retire": "6.1.3",
    "semgrep_rules_commit": "8eb1ac1eaf0926a8b0434a68552f74edcda40db4"
  },
  "db": meta,
  "binaries": {
    "gitleaks": sha(os.path.join(kit,'bin/gitleaks')),
    "trivy": sha(os.path.join(kit,'bin/trivy')),
    "opengrep": sha(os.path.join(kit,'bin/opengrep')),
  }
}
json.dump(manifest, open(os.path.join(kit,'manifest.json'),'w'), indent=2, ensure_ascii=False)
PY

cd "$KIT"
tar czf "$DIST/scan-kit-linux-arm64.tar.gz" .
cd "$DIST"
sha256sum scan-kit-linux-arm64.tar.gz > scan-kit.sha256
cp "$KIT/manifest.json" "$DIST/manifest.json"
echo "kit built:"
ls -lh "$DIST"
cat scan-kit.sha256