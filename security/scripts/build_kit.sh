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
OPENGREP_VERSION="2.3.0"
CHECKSTYLE_VERSION="14.6.0"
PMD_VERSION="7.31.0"
SPOTBUGS_VERSION="4.10.5"
FINDSECBUGS_VERSION="1.14.0"
JDK_REPO="temurin21-binaries"
JDK_TAG="jdk-21.0.13.1%2B2"
JDK_FILE="OpenJDK21U-jdk_aarch64_linux_hotspot_21.0.13.1_2.tar.gz"
RETIRE_VERSION="6.1.3"
OSV_SCANNER_VERSION="2.8.1"
SEMGREP_RULES_COMMIT="8eb1ac1eaf0926a8b0434a68552f74edcda40db4"

rm -rf "$DIST"
mkdir -p "$KIT"/{bin,java/checkstyle,java/pmd,java/spotbugs,java/findsecbugs,java/deps,jdk,db/osv/osv-scalibr/Maven,db/retire,rules/semgrep,javascript}
cd "$TMP"

fetch() {
  echo "fetch: $1" >&2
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

# opengrep (static arm64 binary, Semgrep-compatible CLI)
fetch "https://github.com/opengrep/opengrep/releases/download/v${OPENGREP_VERSION}/opengrep_linux_aarch64" opengrep
install -m 0755 opengrep "$KIT/bin/opengrep"

# osv-scanner (arm64) + offline Maven vulnerability database (~11 MB)
fetch "https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/osv-scanner_linux_arm64" osv-scanner
install -m 0755 osv-scanner "$KIT/bin/osv-scanner"
fetch "https://osv-vulnerabilities.storage.googleapis.com/Maven/all.zip" "$KIT/db/osv/osv-scalibr/Maven/all.zip"

# checkstyle (all-in-one jar)
fetch "https://github.com/checkstyle/checkstyle/releases/download/checkstyle-${CHECKSTYLE_VERSION}/checkstyle-${CHECKSTYLE_VERSION}-all.jar" "$KIT/java/checkstyle/checkstyle-${CHECKSTYLE_VERSION}-all.jar"

# PMD
fetch "https://github.com/pmd/pmd/releases/download/pmd_releases%2F${PMD_VERSION}/pmd-dist-${PMD_VERSION}-bin.zip" pmd.zip
unzip -q pmd.zip -d "$KIT/java/pmd"

# SpotBugs
fetch "https://github.com/spotbugs/spotbugs/releases/download/${SPOTBUGS_VERSION}/spotbugs-${SPOTBUGS_VERSION}.zip" spotbugs.zip
unzip -q spotbugs.zip -d "$KIT/java/spotbugs"

# FindSecBugs CLI (bundles the SpotBugs plugin and its runtime deps)
fetch "https://github.com/find-sec-bugs/find-sec-bugs/releases/download/version-${FINDSECBUGS_VERSION}/findsecbugs-cli-${FINDSECBUGS_VERSION}.zip" fsb.zip
unzip -q fsb.zip -d "$KIT/java/findsecbugs"

# Compile-only dependencies (servlet API and JavaFX Pair are provided by the
# application server / Java 8 runtime, so they are missing from WEB-INF/lib).
fetch "https://repo1.maven.org/maven2/javax/servlet/javax.servlet-api/3.1.0/javax.servlet-api-3.1.0.jar" "$KIT/java/deps/javax.servlet-api-3.1.0.jar"
fetch "https://repo1.maven.org/maven2/org/openjfx/javafx-base/17.0.14/javafx-base-17.0.14-linux.jar" "$KIT/java/deps/javafx-base-17.0.14-linux.jar"

# JDK 17 (Adoptium Temurin, linux aarch64), verified with the published sha256 file
fetch "https://github.com/adoptium/${JDK_REPO}/releases/download/${JDK_TAG}/${JDK_FILE}" jdk.tgz
fetch "https://github.com/adoptium/${JDK_REPO}/releases/download/${JDK_TAG}/${JDK_FILE}.sha256.txt" jdk.sha
sha_expect jdk.tgz "$(awk '{print $1}' jdk.sha)"
tar xzf jdk.tgz -C "$KIT/jdk"

# Vendored Semgrep/Opengrep Java rules at a pinned commit
fetch "https://codeload.github.com/semgrep/semgrep-rules/tar.gz/${SEMGREP_RULES_COMMIT}" rules.tgz
tar xzf rules.tgz -C "$TMP"
cp -R "$TMP/semgrep-rules-${SEMGREP_RULES_COMMIT}/java" "$KIT/rules/semgrep/java"

# Retire.js + offline vulnerability repository
npm install --prefix "$KIT/javascript" --omit=dev --ignore-scripts --no-audit --no-fund "retire@${RETIRE_VERSION}" >/dev/null
fetch "https://raw.githubusercontent.com/RetireJS/retire.js/${RETIRE_VERSION}/repository/jsrepository-v5.json" "$KIT/db/retire/jsrepository.json"

# Manifest (tool versions, rule commit, DB info, file hashes, sizes)
python3 - "$DIST" "$KIT" <<'PY'
import hashlib, json, os, sys, datetime, subprocess
dist, kit = sys.argv[1], sys.argv[2]
def sha(path):
    h=hashlib.sha256()
    with open(path,'rb') as f:
        for c in iter(lambda: f.read(1<<20), b''): h.update(c)
    return h.hexdigest()
def du(path):
    out = subprocess.check_output(["du","-sh",path], text=True).strip().split()[0]
    return out
manifest = {
  "schema": "security-gate/kit/v2",
  "built_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
  "arch": "linux-aarch64",
  "tools": {
    "gitleaks": "8.30.1", "opengrep": "2.3.0", "osv-scanner": "2.8.1",
    "checkstyle": "14.6.0", "pmd": "7.31.0", "spotbugs": "4.10.5",
    "findsecbugs": "1.14.0", "jdk": "21.0.13.1+2", "retire": "6.1.3",
    "semgrep_rules_commit": "8eb1ac1eaf0926a8b0434a68552f74edcda40db4",
    "osv_maven_db": "https://osv-vulnerabilities.storage.googleapis.com/Maven/all.zip"
  },
  "sizes": {d: du(os.path.join(kit,d)) for d in ("bin","java","jdk","db","rules","javascript")},
  "binaries": {
    "gitleaks": sha(os.path.join(kit,'bin/gitleaks')),
    "opengrep": sha(os.path.join(kit,'bin/opengrep')),
    "osv-scanner": sha(os.path.join(kit,'bin/osv-scanner')),
    "osv_maven_db": sha(os.path.join(kit,'db/osv/osv-scalibr/Maven/all.zip')),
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
du -sh "$KIT"/* | sort -h
cat scan-kit.sha256
cat "$DIST/manifest.json"