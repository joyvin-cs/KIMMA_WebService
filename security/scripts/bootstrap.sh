#!/usr/bin/env bash
# Runs inside the Devbox sandbox after the kit is unpacked. Verifies that the
# offline toolchain is present before any scan starts.
set -u

KIT_DIR="${KIT_DIR:-/opt/seckit}"
OUT_DIR="${OUT_DIR:-/work/out}"
mkdir -p "$OUT_DIR/logs"

JAVA_BIN="$(find "$KIT_DIR/jdk" -path '*/bin/java' -type f 2>/dev/null | head -1 || true)"
{
  echo "KIT_DIR=$KIT_DIR"
  echo "JAVA_BIN=$JAVA_BIN"
  for t in gitleaks opengrep osv-scanner; do
    if [ -x "$KIT_DIR/bin/$t" ]; then
      echo "$t: $("$KIT_DIR/bin/$t" --version 2>&1 | head -1)"
    else
      echo "$t: MISSING"
    fi
  done
  if [ -n "$JAVA_BIN" ]; then
    echo "java: $("$JAVA_BIN" -version 2>&1 | head -1)"
  else
    echo "java: MISSING"
  fi
  echo "checkstyle_jar: $(find "$KIT_DIR/java/checkstyle" -name 'checkstyle*all.jar' 2>/dev/null | head -1)"
  echo "pmd_bin: $(find "$KIT_DIR/java/pmd" -path '*/bin/pmd' -type f 2>/dev/null | head -1)"
  echo "spotbugs_bin: $(find "$KIT_DIR/java/spotbugs" -path '*/bin/spotbugs' -type f 2>/dev/null | head -1)"
  echo "findsecbugs_plugin: $(find "$KIT_DIR/java/findsecbugs" -name 'findsecbugs-plugin-*.jar' 2>/dev/null | head -1)"
  echo "compile_deps: $(find "$KIT_DIR/java/deps" -name '*.jar' 2>/dev/null | tr '\n' ' ')"
  echo "retire_cli: $KIT_DIR/javascript/node_modules/retire/lib/cli.js"
  echo "retire_repo: $(test -f "$KIT_DIR/db/retire/jsrepository.json" && echo ok || echo MISSING)"
  echo "osv_maven_db: $(test -f "$KIT_DIR/db/osv/osv-scalibr/Maven/all.zip" && echo ok || echo MISSING)"
  echo "opengrep_rules: $(find "$KIT_DIR/rules/semgrep/java" -name '*.yaml' -o -name '*.yml' 2>/dev/null | wc -l)"
  echo "kit_manifest: $(test -f "$KIT_DIR/manifest.json" && echo ok || echo MISSING)"
} | tee "$OUT_DIR/logs/bootstrap.log"