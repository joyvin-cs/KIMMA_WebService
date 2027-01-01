#!/usr/bin/env bash
# Runs inside the Devbox sandbox after the kit is unpacked. Verifies that the
# offline toolchain is present before any scan starts.
set -u

KIT_DIR="${KIT_DIR:-/opt/seckit}"
OUT_DIR="${OUT_DIR:-/work/out}"
mkdir -p "$OUT_DIR/logs"

JAVA_BIN="$(find "$KIT_DIR/jdk" -path '*/bin/java' -type f 2>/dev/null | head -1 || true)"
FINDSECBUGS_DIR="$(find "$KIT_DIR/java/findsecbugs" -maxdepth 2 -type d -name 'findsecbugs-cli*' 2>/dev/null | head -1 || true)"
{
  echo "KIT_DIR=$KIT_DIR"
  echo "JAVA_BIN=$JAVA_BIN"
  echo "FINDSECBUGS_DIR=$FINDSECBUGS_DIR"
  for t in gitleaks trivy opengrep; do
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
  echo "checkstyle_jar: $(find "$KIT_DIR/java/checkstyle" -name 'checkstyle-*-all.jar' 2>/dev/null | head -1)"
  echo "pmd_bin: $(find "$KIT_DIR/java/pmd" -path '*/bin/pmd' -type f 2>/dev/null | head -1)"
  echo "spotbugs_bin: $(find "$KIT_DIR/java/spotbugs" -path '*/bin/spotbugs' -type f 2>/dev/null | head -1)"
  echo "findsecbugs_jars: $(find "$KIT_DIR/java/findsecbugs" -name '*.jar' 2>/dev/null | wc -l)"
  echo "retire_cli: $KIT_DIR/javascript/node_modules/retire/lib/cli.js"
  echo "retire_repo: $(test -f "$KIT_DIR/db/retire/jsrepository.json" && echo ok || echo MISSING)"
  echo "trivy_db: $(test -f "$KIT_DIR/db/trivy/db/trivy.db" && echo ok || echo MISSING)"
  echo "trivy_java_db: $(test -f "$KIT_DIR/db/trivy/java-db/trivy-java.db" && echo ok || echo MISSING)"
  echo "opengrep_rules: $(find "$KIT_DIR/rules/semgrep/java" -name '*.yaml' -o -name '*.yml' 2>/dev/null | wc -l)"
} | tee "$OUT_DIR/logs/bootstrap.log"