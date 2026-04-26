#!/usr/bin/env bash
# Reproduction script for GHSA-x3wm-hffr-chwm (CVE-2024-32888)
# SQL injection via line comment generation in simple query mode.
#
# The test asserts that negating a binary INT4 parameter with value -1
# in simple mode must NOT produce the SQL line-comment token "--".
#
# On vulnerable code the test FAILS (exit code != 0) → we emit REPRO_VULN_CONFIRMED.
# On fixed code the test PASSES (exit code 0) → we emit REPRO_VULN_NOT_REPRODUCED.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$PROJECT_DIR"

# ---------------------------------------------------------------------------
# 1. Build main sources (skip tests, tolerate the JDK17 StreamWrapper error)
# ---------------------------------------------------------------------------
echo "[repro] Compiling main sources..."
mvn compile -DskipTests -Dmaven.compiler.failOnError=false -q 2>/dev/null || true

# Compile classes that Maven's failOnError=false might skip.
# Order matters: later files may depend on earlier ones.
EXTRA_SRCS=(
  target/gen-src/com/amazon/redshift/core/Oid.java
  target/gen-src/com/amazon/redshift/util/ByteConverter.java
  target/gen-src/com/amazon/redshift/util/GT.java
  target/gen-src/com/amazon/redshift/core/ServerVersion.java
  target/gen-src/com/amazon/redshift/core/Utils.java
)
for extra in "${EXTRA_SRCS[@]}"; do
  if [ -f "$extra" ]; then
    CLASS_FILE="target/classes/${extra#target/gen-src/}"
    CLASS_FILE="${CLASS_FILE%.java}.class"
    if [ ! -f "$CLASS_FILE" ]; then
      javac -d target/classes -cp target/classes "$extra" 2>/dev/null || true
    fi
  fi
done

# ---------------------------------------------------------------------------
# 2. Fetch test dependencies (JUnit 5 + console launcher)
# ---------------------------------------------------------------------------
echo "[repro] Resolving test dependencies..."
mvn dependency:copy-dependencies -DoutputDirectory=target/test-deps -DincludeScope=test -q 2>/dev/null || true

if [ ! -f target/test-deps/junit-platform-console-standalone-1.6.2.jar ]; then
  mvn dependency:copy \
    -Dartifact=org.junit.platform:junit-platform-console-standalone:1.6.2 \
    -DoutputDirectory=target/test-deps -q 2>/dev/null || true
fi

# ---------------------------------------------------------------------------
# 3. Compile the reproduction test
# ---------------------------------------------------------------------------
echo "[repro] Compiling test..."
mkdir -p target/test-classes
javac -d target/test-classes \
  -cp "target/classes:target/test-deps/*" \
  src/test/java/com/amazon/redshift/core/v3/SimpleParameterListSqlInjectionTest.java

# ---------------------------------------------------------------------------
# 4. Run the reproduction test and translate result
# ---------------------------------------------------------------------------
echo "[repro] Running test..."
set +e
java -jar target/test-deps/junit-platform-console-standalone-1.6.2.jar \
  --class-path "target/test-classes:target/classes:target/test-deps/*" \
  --select-class=com.amazon.redshift.core.v3.SimpleParameterListSqlInjectionTest \
  --select-method=com.amazon.redshift.core.v3.SimpleParameterListSqlInjectionTest#negatedIntParameterMustNotProduceLineComment
TEST_EXIT=$?
set -e

if [ "$TEST_EXIT" -ne 0 ]; then
  echo ""
  echo "REPRO_VULN_CONFIRMED"
  exit 0
else
  echo ""
  echo "REPRO_VULN_NOT_REPRODUCED"
  exit 0
fi
