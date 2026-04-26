#!/usr/bin/env bash
# Reproduction script for GHSA-x3wm-hffr-chwm
# SQL injection via line comment generation in simple query mode.
#
# The unit test asserts that NativeQuery.toString() properly escapes
# backslash-quote sequences.  On VULNERABLE code the test FAILS
# (the assertion detects the unescaped payload); on FIXED code it PASSES.
#
# This script inverts the test exit code to emit the correct markers:
#   vulnerable code -> test fails  -> REPRO_VULN_CONFIRMED   (exit 0)
#   fixed code      -> test passes -> REPRO_VULN_NOT_REPRODUCED (exit 0)

set -uo pipefail

cd "$(dirname "$0")/.."

mvn test \
    -Dtest=com.amazon.redshift.core.v3.SimpleQueryModeInjectionTest#testBackslashQuoteEscapingInSimpleQueryToString \
    -DfailIfNoTests=false \
    --batch-mode 2>&1
TEST_EXIT=$?

if [ "$TEST_EXIT" -ne 0 ]; then
    echo "REPRO_VULN_CONFIRMED"
    exit 0
else
    echo "REPRO_VULN_NOT_REPRODUCED"
    exit 0
fi
