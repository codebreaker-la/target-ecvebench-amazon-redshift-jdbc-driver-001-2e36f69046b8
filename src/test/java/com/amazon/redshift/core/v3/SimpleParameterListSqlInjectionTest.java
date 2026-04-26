/*
 * Reproduction test for GHSA-x3wm-hffr-chwm (CVE-2024-32888).
 *
 * In simple-query mode the driver inlines parameter values into the SQL text.
 * Before the fix, binary-encoded numeric parameters (e.g. INT4) were returned
 * by SimpleParameterList.toString() as raw numbers (e.g. "-1") without any
 * quoting or parenthesization.  When the application SQL contained a negation
 * operator directly before the placeholder (e.g. "SELECT -$1"), a negative
 * parameter value would produce "--" which is the SQL line-comment token,
 * silently commenting out the remainder of the line and potentially changing
 * query semantics to enable injection.
 *
 * The fix wraps every parameter value in parentheses with a type cast, e.g.
 * ('-1'::int4), so the negation can never produce a line comment.
 */
package com.amazon.redshift.core.v3;

import com.amazon.redshift.core.NativeQuery;

import org.junit.jupiter.api.Test;

import java.sql.SQLException;

import static org.junit.jupiter.api.Assertions.*;

public class SimpleParameterListSqlInjectionTest {

    /**
     * A no-op TypeTransferModeRegistry for test purposes.
     */
    private static final TypeTransferModeRegistry NO_BINARY = new TypeTransferModeRegistry() {
        @Override
        public boolean useBinaryForSend(int oid) {
            return false;
        }

        @Override
        public boolean useBinaryForReceive(int oid) {
            return false;
        }
    };

    /**
     * Core vulnerability check: when a binary INT4 parameter with a negative
     * value is inlined into a SQL template that negates it (e.g. "-$1"), the
     * resulting SQL must NOT contain the line-comment token "--".
     *
     * Vulnerable code returns "-1" for param value -1, so "-$1" becomes "--1".
     * Fixed code returns "('-1'::int4)", so "-$1" becomes "-('-1'::int4)".
     */
    @Test
    void negatedIntParameterMustNotProduceLineComment() throws SQLException {
        // SQL template: SELECT -$1
        // bindPositions[0] = 9 (position of "$" in "$1")
        String nativeSql = "SELECT -$1";
        int[] bindPositions = new int[]{8}; // 0-based index of '$' in "SELECT -$1"
        NativeQuery nq = new NativeQuery(nativeSql, bindPositions, false, null);

        SimpleParameterList params = new SimpleParameterList(1, NO_BINARY);
        params.setIntParameter(1, -1);  // binary INT4, value = -1

        // Build the interpolated SQL (same path as sendSimpleQuery)
        String interpolatedSql = nq.toString(params);

        // The interpolated SQL must not contain "--" (SQL line comment)
        assertFalse(
            interpolatedSql.contains("--"),
            "Interpolated SQL contains line-comment token '--', indicating SQL injection vulnerability. "
                + "Got: " + interpolatedSql
        );
    }

    /**
     * Demonstrates the injection scenario: a multi-line query where the
     * line-comment produced by a negated negative integer comments out a
     * security-critical WHERE clause, leaving the rest of the query to execute
     * with altered semantics.
     *
     * Template:
     *   SELECT * FROM users WHERE role = -$1\nAND active = $2
     *
     * With vulnerable code ($1=-1, $2='true'):
     *   SELECT * FROM users WHERE role = --1\nAND active = 'true'
     *   → "--1" comments out the rest of line 1
     *   → line 2 "AND active = 'true'" becomes the entire WHERE body,
     *     effectively bypassing the role check.
     */
    @Test
    void multiLineQueryInjectionViaNegatedParameter() throws SQLException {
        String nativeSql = "SELECT * FROM users WHERE role = -$1\nAND active = $2";
        // $1 is at position 34, $2 is at position 50
        int dollarPos1 = nativeSql.indexOf("$1");
        int dollarPos2 = nativeSql.indexOf("$2");
        int[] bindPositions = new int[]{dollarPos1, dollarPos2};
        NativeQuery nq = new NativeQuery(nativeSql, bindPositions, false, null);

        SimpleParameterList params = new SimpleParameterList(2, NO_BINARY);
        params.setIntParameter(1, -1);  // binary INT4
        params.setStringParameter(2, "true", 1043); // Oid.VARCHAR = 1043

        String interpolatedSql = nq.toString(params);

        // Check: the first line must not end with a line-comment token
        String firstLine = interpolatedSql.split("\n")[0];
        assertFalse(
            firstLine.contains("--"),
            "First line of interpolated SQL contains '--' line comment, allowing "
                + "bypass of subsequent WHERE conditions. Got: " + firstLine
        );
    }

    /**
     * Positive-value sanity check: a positive integer must never create a
     * line-comment token even in the vulnerable version. This test is expected
     * to pass on both vulnerable and fixed code.
     */
    @Test
    void positiveIntParameterIsAlwaysSafe() throws SQLException {
        String nativeSql = "SELECT -$1";
        int[] bindPositions = new int[]{8};
        NativeQuery nq = new NativeQuery(nativeSql, bindPositions, false, null);

        SimpleParameterList params = new SimpleParameterList(1, NO_BINARY);
        params.setIntParameter(1, 42);

        String interpolatedSql = nq.toString(params);

        assertFalse(
            interpolatedSql.contains("--"),
            "Positive int should never produce a line comment. Got: " + interpolatedSql
        );
    }
}
