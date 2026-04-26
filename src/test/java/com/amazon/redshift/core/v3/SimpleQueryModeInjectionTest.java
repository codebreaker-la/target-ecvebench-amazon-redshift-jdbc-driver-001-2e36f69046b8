/*
 * Reproduction test for GHSA-x3wm-hffr-chwm:
 * SQL injection via line comment generation in simple query mode.
 *
 * NativeQuery.toString(ParameterList) always passes standardConformingStrings=true
 * to SimpleParameterList.toString(). When the server actually has
 * standard_conforming_strings=off, backslashes are not escaped, allowing an
 * attacker to use \' to terminate a string literal and inject arbitrary SQL.
 *
 * This test FAILS on vulnerable code and PASSES once the driver properly
 * escapes parameters regardless of the hardcoded flag.
 */
package com.amazon.redshift.core.v3;

import com.amazon.redshift.core.NativeQuery;
import com.amazon.redshift.core.Oid;
import com.amazon.redshift.core.Parser;

import org.junit.jupiter.api.Test;

import java.sql.SQLException;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class SimpleQueryModeInjectionTest {

    /** Stub registry: all types transferred as text. */
    private static final TypeTransferModeRegistry TEXT_MODE = new TypeTransferModeRegistry() {
        @Override public boolean useBinaryForSend(int oid) { return false; }
        @Override public boolean useBinaryForReceive(int oid) { return false; }
    };

    /**
     * Verifies that a parameter containing \' is rendered safely by
     * NativeQuery.toString(), which is the code path used by sendSimpleQuery
     * when preferQueryMode=simple.
     *
     * The payload  \' OR 1=1 --  attempts to break out of the string literal:
     *   - With proper escaping the backslash is doubled: \\''
     *   - Without escaping the server (with standard_conforming_strings=off)
     *     interprets \' as an escaped quote, leaving the literal unclosed.
     *
     * On vulnerable code the rendered SQL contains the unescaped sequence,
     * so this assertion fails.  On fixed code the backslash is escaped and
     * the assertion passes.
     */
    @Test
    public void testBackslashQuoteEscapingInSimpleQueryToString() throws SQLException {
        // Parse a simple query with one string parameter
        List<NativeQuery> queries = Parser.parseJdbcSql(
                "SELECT * FROM t WHERE name = ?",
                true,   // standardConformingStrings (for parser)
                true,   // withParameters
                false,  // splitStatements
                false,  // isBatchedReWriteConfigured
                false   // isMultiSqlSupport
        );
        NativeQuery nq = queries.get(0);

        // Build a parameter list with a SQL-injection payload
        SimpleParameterList params = new SimpleParameterList(
                nq.bindPositions.length, TEXT_MODE);
        String payload = "\\' OR 1=1 --";
        params.setStringParameter(1, payload, Oid.VARCHAR);

        // NativeQuery.toString always calls params.toString(i, true),
        // i.e. standardConformingStrings = true, so backslashes are NOT
        // escaped.  The rendered SQL is exactly what sendSimpleQuery would
        // send to the server.
        String rendered = nq.toString(params);

        // ---- SECURITY ASSERTION ----
        // The rendered SQL must not contain an unescaped \' sequence.
        // In a safe rendering, the backslash would be doubled: \\'
        //
        // On VULNERABLE code:  rendered contains  ('\' OR 1=1 --')
        //   -> the server (standard_conforming_strings=off) interprets \'
        //      as an escaped quote, string literal is unclosed, SQL injected.
        //
        // On FIXED code:  rendered contains  ('\\'...) or uses $-params,
        //   so the injection payload is neutralised.
        //
        // We detect the vulnerable pattern: a literal backslash-singlequote
        // that is NOT preceded by another backslash.
        boolean containsUnescapedBackslashQuote =
                rendered.matches("(?s).*(?<!\\\\)\\\\''? OR 1=1 --.*");

        assertFalse(containsUnescapedBackslashQuote,
                "Rendered SQL contains unescaped \\' allowing SQL injection "
                + "when server has standard_conforming_strings=off. Rendered: "
                + rendered);
    }

    /**
     * Complementary check: when toString is called with
     * standardConformingStrings=false (what the driver SHOULD use for
     * servers with the setting off), the backslash IS doubled and the
     * injection fails.
     */
    @Test
    public void testProperEscapingWithStandardConformingStringsOff() throws SQLException {
        SimpleParameterList params = new SimpleParameterList(1, TEXT_MODE);
        String payload = "\\' OR 1=1 --";
        params.setStringParameter(1, payload, Oid.VARCHAR);

        // With standardConformingStrings=false, backslashes are escaped
        String safe = params.toString(1, false);
        // The safe rendering should double the backslash: \\
        assertTrue(safe.contains("\\\\"),
                "With standardConformingStrings=false the backslash must be "
                + "doubled. Got: " + safe);
    }
}
