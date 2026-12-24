/*
 * Copyright (c) 2026 maijun
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */
package io.github.maijunsec.plumb.main;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.github.maijunsec.plumb.tac.frontend.ts.TsSidecarClient;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * A TypeScript program has sinks the catalogue cannot reach.
 *
 * <p><b>Why a scan and not a unit test.</b> The question is what the engine concludes about a
 * program, and the two ways of getting it wrong look the same from the outside -- "no finding". A
 * unit test over hand-built IR would answer a different question: whether the checker reacts to an
 * instruction it was handed. Only a scan over a real file tells whether the front end's KEYS and
 * the engine's KEYS are the same keys.
 *
 * <p><b>What the defect was.</b> A call key is {@code owner.method/arity}, and the owner is what
 * the sink catalogue matches on. The TypeScript compiler names an anonymous type {@code __type} and
 * the type of an object literal {@code __object} -- names that identify nothing, because two
 * anonymous types in one file share the name. The receiver of a call on such an object therefore
 * carried an owner that no catalogue could name, and every rule that names a METHOD -- which is the
 * only kind of rule a script language's catalogue can use -- was blind to the call. The program
 * scanned clean with the sink right there.
 *
 * <p><b>What the cases claim.</b> One program per family, each with a control that is the same
 * program with a value the program itself wrote: the rule must fire on the first and stay silent on
 * the second.
 */
@DisplayName("A TypeScript program has sinks the catalogue cannot reach")
class TsSinkCoverageE2ETest {

  /** The rule that fires when tainted data reaches a SQL statement. */
  private static final String SQL_RULE = "dfa-taint-sql-injection";

  /** The rule that fires when tainted data reaches the body of a response. */
  private static final String XSS_RULE = "dfa-taint-xss-injection";

  /** The rule that fires when tainted data chooses the address the server reaches out to. */
  private static final String SSRF_RULE = "dfa-taint-ssrf";

  /** The rule that fires when tainted data reaches a header setter. */
  private static final String HEADER_RULE = "dfa-taint-header-injection";

  /** The database client of a project that does not wrap it. */
  private static final String TS_SQL =
      """
      function go(db: { query(sql: string): void }): void {
        const value = process.env.PATH;
        db.query("SELECT * FROM t WHERE a = '" + value + "'");
      }
      """;

  /** The same program with a value the program itself wrote. */
  private static final String TS_SQL_CLEAN =
      """
      function go(db: { query(sql: string): void }): void {
        const value = "constant";
        db.query("SELECT * FROM t WHERE a = '" + value + "'");
      }
      """;

  /** The response of a web framework the compiler cannot type. */
  private static final String TS_XSS =
      """
      function go(res: { send(body: string): void }): void {
        const value = process.env.PATH;
        res.send("<div>" + value + "</div>");
      }
      """;

  /** The same program with a value the program itself wrote. */
  private static final String TS_XSS_CLEAN =
      """
      function go(res: { send(body: string): void }): void {
        const value = "constant";
        res.send("<div>" + value + "</div>");
      }
      """;

  /** The HTTP client of a package the program imports. */
  private static final String TS_SSRF =
      """
      import axios from "axios";

      function go(): void {
        const value = process.env.PATH;
        axios.get("http://h/" + value);
      }
      """;

  /** The same program with a value the program itself wrote. */
  private static final String TS_SSRF_CLEAN =
      """
      import axios from "axios";

      function go(): void {
        const value = "constant";
        axios.get("http://h/" + value);
      }
      """;

  /** The header setter of a response the compiler cannot type. */
  private static final String TS_HEADER =
      """
      function go(res: { setHeader(name: string, value: string): void }): void {
        const value = process.env.PATH;
        res.setHeader("X-User", value);
      }
      """;

  /** The same program with a value the program itself wrote. */
  private static final String TS_HEADER_CLEAN =
      """
      function go(res: { setHeader(name: string, value: string): void }): void {
        const value = "constant";
        res.setHeader("X-User", value);
      }
      """;

  @Test
  @DisplayName("TypeScript: the database client of a project is a SQL sink")
  void typescriptTheDatabaseClientOfAProjectIsASqlSink() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("ts_sql.ts", TS_SQL);

    assertThat(ndjson)
        .as(
            "the receiver is an object the compiler cannot name, so the key carries no owner -- and"
                + " a rule that names a method is the only kind of rule that can reach it")
        .contains(SQL_RULE);
  }

  @Test
  @DisplayName("TypeScript: a SQL query of a value the program wrote is not reported")
  void typescriptASqlQueryOfAValueTheProgramWroteIsNotReported() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("ts_sql_clean.ts", TS_SQL_CLEAN);

    assertThat(ndjson).as("the value never came from outside the program").doesNotContain(SQL_RULE);
  }

  @Test
  @DisplayName("TypeScript: the response of a web framework is an XSS sink")
  void typescriptTheResponseOfAWebFrameworkIsAnXssSink() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("ts_xss.ts", TS_XSS);

    assertThat(ndjson).as("the value reaches the body of the response").contains(XSS_RULE);
  }

  @Test
  @DisplayName("TypeScript: a response of a value the program wrote is not reported")
  void typescriptAResponseOfAValueTheProgramWroteIsNotReported() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("ts_xss_clean.ts", TS_XSS_CLEAN);

    assertThat(ndjson).as("the value never came from outside the program").doesNotContain(XSS_RULE);
  }

  @Test
  @DisplayName("TypeScript: the HTTP client of a package is an SSRF sink")
  void typescriptTheHttpClientOfAPackageIsAnSsrfSink() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("ts_ssrf.ts", TS_SSRF);

    assertThat(ndjson)
        .as("the value chooses the address the server reaches out to")
        .contains(SSRF_RULE);
  }

  @Test
  @DisplayName("TypeScript: a request of a value the program wrote is not reported")
  void typescriptARequestOfAValueTheProgramWroteIsNotReported() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("ts_ssrf_clean.ts", TS_SSRF_CLEAN);

    assertThat(ndjson)
        .as("the value never came from outside the program")
        .doesNotContain(SSRF_RULE);
  }

  @Test
  @DisplayName("TypeScript: the header setter of a response is a header injection sink")
  void typescriptTheHeaderSetterOfAResponseIsAHeaderInjectionSink() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("ts_header.ts", TS_HEADER);

    assertThat(ndjson).as("the value is written into a header").contains(HEADER_RULE);
  }

  @Test
  @DisplayName("TypeScript: a header of a value the program wrote is not reported")
  void typescriptAHeaderOfAValueTheProgramWroteIsNotReported() throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs a Node interpreter");
    String ndjson = scan("ts_header_clean.ts", TS_HEADER_CLEAN);

    assertThat(ndjson)
        .as("the value never came from outside the program")
        .doesNotContain(HEADER_RULE);
  }

  /**
   * Runs a scan over one source file, with everything but the taint checkers on.
   *
   * @param fileName the file's name -- its extension selects the front end
   * @param source the source text
   * @return the NDJSON the scan produced
   */
  private static String scan(String fileName, String source) throws Exception {
    Path dir = Files.createTempDirectory("plumb-ts-sink-coverage");
    Path input = dir.resolve(fileName);
    Files.writeString(input, source);
    Path outFile = dir.resolve("out.ndjson");
    try {
      ScanConfig cfg = new ScanConfig();
      cfg.inputs.add(input);
      cfg.outputPath = outFile;
      cfg.outputFormat = ScanConfig.OutputFormat.NDJSON;
      // Every check family is off except the taint one these claims are about. The families are
      // switched off by NAME rather than one flag at a time, because a flag added later defaults
      // to ON: a style rule that fires on the fixture would put a CWE of its own in the NDJSON,
      // and the claim would be reading somebody else's finding.
      for (var field : cfg.getClass().getFields()) {
        if (field.getType() == boolean.class && field.getName().startsWith("run")) {
          field.setBoolean(cfg, false);
        }
      }
      cfg.runTaint = true;
      int rc = new ScanRunner(cfg).run();
      assertThat(rc).as("the scan must succeed").isEqualTo(0);
      return Files.exists(outFile) ? Files.readString(outFile) : "";
    } finally {
      deleteRecursively(dir);
    }
  }

  /** Whether the TypeScript front end can run here. */
  private static boolean tsAvailable() {
    return TsSidecarClient.locateNode() != null && TsSidecarClient.locateScript(null) != null;
  }

  /** Deletes a directory tree, best effort. */
  private static void deleteRecursively(Path root) {
    try (var walk = Files.walk(root)) {
      var paths = walk.sorted(Comparator.reverseOrder()).toList();
      for (Path path : paths) {
        try {
          Files.deleteIfExists(path);
        } catch (Exception ignored) {
          // best effort: a file that cannot be deleted must not fail the test
        }
      }
    } catch (Exception ignored) {
      // best effort
    }
  }
}
