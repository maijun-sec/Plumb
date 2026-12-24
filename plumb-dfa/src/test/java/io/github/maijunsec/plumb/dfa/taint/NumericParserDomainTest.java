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
package io.github.maijunsec.plumb.dfa.taint;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.github.maijunsec.plumb.dfa.checkers.taint.HttpResponseSplittingChecker;
import io.github.maijunsec.plumb.dfa.checkers.taint.IntOverflowChecker;
import io.github.maijunsec.plumb.dfa.checkers.taint.XssInjectionChecker;
import io.github.maijunsec.plumb.dfa.config.ConfigLoader;
import io.github.maijunsec.plumb.dfa.engine.DfaChecker;
import io.github.maijunsec.plumb.dfa.engine.DfaEngine;
import io.github.maijunsec.plumb.dfa.engine.FindingReporter;
import io.github.maijunsec.plumb.parser.JavaSourceParser;
import io.github.maijunsec.plumb.parser.ParsedSource;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.tac.frontend.TacFrontend;
import io.github.maijunsec.plumb.tac.frontend.ts.TsSidecarClient;
import io.github.maijunsec.plumb.tac.frontend.ts.TsTacFrontend;
import io.github.maijunsec.plumb.tac.ir.SourceLanguage;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import io.github.maijunsec.plumb.tac.ir.TacProgram;
import io.github.maijunsec.plumb.tac.ir.TacType;
import io.github.maijunsec.plumb.tac.translate.TacTranslator;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * A parser's result is a NUMBER, and a number's text is not the client's text.
 *
 * <h2>Why this is pinned</h2>
 *
 * <p>The engine already believes that a number's text is not the client's text: a rule that
 * consumes a string asks whether the value IS the client's text, and {@code parseInt("1; DROP TABLE
 * users")} is {@code 1} -- there is no payload in it whatever the sink is. But the belief could
 * only be applied when the front end named the type, and the script front ends do not: {@code
 * parseInt} comes back as an unknown-typed temporary, so the value fell back to a MIXED value, and
 * a mixed value flows into every rule.
 *
 * <p>The consequence was a finding that is not there: a parsed number written into a page, or into
 * a command, was reported as the client's text reaching the sink.
 *
 * <h2>Why the control matters</h2>
 *
 * <p>The fix must not be "the parser's result is clean". The value was made from the client's
 * input, and the rules that ask about a NUMBER -- a divisor that may be zero, an index that may be
 * out of range, an addition that may overflow -- must still see it. Only the rules that ask about
 * the client's TEXT may not.
 */
@DisplayName("a parser's result is a number, not the client's text")
class NumericParserDomainTest {

  /** The rule that asks whether the client's text reached a page. */
  private static final String XSS_RULE = "dfa-taint-xss-injection";

  /** The rule that asks whether the client's text reached a response header. */
  private static final String HEADER_RULE = "dfa-taint-http-response-splitting";

  /** The rule that asks about a NUMBER: the addition that may overflow. */
  private static final String OVERFLOW_RULE = "dfa-taint-integer-overflow";

  /**
   * The client's text, parsed, written into a page.
   *
   * <p>The number's text is in the page, and there is no payload in it.
   */
  private static final String TS_PARSED =
      """
      export function handler(req: any, res: any): void {
        const input = req.query.q;
        const parsed = parseInt(input);
        res.send("<div>" + parsed + "</div>");
      }
      """;

  /** The client's text, written into a page. The rule must still fire. */
  private static final String TS_RAW =
      """
      export function handler(req: any, res: any): void {
        const input = req.query.q;
        res.send("<div>" + input + "</div>");
      }
      """;

  /**
   * The same shape in Java, where the text of the number is made by a call the engine knows.
   *
   * <p>The header is the sink: a number's text cannot carry a CR or an LF, so nothing can be
   * injected into the header.
   */
  private static final String JAVA_PARSED =
      """
      public class Probe {
        void run(javax.servlet.http.HttpServletResponse response, String data) {
          int requested = Integer.parseInt(data);
          int allocSize = requested + 1;
          response.setHeader("X-Alloc-Size", String.valueOf(allocSize));
        }
      }
      """;

  @Test
  @DisplayName("the parsers are recognised under every front end's spelling")
  void theParsersAreRecognisedUnderEveryFrontEndsSpelling() {
    assertThat(NumericParsers.isNumericParser("parseInt.parseInt/2")).isTrue();
    assertThat(NumericParsers.isNumericParser("parseFloat.parseFloat/1")).isTrue();
    assertThat(NumericParsers.isNumericParser("java.lang.Integer.parseInt/1")).isTrue();
    assertThat(NumericParsers.isNumericParser("java.lang.Double.parseDouble/1")).isTrue();
    assertThat(NumericParsers.isNumericParser("strconv.Atoi/1")).isTrue();
    assertThat(NumericParsers.isNumericParser("builtins.int/1")).isTrue();
    assertThat(NumericParsers.isNumericParser("builtins.float/1")).isTrue();
  }

  @Test
  @DisplayName("a call that is not a parser is not a parser")
  void aCallThatIsNotAParserIsNotAParser() {
    assertThat(NumericParsers.isNumericParser("parseInt/1")).isFalse();
    assertThat(NumericParsers.isNumericParser("response.send/1")).isFalse();
    assertThat(NumericParsers.isNumericParser("java.lang.Integer.valueOf/1")).isFalse();
    assertThat(NumericParsers.isNumericParser(null)).isFalse();
    assertThat(NumericParsers.isNumericParser("")).isFalse();
  }

  @Test
  @DisplayName("the text of a number is still a number's text")
  void theTextOfANumberIsStillANumbersText() {
    // A number put into a string is the number's TEXT, and a number's text is not the client's
    // text. So the fact keeps the number's kind, and the rules that ask about the client's text
    // have nothing to say about it.
    TaintFact intoText =
        TaintedCheckerBase.factFor(
            new TacOperand.TacVar("text", TacType.STRING, false),
            "input:parseInt.parseInt/2",
            TaintDomain.NumericTaint.INSTANCE,
            null);
    assertThat(intoText.domain())
        .as("a number's text is still a number")
        .isEqualTo(TaintDomain.NumericTaint.INSTANCE);

    // A number put into a number is a number, and that is what it was.
    TaintFact intoNumber =
        TaintedCheckerBase.factFor(
            new TacOperand.TacVar("count", TacType.INT, false),
            "input:parseInt.parseInt/2",
            TaintDomain.NumericTaint.INSTANCE,
            null);
    assertThat(intoNumber.domain()).isEqualTo(TaintDomain.NumericTaint.INSTANCE);

    // The claim is about NUMBERS. A string stays a string, or the rules that ask about the
    // client's text would lose the very findings they exist for.
    TaintFact stringIntoText =
        TaintedCheckerBase.factFor(
            new TacOperand.TacVar("text", TacType.STRING, false),
            "input:req.query.q",
            TaintDomain.StringTaint.INSTANCE,
            null);
    assertThat(stringIntoText.domain()).isEqualTo(TaintDomain.StringTaint.INSTANCE);
  }

  @Test
  @DisplayName("a parsed number does not reach the page as the client's text")
  void aParsedNumberDoesNotReachThePageAsTheClientsText(@TempDir Path directory) throws Exception {
    assumeTrue(tsAvailable(), "the script front end needs Node and the typescript package");

    List<Finding> findings = scanScript(TS_PARSED, directory, "app.ts", XSS_RULE);

    assertThat(findings)
        .as("a number's text carries no payload, so the page rule has nothing to say")
        .isEmpty();
  }

  @Test
  @DisplayName("the client's text still reaches the page")
  void theClientsTextStillReachesThePage(@TempDir Path directory) throws Exception {
    assumeTrue(tsAvailable(), "the script front end needs Node and the typescript package");

    List<Finding> findings = scanScript(TS_RAW, directory, "app.ts", XSS_RULE);

    assertThat(findings).as("the rule still fires on the client's own text").hasSize(1);
  }

  @Test
  @DisplayName("a parsed number does not split a Java response header")
  void aParsedNumberDoesNotSplitAJavaResponseHeader(@TempDir Path directory) throws Exception {
    List<Finding> findings = scanJava(JAVA_PARSED, directory, HEADER_RULE);

    assertThat(findings)
        .as("a number's text cannot carry a CR or an LF, so no header can be split")
        .isEmpty();
  }

  @Test
  @DisplayName("the parsed number still reaches the arithmetic")
  void theParsedNumberStillReachesTheArithmetic(@TempDir Path directory) throws Exception {
    List<Finding> findings = scanJava(JAVA_PARSED, directory, OVERFLOW_RULE);

    assertThat(findings)
        .as("the number is still the caller's number, so the numeric rules still see it")
        .isNotEmpty();
  }

  /**
   * Run a script source through its front end, then through the engine.
   *
   * @param source the source text
   * @param directory the directory the file goes in
   * @param name the file name
   * @param ruleId the rule to keep
   * @return the findings of that rule
   */
  private static List<Finding> scanScript(String source, Path directory, String name, String ruleId)
      throws Exception {
    Path file = directory.resolve(name);
    Files.writeString(file, source);

    TacFrontend.ParseResult result =
        new TsTacFrontend(SourceLanguage.TYPESCRIPT).parse(source, file, null);
    assertThat(result.problems()).as("the source must lower without a problem").isEmpty();

    TacProgram program = new TacProgram(file, "app");
    for (TacFunction function : result.functions()) {
      program.addFunction(function);
    }
    return run(List.of(new XssInjectionChecker()), program, ruleId);
  }

  /**
   * Run a Java source through the front end, then through the engine.
   *
   * @param source the source text
   * @param directory the directory the file goes in
   * @param ruleId the rule to keep
   * @return the findings of that rule
   */
  private static List<Finding> scanJava(String source, Path directory, String ruleId)
      throws Exception {
    Path file = directory.resolve("Probe.java");
    Files.writeString(file, source);

    ParsedSource parsed = new JavaSourceParser().parse(file);
    TacProgram program = new TacTranslator(parsed).translate();
    assertThat(program.functions()).as("the source must lower to functions").isNotEmpty();

    List<DfaChecker> checkers =
        List.of(new HttpResponseSplittingChecker(), new IntOverflowChecker());
    return run(checkers, program, ruleId);
  }

  /**
   * Run the program through the engine and keep the findings of one rule.
   *
   * @param checkers the checkers to run
   * @param program the program to analyse
   * @param ruleId the rule to keep
   * @return the findings of that rule
   */
  private static List<Finding> run(List<DfaChecker> checkers, TacProgram program, String ruleId) {
    FindingReporter reporter =
        new DfaEngine(ConfigLoader.loadFromClasspath(), checkers, "global", null)
            .runWithGlobalStore(List.of(program), 1);

    List<Finding> findings = new ArrayList<>();
    for (Finding finding : reporter.all()) {
      if (ruleId.equals(finding.ruleId())) {
        findings.add(finding);
      }
    }
    return findings;
  }

  /**
   * Whether the script front end can run here.
   *
   * <p>Three things have to be there: Node, the sidecar's script, and the package the script
   * imports. The third is the one that is easy to miss, and its absence would make the sidecar die
   * on its first request -- which would look like a broken product rather than a missing
   * dependency.
   */
  private static boolean tsAvailable() {
    Path node = TsSidecarClient.locateNode();
    Path script = TsSidecarClient.locateScript(null);
    if (node == null || script == null) {
      return false;
    }
    Path project = script.getParent();
    if (project == null) {
      return false;
    }
    Path root = project.getParent();
    return root != null && Files.isDirectory(root.resolve("node_modules").resolve("typescript"));
  }
}
