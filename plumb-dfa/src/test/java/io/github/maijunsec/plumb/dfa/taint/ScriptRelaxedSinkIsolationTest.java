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

import io.github.maijunsec.plumb.dfa.checkers.taint.PathTraversalChecker;
import io.github.maijunsec.plumb.dfa.checkers.taint.PrivacyViolationChecker;
import io.github.maijunsec.plumb.dfa.checkers.taint.ResourceInjectionChecker;
import io.github.maijunsec.plumb.dfa.checkers.taint.SsrfChecker;
import io.github.maijunsec.plumb.dfa.config.ConfigLoader;
import io.github.maijunsec.plumb.dfa.config.EngineConfig;
import io.github.maijunsec.plumb.dfa.config.SinkFamilyRegistry;
import io.github.maijunsec.plumb.dfa.engine.DfaChecker;
import io.github.maijunsec.plumb.dfa.engine.DfaEngine;
import io.github.maijunsec.plumb.dfa.engine.FindingReporter;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.tac.frontend.TacFrontend;
import io.github.maijunsec.plumb.tac.frontend.ts.TsSidecarClient;
import io.github.maijunsec.plumb.tac.frontend.ts.TsTacFrontend;
import io.github.maijunsec.plumb.tac.ir.SourceLanguage;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacProgram;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * A script language's own URL is not Java's URL, and Node's net module is a real sink.
 *
 * <h2>Why the relaxed variant is not consulted in a script language</h2>
 *
 * <p>Every catalogue pattern also gets a prefix-optional variant, so that a callee whose receiver
 * type a symbol solver could not resolve still reaches the sink it names: the IR keeps the bare
 * simple name ({@code JdbcTemplate.query/2}) and a pattern anchored at {@code
 * ^org\.springframework\..} would otherwise match nothing.
 *
 * <p>A script language has no such resolver and no such ambiguity. Its receiver is a global binding
 * or a module namespace, and that name IS the identity of the callee. So the variant answers a
 * question the catalogue never meant to ask -- "is this Java's {@code java.net.URL}?" -- and the
 * answer is yes for every script that binds the same word. Measured on the BenchProctor script
 * suites, {@code new URL(userInput)} was reported as a path traversal, a privacy violation, a
 * resource injection and an SSRF: four findings about a constructor that opens no file and reaches
 * no host.
 *
 * <p>The control below is the other half: Java keeps the variant, because there the premise holds.
 *
 * <h2>Why Node's net module is named</h2>
 *
 * <p>Removing the false claim would have been a loss if the true sink were not named, because the
 * corpus's SSRF cases reach the host through {@code net.connect(80, new
 * URL(String(data)).hostname)} -- and {@code net.connect} was not in the catalogue at all. The host
 * is the SECOND argument of that call, and {@code net.request} names it in the options object, so
 * both positions are named.
 */
@DisplayName("Taint: a script language's own sinks, and Java's URL")
class ScriptRelaxedSinkIsolationTest {

  private static final SinkFamilyRegistry CATALOGUE =
      ConfigLoader.loadFromClasspath().sinkFamilies();

  /** The families whose shared patterns name Java's URL constructor. */
  private static final List<String> JAVA_URL_FAMILIES =
      List.of("file-path.sinks", "privacy.sinks", "resource-injection.sinks", "ssrf.sinks");

  /** The three languages whose front ends do not resolve a receiver to a qualified type. */
  private static final List<SourceLanguage> SCRIPT_LANGUAGES =
      List.of(SourceLanguage.JAVASCRIPT, SourceLanguage.TYPESCRIPT, SourceLanguage.ARKTS);

  @Test
  @DisplayName("a script's URL constructor is not Java's URL constructor")
  void aScriptsUrlConstructorIsNotJavasUrlConstructor() {
    for (SourceLanguage language : SCRIPT_LANGUAGES) {
      for (String family : JAVA_URL_FAMILIES) {
        assertThat(CATALOGUE.lookupAll("URL.<init>/1", language))
            .as("the script URL constructor is not claimed by " + family + " in " + language)
            .noneMatch(f -> family.equals(f.name()));
      }
    }
  }

  @Test
  @DisplayName("Java's URL constructor is still claimed")
  void javasUrlConstructorIsStillClaimed() {
    // The control. The relaxed variant exists for a callee whose receiver type the symbol
    // solver could not resolve, and that is a situation Java has and a script language does
    // not. So Java keeps the variant, and the same four families claim it there.
    for (String family : JAVA_URL_FAMILIES) {
      assertThat(CATALOGUE.lookupAll("java.net.URL.<init>/1", SourceLanguage.JAVA))
          .as("Java's URL constructor is still claimed by " + family)
          .anyMatch(f -> family.equals(f.name()));
    }
  }

  @Test
  @DisplayName("the language-aware lookup answers the same question as the engine asks")
  void theLanguageAwareLookupAnswersTheSameQuestionAsTheEngineAsks() {
    // The path-traversal rule reads the catalogue with this lookup, so the script's URL
    // constructor is not a path traversal there either.
    assertThat(CATALOGUE.lookup("URL.<init>/1", SourceLanguage.JAVASCRIPT))
        .as("the script URL constructor is not a file path sink")
        .isEmpty();
    assertThat(CATALOGUE.lookup("java.net.URL.<init>/1", SourceLanguage.JAVA))
        .as("Java's URL constructor is a file path sink")
        .isPresent();
  }

  @Test
  @DisplayName("Node's net module is an SSRF sink in the script languages")
  void nodesNetModuleIsAnSsrfSinkInTheScriptLanguages() {
    for (SourceLanguage language : SCRIPT_LANGUAGES) {
      assertThat(CATALOGUE.lookupAll("net.connect/2", language))
          .as("net.connect is an ssrf sink in " + language)
          .anyMatch(f -> "ssrf.sinks".equals(f.name()));
      assertThat(CATALOGUE.lookupAll("net.request/2", language))
          .as("net.request is an ssrf sink in " + language)
          .anyMatch(f -> "ssrf.sinks".equals(f.name()));
    }
  }

  @Test
  @DisplayName("the net module's entry does not leak into another language")
  void theNetModulesEntryDoesNotLeakIntoAnotherLanguage() {
    // The control. The bucket serves the script languages, so a Java program with a method
    // named `connect` is not Node's net module.
    assertThat(CATALOGUE.lookupAll("net.connect/2", SourceLanguage.JAVA))
        .as("the script bucket does not leak into java")
        .noneMatch(f -> "ssrf.sinks".equals(f.name()));
  }

  @Test
  @DisplayName("the host of net.connect is the second argument")
  void theHostOfNetConnectIsTheSecondArgument() {
    // `net.connect(port, host)` names the host second, and `net.connect(options)` names it
    // in a member of the options object -- so both positions are asked.
    int[] indexes =
        CATALOGUE
            .byName("ssrf.sinks")
            .orElseThrow()
            .argIndexesFor("net.connect/2", SourceLanguage.JAVASCRIPT);
    assertThat(indexes).as("the host is the second argument").contains(1);
    assertThat(indexes).as("the options object is the first argument").contains(0);
  }

  /**
   * A JavaScript program that opens a socket to a host it read out of the request.
   *
   * <pre>
   * const net = require("net");
   *
   * async function handler(req, res) {
   *   const input = req.body.payload || "";
   *   net.connect(80, new URL(String(input)).hostname);
   * }
   * </pre>
   */
  private static final String JS_NET_CONNECT =
      """
      const net = require("net");

      async function handler(req, res) {
        const input = req.body.payload || "";
        net.connect(80, new URL(String(input)).hostname);
      }
      """;

  /**
   * A JavaScript program that only PARSES a URL it was given.
   *
   * <p>The constructor reads the text and returns an object; it opens nothing.
   *
   * <pre>
   * async function handler(req, res) {
   *   const input = req.body.payload || "";
   *   const parsed = new URL(String(input));
   * }
   * </pre>
   */
  private static final String JS_URL_ONLY =
      """
      async function handler(req, res) {
        const input = req.body.payload || "";
        const parsed = new URL(String(input));
      }
      """;

  @Test
  @DisplayName("a tainted host reaches Node's net module")
  void aTaintedHostReachesNodesNetModule(@TempDir Path directory) throws IOException {
    assumeTrue(tsAvailable(), "the script front end needs Node and the typescript package");

    Path file = directory.resolve("app.js");
    Files.writeString(file, JS_NET_CONNECT);

    List<Finding> findings =
        scan(new TsTacFrontend(SourceLanguage.JAVASCRIPT), JS_NET_CONNECT, file, new SsrfChecker());

    assertThat(hasFinding(findings, "dfa-taint-ssrf", "net.connect/2"))
        .as("the tainted host reaches net.connect, so the SSRF rule fires")
        .isTrue();
  }

  @Test
  @DisplayName("parsing a URL is not a sink")
  void parsingAUrlIsNotASink(@TempDir Path directory) throws IOException {
    assumeTrue(tsAvailable(), "the script front end needs Node and the typescript package");

    Path file = directory.resolve("app.js");
    Files.writeString(file, JS_URL_ONLY);

    List<Finding> findings =
        scan(
            new TsTacFrontend(SourceLanguage.JAVASCRIPT),
            JS_URL_ONLY,
            file,
            new SsrfChecker(),
            new PathTraversalChecker(),
            new PrivacyViolationChecker(),
            new ResourceInjectionChecker());

    assertThat(findings).as("a URL constructor opens no file and reaches no host").isEmpty();
  }

  /**
   * Run the source through the front end, then through the engine.
   *
   * @param frontend the front end that lowers the source
   * @param source the source text
   * @param file the file the source came from
   * @param checkers the rules under test
   * @return the findings the engine reported
   */
  private static List<Finding> scan(
      TacFrontend frontend, String source, Path file, DfaChecker... checkers) {
    TacFrontend.ParseResult result = frontend.parse(source, file, null);
    assertThat(result.problems()).as("the source must lower without a problem").isEmpty();

    TacProgram program = new TacProgram(file, "app");
    for (TacFunction function : result.functions()) {
      program.addFunction(function);
    }
    EngineConfig config = ConfigLoader.loadFromClasspath();
    FindingReporter reporter =
        new DfaEngine(config, List.of(checkers), "global", null)
            .runWithGlobalStore(List.of(program), 0);
    List<Finding> findings = new ArrayList<>();
    for (Finding finding : reporter.all()) {
      if (finding.ruleId().startsWith("dfa-taint-")) {
        findings.add(finding);
      }
    }
    return findings;
  }

  /** Whether a finding of the given rule names the given callee. */
  private static boolean hasFinding(List<Finding> findings, String rule, String callee) {
    for (Finding finding : findings) {
      if (!rule.equals(finding.ruleId())) {
        continue;
      }
      if (finding.message().contains(callee)) {
        return true;
      }
    }
    return false;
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
