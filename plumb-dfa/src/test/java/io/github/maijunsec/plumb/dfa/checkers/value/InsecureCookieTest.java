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
package io.github.maijunsec.plumb.dfa.checkers.value;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.github.maijunsec.plumb.dfa.config.ConfigLoader;
import io.github.maijunsec.plumb.dfa.config.EngineConfig;
import io.github.maijunsec.plumb.dfa.engine.DfaChecker;
import io.github.maijunsec.plumb.dfa.engine.DfaEngine;
import io.github.maijunsec.plumb.dfa.engine.FindingReporter;
import io.github.maijunsec.plumb.parser.JavaSourceParser;
import io.github.maijunsec.plumb.parser.ParsedSource;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.tac.frontend.TacFrontend;
import io.github.maijunsec.plumb.tac.frontend.php.PhpSidecarClient;
import io.github.maijunsec.plumb.tac.frontend.php.PhpTacFrontend;
import io.github.maijunsec.plumb.tac.frontend.python.PythonTacFrontend;
import io.github.maijunsec.plumb.tac.frontend.sidecar.NodeRuntime;
import io.github.maijunsec.plumb.tac.frontend.sidecar.PythonRuntime;
import io.github.maijunsec.plumb.tac.frontend.ts.TsSidecarClient;
import io.github.maijunsec.plumb.tac.frontend.ts.TsTacFrontend;
import io.github.maijunsec.plumb.tac.ir.SourceLanguage;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacProgram;
import io.github.maijunsec.plumb.tac.translate.TacTranslator;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The CWE-614 rule: a cookie that reaches the client without the Secure flag.
 *
 * <h2>Why both directions are pinned</h2>
 *
 * <p>Every test here has a twin. The vulnerable shape has to be reported, and the safe shape has to
 * stay quiet -- and the safe shape is the one that matters: a rule that reports every cookie is a
 * rule nobody can turn on, because every web program sets cookies.
 *
 * <p>The two differ by ONE thing: whether the Secure flag is on. Nothing else changes, so a test
 * that reported both would be reporting the shape rather than the weakness.
 *
 * <h2>Why the source is run through the front end</h2>
 *
 * <p>A test that writes the TAC by hand proves the checker against the TAC the test wrote down. The
 * front end is what decides the TAC the engine sees, and it is what decides whether the Secure flag
 * is visible at all: the header's attributes live in the literal pieces of a concatenation, the
 * option lives in the entries stored into an object, and the flag of a builder chain lives in the
 * argument of the call that sets it. The source is lowered by the real front end here, so the TAC
 * these tests exercise is the TAC the product sees.
 *
 * <h2>Why the languages differ</h2>
 *
 * <p>The question is the same in every language and the SHAPE is not: Java writes a header or
 * builds a cookie object, PHP writes a header or passes the flag as an argument, TypeScript and
 * JavaScript write an options object, Python writes the header into a map or updates the cookie
 * jar. The rule is one rule; these tests are one per shape, so that a shape that stops working is
 * named.
 *
 * <h2>Why it SKIPS</h2>
 *
 * <p>Three of the four front ends are side cars, and a side car needs a runtime the machine may not
 * have. A machine without one is missing an environment, not carrying a broken product.
 */
@DisplayName("Value: a cookie without the Secure flag (CWE-614)")
class InsecureCookieTest {

  private static final String RULE_ID = "dfa-security-insecure-cookie";

  /* ------------------------------------------------------------------ *
   * Java.                                                                *
   * ------------------------------------------------------------------ */

  /** A header whose attributes carry no Secure. */
  private static final String JAVA_HEADER_NO_SECURE =
      """
      class T {
        void run(javax.servlet.http.HttpServletResponse response, String value) {
          response.setHeader(
              "Set-Cookie", "session=" + value + "; Path=/; HttpOnly; SameSite=Strict");
        }
      }
      """;

  /** The same header with the Secure attribute. */
  private static final String JAVA_HEADER_SECURE =
      """
      class T {
        void run(javax.servlet.http.HttpServletResponse response, String value) {
          response.setHeader(
              "Set-Cookie", "session=" + value + "; Path=/; Secure; HttpOnly; SameSite=Strict");
        }
      }
      """;

  /** A cookie object that is added to the response without the flag. */
  private static final String JAVA_COOKIE_NO_SECURE =
      """
      class T {
        void run(javax.servlet.http.HttpServletResponse response, String value) {
          javax.servlet.http.Cookie cookie = new javax.servlet.http.Cookie("session", value);
          cookie.setPath("/");
          cookie.setHttpOnly(true);
          response.addCookie(cookie);
        }
      }
      """;

  /** The same cookie with the flag turned on. */
  private static final String JAVA_COOKIE_SECURE =
      """
      class T {
        void run(javax.servlet.http.HttpServletResponse response, String value) {
          javax.servlet.http.Cookie cookie = new javax.servlet.http.Cookie("session", value);
          cookie.setPath("/");
          cookie.setSecure(true);
          cookie.setHttpOnly(true);
          response.addCookie(cookie);
        }
      }
      """;

  @Test
  @DisplayName("Java: a header without the Secure attribute is reported")
  void aJavaHeaderWithoutTheSecureAttributeIsReported() throws Exception {
    assertThat(scanJava(JAVA_HEADER_NO_SECURE))
        .as("the cookie travels over plain HTTP, so the flag has to be on")
        .isNotEmpty();
  }

  @Test
  @DisplayName("Java: a header with the Secure attribute is not reported")
  void aJavaHeaderWithTheSecureAttributeIsNotReported() throws Exception {
    assertThat(scanJava(JAVA_HEADER_SECURE)).as("the flag is on").isEmpty();
  }

  @Test
  @DisplayName("Java: a cookie added without the flag is reported")
  void aJavaCookieAddedWithoutTheFlagIsReported() throws Exception {
    assertThat(scanJava(JAVA_COOKIE_NO_SECURE))
        .as("the flag was never turned on, so the cookie is sent without it")
        .isNotEmpty();
  }

  @Test
  @DisplayName("Java: a cookie whose flag was turned on is not reported")
  void aJavaCookieWhoseFlagWasTurnedOnIsNotReported() throws Exception {
    assertThat(scanJava(JAVA_COOKIE_SECURE)).as("setSecure(true) turned the flag on").isEmpty();
  }

  /* ------------------------------------------------------------------ *
   * PHP.                                                                 *
   * ------------------------------------------------------------------ */

  /** A header whose attributes carry no Secure. */
  private static final String PHP_HEADER_NO_SECURE =
      """
      <?php
      class Probe {
        public function run($response, $data) {
          $response->header('Set-Cookie', 'session=' . rawurlencode((string)$data) . '; Path=/; HttpOnly; SameSite=Strict');
        }
      }
      """;

  /** The same header with the Secure attribute. */
  private static final String PHP_HEADER_SECURE =
      """
      <?php
      class Probe {
        public function run($response, $data) {
          $response->header('Set-Cookie', 'session=' . rawurlencode((string)$data) . '; Path=/; Secure; HttpOnly; SameSite=Strict');
        }
      }
      """;

  /** The cookie helper with the flag off. */
  private static final String PHP_HELPER_NO_SECURE =
      """
      <?php
      class Probe {
        public function run($data) {
          return cookie('session', (string)$data, 0, '/', null, false, true, false, 'strict');
        }
      }
      """;

  /** The same helper with the flag on. */
  private static final String PHP_HELPER_SECURE =
      """
      <?php
      class Probe {
        public function run($data) {
          return cookie('session', (string)$data, 0, '/', null, true, true, false, 'strict');
        }
      }
      """;

  /** The builder chain with the flag off. */
  private static final String PHP_BUILDER_NO_SECURE =
      """
      <?php
      class Probe {
        public function run($data) {
          return \\Symfony\\Component\\HttpFoundation\\Cookie::create('session')
              ->withValue((string)$data)
              ->withPath('/')
              ->withSecure(false)
              ->withHttpOnly(true);
        }
      }
      """;

  /** The same chain with the flag on. */
  private static final String PHP_BUILDER_SECURE =
      """
      <?php
      class Probe {
        public function run($data) {
          return \\Symfony\\Component\\HttpFoundation\\Cookie::create('session')
              ->withValue((string)$data)
              ->withPath('/')
              ->withSecure(true)
              ->withHttpOnly(true);
        }
      }
      """;

  @Test
  @DisplayName("PHP: a header without the Secure attribute is reported")
  void aPhpHeaderWithoutTheSecureAttributeIsReported(@TempDir Path directory) throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");
    assertThat(scanPhp(PHP_HEADER_NO_SECURE, directory.resolve("a.php")))
        .as("the cookie travels over plain HTTP")
        .isNotEmpty();
  }

  @Test
  @DisplayName("PHP: a header with the Secure attribute is not reported")
  void aPhpHeaderWithTheSecureAttributeIsNotReported(@TempDir Path directory) throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");
    assertThat(scanPhp(PHP_HEADER_SECURE, directory.resolve("b.php")))
        .as("the flag is on")
        .isEmpty();
  }

  @Test
  @DisplayName("PHP: the cookie helper with the flag off is reported")
  void aPhpCookieHelperWithTheFlagOffIsReported(@TempDir Path directory) throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");
    assertThat(scanPhp(PHP_HELPER_NO_SECURE, directory.resolve("c.php")))
        .as("the sixth argument is the flag, and it is false")
        .isNotEmpty();
  }

  @Test
  @DisplayName("PHP: the cookie helper with the flag on is not reported")
  void aPhpCookieHelperWithTheFlagOnIsNotReported(@TempDir Path directory) throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");
    assertThat(scanPhp(PHP_HELPER_SECURE, directory.resolve("d.php")))
        .as("the flag is on")
        .isEmpty();
  }

  @Test
  @DisplayName("PHP: the builder chain with the flag off is reported")
  void aPhpBuilderChainWithTheFlagOffIsReported(@TempDir Path directory) throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");
    assertThat(scanPhp(PHP_BUILDER_NO_SECURE, directory.resolve("e.php")))
        .as("withSecure(false) turns the flag off")
        .isNotEmpty();
  }

  @Test
  @DisplayName("PHP: the builder chain with the flag on is not reported")
  void aPhpBuilderChainWithTheFlagOnIsNotReported(@TempDir Path directory) throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");
    assertThat(scanPhp(PHP_BUILDER_SECURE, directory.resolve("f.php")))
        .as("the flag is on")
        .isEmpty();
  }

  /* ------------------------------------------------------------------ *
   * TypeScript and JavaScript.                                            *
   * ------------------------------------------------------------------ */

  /** The options object without the secure option. */
  private static final String TS_OPTIONS_NO_SECURE =
      """
      import { Request, Response } from "express";

      export const handler = async (req: Request, res: Response): Promise<void> => {
        const data = String(req.query.name ?? "");
        res.cookie("session", data, { httpOnly: true, sameSite: "strict" });
        res.json({ accepted: true });
      }
      """;

  /** The same options object with the secure option. */
  private static final String TS_OPTIONS_SECURE =
      """
      import { Request, Response } from "express";

      export const handler = async (req: Request, res: Response): Promise<void> => {
        const data = String(req.query.name ?? "");
        res.cookie("session", data, { secure: true, httpOnly: true, sameSite: "strict" });
        res.json({ accepted: true });
      }
      """;

  /** A header whose attributes carry no Secure. */
  private static final String TS_HEADER_NO_SECURE =
      """
      import { Request, Response } from "express";

      export const handler = async (req: Request, res: Response): Promise<void> => {
        const data = String(req.query.name ?? "");
        res.setHeader("Set-Cookie", "session=" + data + "; Path=/; HttpOnly; SameSite=Strict");
        res.json({ accepted: true });
      }
      """;

  /** The same header with the Secure attribute. */
  private static final String TS_HEADER_SECURE =
      """
      import { Request, Response } from "express";

      export const handler = async (req: Request, res: Response): Promise<void> => {
        const data = String(req.query.name ?? "");
        res.setHeader("Set-Cookie", "session=" + data + "; Path=/; Secure; HttpOnly; SameSite=Strict");
        res.json({ accepted: true });
      }
      """;

  @Test
  @DisplayName("TypeScript: an options object without the secure option is reported")
  void aTypeScriptOptionsObjectWithoutTheSecureOptionIsReported(@TempDir Path directory)
      throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs Node");
    assertThat(scanTs(TS_OPTIONS_NO_SECURE, directory.resolve("a.ts")))
        .as("the options object carries no secure entry")
        .isNotEmpty();
  }

  @Test
  @DisplayName("TypeScript: an options object with the secure option is not reported")
  void aTypeScriptOptionsObjectWithTheSecureOptionIsNotReported(@TempDir Path directory)
      throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs Node");
    assertThat(scanTs(TS_OPTIONS_SECURE, directory.resolve("b.ts"))).as("the flag is on").isEmpty();
  }

  @Test
  @DisplayName("TypeScript: a header without the Secure attribute is reported")
  void aTypeScriptHeaderWithoutTheSecureAttributeIsReported(@TempDir Path directory)
      throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs Node");
    assertThat(scanTs(TS_HEADER_NO_SECURE, directory.resolve("c.ts")))
        .as("the cookie travels over plain HTTP")
        .isNotEmpty();
  }

  @Test
  @DisplayName("TypeScript: a header with the Secure attribute is not reported")
  void aTypeScriptHeaderWithTheSecureAttributeIsNotReported(@TempDir Path directory)
      throws Exception {
    assumeTrue(tsAvailable(), "the TypeScript front end needs Node");
    assertThat(scanTs(TS_HEADER_SECURE, directory.resolve("d.ts"))).as("the flag is on").isEmpty();
  }

  /* ------------------------------------------------------------------ *
   * Python.                                                              *
   * ------------------------------------------------------------------ */

  /** A header whose attributes carry no Secure. */
  private static final String PY_HEADER_NO_SECURE =
      """
      from django.http import JsonResponse


      def handler(request):
          data = request.GET.get('name', '')
          response = JsonResponse({'ok': True})
          response.headers['Set-Cookie'] = 'session=' + str(data) + '; HttpOnly; SameSite=Strict'
          return response
      """;

  /** The same header with the Secure attribute. */
  private static final String PY_HEADER_SECURE =
      """
      from django.http import JsonResponse


      def handler(request):
          data = request.GET.get('name', '')
          response = JsonResponse({'ok': True})
          response.headers['Set-Cookie'] = 'session=' + str(data) + '; Secure; HttpOnly; SameSite=Strict'
          return response
      """;

  /** The cookie jar updated without the secure option. */
  private static final String PY_JAR_NO_SECURE =
      """
      from django.http import JsonResponse


      def handler(request):
          data = request.GET.get('name', '')
          response = JsonResponse({'ok': True})
          response.cookies['session'] = str(data)
          response.cookies['session'].update({'httponly': True, 'samesite': 'Strict'})
          return response
      """;

  /** The same jar updated with the secure option. */
  private static final String PY_JAR_SECURE =
      """
      from django.http import JsonResponse


      def handler(request):
          data = request.GET.get('name', '')
          response = JsonResponse({'ok': True})
          response.cookies['session'] = str(data)
          response.cookies['session'].update({'secure': True, 'httponly': True, 'samesite': 'Strict'})
          return response
      """;

  @Test
  @DisplayName("Python: a header without the Secure attribute is reported")
  void aPythonHeaderWithoutTheSecureAttributeIsReported(@TempDir Path directory) throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 runtime on the PATH");
    assertThat(scanPython(PY_HEADER_NO_SECURE, directory.resolve("a.py")))
        .as("the cookie travels over plain HTTP")
        .isNotEmpty();
  }

  @Test
  @DisplayName("Python: a header with the Secure attribute is not reported")
  void aPythonHeaderWithTheSecureAttributeIsNotReported(@TempDir Path directory) throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 runtime on the PATH");
    assertThat(scanPython(PY_HEADER_SECURE, directory.resolve("b.py")))
        .as("the flag is on")
        .isEmpty();
  }

  @Test
  @DisplayName("Python: a cookie jar without the secure option is reported")
  void aPythonCookieJarWithoutTheSecureOptionIsReported(@TempDir Path directory) throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 runtime on the PATH");
    assertThat(scanPython(PY_JAR_NO_SECURE, directory.resolve("c.py")))
        .as("the options dict carries no secure entry")
        .isNotEmpty();
  }

  @Test
  @DisplayName("Python: a cookie jar with the secure option is not reported")
  void aPythonCookieJarWithTheSecureOptionIsNotReported(@TempDir Path directory) throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 runtime on the PATH");
    assertThat(scanPython(PY_JAR_SECURE, directory.resolve("d.py"))).as("the flag is on").isEmpty();
  }

  /* ------------------------------------------------------------------ *
   * The plumbing.                                                         *
   * ------------------------------------------------------------------ */

  /** Runs a Java fragment through the engine and returns the rule's findings. */
  private static List<Finding> scanJava(String fragment) throws Exception {
    EngineConfig config = ConfigLoader.loadFromClasspath();
    ParsedSource parsed = new JavaSourceParser().parseFromString(Path.of("Test.java"), fragment);
    TacProgram program = new TacTranslator(parsed).translate();
    InsecureCookieChecker checker = new InsecureCookieChecker();
    FindingReporter reporter = new DfaEngine(config, List.of(checker), "cha", null).run(program);
    return findingsOf(reporter, checker);
  }

  /** Runs a PHP file through the engine and returns the rule's findings. */
  private static List<Finding> scanPhp(String source, Path file) throws Exception {
    Files.writeString(file, source);
    return scan(new PhpTacFrontend(), source, file);
  }

  /** Runs a TypeScript file through the engine and returns the rule's findings. */
  private static List<Finding> scanTs(String source, Path file) throws Exception {
    Files.writeString(file, source);
    return scan(new TsTacFrontend(SourceLanguage.TYPESCRIPT), source, file);
  }

  /** Runs a Python file through the engine and returns the rule's findings. */
  private static List<Finding> scanPython(String source, Path file) throws Exception {
    Files.writeString(file, source);
    return scan(new PythonTacFrontend(), source, file);
  }

  /** Runs a source through a front end and then through the engine. */
  private static List<Finding> scan(TacFrontend frontend, String source, Path file) {
    TacFrontend.ParseResult result = frontend.parse(source, file, null);
    assertThat(result.problems()).as("the source must lower without a problem").isEmpty();

    TacProgram program = new TacProgram(file, "app");
    for (TacFunction function : result.functions()) {
      program.addFunction(function);
    }
    EngineConfig config = ConfigLoader.loadFromClasspath();
    InsecureCookieChecker checker = new InsecureCookieChecker();
    FindingReporter reporter =
        new DfaEngine(config, List.of(checker), "global", null)
            .runWithGlobalStore(List.of(program), 0);
    return findingsOf(reporter, checker);
  }

  /** The findings the rule reported. */
  private static List<Finding> findingsOf(FindingReporter reporter, DfaChecker checker) {
    List<Finding> out = new ArrayList<>();
    for (Finding finding : reporter.all()) {
      if (RULE_ID.equals(finding.ruleId())) {
        out.add(finding);
      }
    }
    return out;
  }

  /**
   * Whether the PHP front end can run here.
   *
   * <p>Node, the sidecar's script, and the parser package the script imports. The last one is the
   * one that is easy to miss, and its absence makes the sidecar die on its first request.
   */
  private static boolean phpAvailable() {
    Path node = PhpSidecarClient.locateNode();
    Path script = PhpSidecarClient.locateScript(null);
    if (node == null || script == null) {
      return false;
    }
    Path project = script.getParent();
    if (project == null) {
      return false;
    }
    Path root = project.getParent();
    return root != null && Files.isDirectory(root.resolve("node_modules").resolve("php-parser"));
  }

  /** Whether the TypeScript front end can run here. */
  private static boolean tsAvailable() {
    return NodeRuntime.locate() != null && TsSidecarClient.locateScript(null) != null;
  }

  /** Whether the Python front end can run here. */
  private static boolean pythonAvailable() {
    return PythonRuntime.locate() != null;
  }
}
