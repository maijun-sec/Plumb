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

import io.github.maijunsec.plumb.dfa.checkers.taint.OpenRedirectChecker;
import io.github.maijunsec.plumb.dfa.config.ConfigLoader;
import io.github.maijunsec.plumb.dfa.engine.DfaChecker;
import io.github.maijunsec.plumb.dfa.engine.DfaEngine;
import io.github.maijunsec.plumb.dfa.engine.FindingReporter;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.tac.frontend.TacFrontend;
import io.github.maijunsec.plumb.tac.frontend.python.PythonTacFrontend;
import io.github.maijunsec.plumb.tac.frontend.sidecar.PythonRuntime;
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
 * The host allow-list, in the script languages.
 *
 * <h2>Why this is pinned</h2>
 *
 * <p>A program that checks the HOST of a URL against a list of literal host names has said
 * something exact: the request does not go where the caller said. The idiom is the corpus's safe
 * variant of the open redirect:
 *
 * <pre>
 *   parsed = urlparse(data)
 *   if parsed.scheme not in ("http", "https") or ... \
 *           or not re.fullmatch("^(api\.prod\.internal|cdn\.pycdn\.io)$", parsed.hostname or ''):
 *       return jsonify({'error': 'forbidden host'}), 403
 *   target_url = data
 *   return redirect(str(target_url))
 * </pre>
 *
 * <p>The engine already knew how to read an anchored alternation of plain literals as "the value is
 * one of the program's own words". What it did not know is that the value the allow-list named is
 * the HOST of the URL the sink consumes -- and the check and the sink are about two different
 * variables, so the proof has to travel with the SOURCE they both come from.
 *
 * <h2>Why the links are three and not one</h2>
 *
 * <p>The program spells out three things, and the engine has to read each of them:
 *
 * <ul>
 *   <li>the call that PARSES the URL -- {@code urlparse(data)} in Python, {@code new URL(data)} in
 *       the script languages;
 *   <li>the read that takes the HOST out of the parsed URL -- {@code parsed.hostname};
 *   <li>the guard that checks the host against the list.
 * </ul>
 *
 * <p>And the guard has to REJECT and exit, which is what says the bound holds on the path that
 * reaches the sink.
 *
 * <h2>Why the PYTHON case is the hard one</h2>
 *
 * <p>In Python the guard's condition is not the negated match: the {@code or} chain lowers into a
 * merge, so the branch tests a variable that several assignments wrote to. The proof therefore
 * needs the value of that variable at the branch, which is a question about the control-flow graph
 * and not about the expression.
 *
 * <h2>Why the controls matter</h2>
 *
 * <p>Each guarded program has an unguarded twin, so the source and the sink are known to work and
 * the guard is the only difference. The third program checks something that is NOT the host -- the
 * scheme -- and it must keep its finding: a bound about the scheme says nothing about where the
 * request goes.
 */
@DisplayName("Taint: the host allow-list in the script languages")
class ScriptHostAllowlistDestinationTest {

  private static final String REDIRECT_RULE = "dfa-taint-open-redirect";

  /**
   * The allow-list of hosts.
   *
   * <p>Written as an ordinary string and substituted into the program text, because the program
   * text is itself a string and the backslashes would have to be counted twice.
   */
  private static final String HOST_ALLOWLIST = "^(api\\.prod\\.internal|cdn\\.pycdn\\.io)$";

  /**
   * The Python program that checks the host before it redirects.
   *
   * <p>The shape is the one the corpus uses: an {@code or} chain whose last operand is the negated
   * host check, and a host that is read with the {@code or ''} fallback.
   */
  private static final String PY_GUARDED =
      ("""
      import re
      from urllib.parse import urlparse
      from flask import redirect, request


      def handler():
          data = request.args.get('url', '')
          parsed = urlparse(data)
          if parsed.scheme not in ("http", "https") or re.search(r"[\\x00-\\x20\\\\]", data) or not re.fullmatch("@HOSTS@", parsed.hostname or ''):
              return {'error': 'forbidden host'}, 403
          target_url = data
          return redirect(str(target_url))
      """)
          .replace("@HOSTS@", HOST_ALLOWLIST);

  /** The same program without the host check. */
  private static final String PY_UNGUARDED =
      """
      import re
      from urllib.parse import urlparse
      from flask import redirect, request


      def handler():
          data = request.args.get('url', '')
          parsed = urlparse(data)
          if parsed.scheme not in ("http", "https") or re.search(r"[\\x00-\\x20\\\\]", data):
              return {'error': 'forbidden host'}, 403
          target_url = data
          return redirect(str(target_url))
      """;

  /**
   * The same program with the allow-list on the SCHEME.
   *
   * <p>The control for the host: the guard established that some value is one of the program's own
   * words, but the host -- the thing that says where the request goes -- was never checked.
   */
  private static final String PY_GUARD_ON_OTHER_VALUE =
      ("""
      import re
      from urllib.parse import urlparse
      from flask import redirect, request


      def handler():
          data = request.args.get('url', '')
          parsed = urlparse(data)
          if not re.fullmatch("@HOSTS@", parsed.scheme or ''):
              return {'error': 'forbidden host'}, 403
          target_url = data
          return redirect(str(target_url))
      """)
          .replace("@HOSTS@", HOST_ALLOWLIST);

  /** The TypeScript program that checks the host before it redirects. */
  private static final String TS_GUARDED =
      ("""
      import { Request, Response } from "express";

      export const handler = (req: Request, res: Response): void => {
        const data = String(req.query.url);
        let host = "";
        try { host = new URL(String(data)).hostname; } catch (e) { res.status(403).json({error:"host not allowed"}); return; }
        if (!/@HOSTS@/.test(host)) { res.status(403).json({error:"host not allowed"}); return; }
        const targetUrl = data;
        res.status(302).set("Location", String(targetUrl)).end();
      };
      """)
          .replace("@HOSTS@", HOST_ALLOWLIST);

  /** The same program without the host check. */
  private static final String TS_UNGUARDED =
      """
      import { Request, Response } from "express";

      export const handler = (req: Request, res: Response): void => {
        const data = String(req.query.url);
        res.status(302).set("Location", String(data)).end();
      };
      """;

  /**
   * The same program with the allow-list on the SCHEME.
   *
   * <p>The control for the host, in the script language whose guard the engine already read.
   */
  private static final String TS_GUARD_ON_OTHER_VALUE =
      ("""
      import { Request, Response } from "express";

      export const handler = (req: Request, res: Response): void => {
        const data = String(req.query.url);
        const parsed = new URL(String(data));
        if (!/@HOSTS@/.test(parsed.protocol)) { res.status(403).json({error:"host not allowed"}); return; }
        const targetUrl = data;
        res.status(302).set("Location", String(targetUrl)).end();
      };
      """)
          .replace("@HOSTS@", HOST_ALLOWLIST);

  /** A host the program checked against an allow-list is not a destination the caller chose. */
  @Test
  @DisplayName("a host allow-list suppresses the redirect finding in Python")
  void aHostAllowlistSuppressesTheRedirectFindingInPython(@TempDir Path directory)
      throws IOException {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 runtime on the PATH");

    List<Finding> findings = scanPython(PY_GUARDED, directory.resolve("guarded.py"));

    assertThat(findings).as("the allow-list says where the browser may go").isEmpty();
  }

  /** The same proof, without the allow-list: the browser is sent where the caller said. */
  @Test
  @DisplayName("the redirect is found in Python when nothing checked the host")
  void theRedirectIsFoundInPythonWhenNothingCheckedTheHost(@TempDir Path directory)
      throws IOException {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 runtime on the PATH");

    List<Finding> findings = scanPython(PY_UNGUARDED, directory.resolve("unguarded.py"));

    assertThat(findings)
        .as("the source and the sink work; the guard is the only difference")
        .isNotEmpty();
  }

  /**
   * An allow-list on the scheme says nothing about the host.
   *
   * <p>The control for the host: the guard established that some value is one of the program's own
   * words, but the host -- the thing that says where the request goes -- was never checked.
   */
  @Test
  @DisplayName("an allow-list on the scheme does not suppress the redirect finding in Python")
  void anAllowlistOnTheSchemeDoesNotSuppressTheRedirectFindingInPython(@TempDir Path directory)
      throws IOException {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 runtime on the PATH");

    List<Finding> findings = scanPython(PY_GUARD_ON_OTHER_VALUE, directory.resolve("other.py"));

    assertThat(findings).as("only the host says where the browser goes").isNotEmpty();
  }

  /** The same proof, in the script language whose guard the engine already read. */
  @Test
  @DisplayName("a host allow-list suppresses the redirect finding in TypeScript")
  void aHostAllowlistSuppressesTheRedirectFindingInTypeScript(@TempDir Path directory)
      throws IOException {
    assumeTrue(tsAvailable(), "the TypeScript front end needs Node and its compiler dependency");

    List<Finding> findings = scanTypeScript(TS_GUARDED, directory.resolve("guarded.ts"));

    assertThat(findings).as("the allow-list says where the browser may go").isEmpty();
  }

  /** The same program without the allow-list. */
  @Test
  @DisplayName("the redirect is found in TypeScript when nothing checked the host")
  void theRedirectIsFoundInTypeScriptWhenNothingCheckedTheHost(@TempDir Path directory)
      throws IOException {
    assumeTrue(tsAvailable(), "the TypeScript front end needs Node and its compiler dependency");

    List<Finding> findings = scanTypeScript(TS_UNGUARDED, directory.resolve("unguarded.ts"));

    assertThat(findings)
        .as("the source and the sink work; the guard is the only difference")
        .isNotEmpty();
  }

  /** An allow-list on the scheme says nothing about the host. */
  @Test
  @DisplayName("an allow-list on the scheme does not suppress the redirect finding in TypeScript")
  void anAllowlistOnTheSchemeDoesNotSuppressTheRedirectFindingInTypeScript(@TempDir Path directory)
      throws IOException {
    assumeTrue(tsAvailable(), "the TypeScript front end needs Node and its compiler dependency");

    List<Finding> findings = scanTypeScript(TS_GUARD_ON_OTHER_VALUE, directory.resolve("other.ts"));

    assertThat(findings).as("only the host says where the browser goes").isNotEmpty();
  }

  /**
   * Scan a Python program.
   *
   * @param source the source text
   * @param file the file the source came from
   * @return the findings the open-redirect rule reported
   */
  private static List<Finding> scanPython(String source, Path file) throws IOException {
    Files.writeString(file, source);
    return scan(new PythonTacFrontend(), source, file);
  }

  /**
   * Scan a TypeScript program.
   *
   * @param source the source text
   * @param file the file the source came from
   * @return the findings the open-redirect rule reported
   */
  private static List<Finding> scanTypeScript(String source, Path file) throws IOException {
    Files.writeString(file, source);
    return scan(new TsTacFrontend(SourceLanguage.TYPESCRIPT), source, file);
  }

  /**
   * Run the source through the front end, then through the engine.
   *
   * @param frontend the front end that lowers the language
   * @param source the source text
   * @param file the file the source came from
   * @return the findings the open-redirect rule reported
   */
  private static List<Finding> scan(TacFrontend frontend, String source, Path file) {
    TacFrontend.ParseResult result = frontend.parse(source, file, null);
    assertThat(result.problems()).as("the source must lower without a problem").isEmpty();

    TacProgram program = new TacProgram(file, "app");
    for (TacFunction function : result.functions()) {
      program.addFunction(function);
    }
    DfaChecker checker = new OpenRedirectChecker();
    FindingReporter reporter =
        new DfaEngine(ConfigLoader.loadFromClasspath(), List.of(checker), "global", null)
            .runWithGlobalStore(List.of(program), 0);
    List<Finding> findings = new ArrayList<>();
    for (Finding finding : reporter.all()) {
      if (REDIRECT_RULE.equals(finding.ruleId())) {
        findings.add(finding);
      }
    }
    return findings;
  }

  /** Whether the Python front end can run here. */
  private static boolean pythonAvailable() {
    return PythonRuntime.locate() != null;
  }

  /**
   * Whether the TypeScript front end can run here.
   *
   * <p>The side car needs Node, its own script and the compiler package it imports; the absence of
   * any of them is a missing environment rather than a broken product.
   */
  private static boolean tsAvailable() {
    return TsSidecarClient.locateNode() != null && TsSidecarClient.locateScript(null) != null;
  }
}
