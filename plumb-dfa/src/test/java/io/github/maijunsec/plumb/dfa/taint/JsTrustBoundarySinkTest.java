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

import io.github.maijunsec.plumb.dfa.checkers.taint.TrustBoundaryViolationChecker;
import io.github.maijunsec.plumb.dfa.config.ConfigLoader;
import io.github.maijunsec.plumb.dfa.config.EngineConfig;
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
 * The value that crosses into a TRUSTED store, in the script languages.
 *
 * <h2>Why this is pinned</h2>
 *
 * <p>The trust boundary family had no JavaScript or TypeScript entry at all, so every session write
 * in those languages crossed the boundary unseen: a request value written into {@code req.session}
 * is read back later as if it were trusted, and the family that watches for exactly that had
 * nothing to say.
 *
 * <p>A session is written in two ways in these languages, and both are pinned here. The first is a
 * property write: {@code req.session.data = value}. The second is a copy: {@code
 * Object.assign(req.session, { data: value })} -- which puts the value into the session just as
 * much, and which is the shape the Express corpus uses most.
 *
 * <h2>Why the guarded case is not a finding</h2>
 *
 * <p>This family's question is not "can the attack still be expressed with these characters?" -- a
 * trust boundary has no characters of its own. The question is whether the value was VALIDATED on
 * the way across, and an allowlist that admits only certain characters IS the validation. A value
 * that passed one did not cross unvalidated.
 *
 * <p>The guard in these languages is a regular expression tested against the value: {@code
 * /^[a-zA-Z0-9]+$/.test(value)}. The pattern is the RECEIVER of the test and the value is its
 * argument, which is the opposite of the shape in the languages that were already read.
 *
 * <h2>Why the plain object is not a finding</h2>
 *
 * <p>The control. A value written into an ordinary object crosses no boundary: nothing reads that
 * object back as if it were trusted.
 *
 * <h2>Why it SKIPS</h2>
 *
 * <p>The script front end is a side car and the side car needs Node and the TypeScript package. A
 * machine without them is missing an environment, not carrying a broken product.
 */
@DisplayName("Taint: the value that crosses into a trusted store, in the script languages")
class JsTrustBoundarySinkTest {

  private static final String RULE = "dfa-taint-trust-boundary-violation";

  /**
   * A request value written into the session.
   *
   * <p>Nothing checks the value on the way, so it crosses the boundary unvalidated.
   */
  private static final String JS_WRITTEN_INTO_THE_SESSION =
      """
      async function handler(req, res) {
        const userInput = req.headers["x-forwarded-for"] || "";
        req.session.data = String(userInput);
        res.json({ done: true });
      }
      """;

  /**
   * The same value, behind an allowlist that keeps the quote out of it.
   *
   * <p>The guard IS the validation: the value cannot be anything but the characters the allowlist
   * admits, so it did not cross unvalidated.
   */
  private static final String JS_GUARDED_BEFORE_THE_SESSION =
      """
      async function handler(req, res) {
        const userInput = req.headers["x-forwarded-for"] || "";
        const data = String(userInput);
        if (!/^[a-zA-Z0-9 _.\\-]+$/.test(data)) { res.status(400).json({ error: "invalid" }); return; }
        req.session.data = data;
        res.json({ done: true });
      }
      """;

  /**
   * The same value, copied into the session.
   *
   * <p>A copy puts the value into the session just as much as a property write does.
   */
  private static final String JS_COPIED_INTO_THE_SESSION =
      """
      async function handler(req, res) {
        const userInput = req.headers["x-forwarded-for"] || "";
        Object.assign(req.session, { data: String(userInput), expiresAt: Date.now() + 900000 });
        res.json({ done: true });
      }
      """;

  /** The same copy, behind the same allowlist. */
  private static final String JS_GUARDED_COPY_INTO_THE_SESSION =
      """
      async function handler(req, res) {
        const userInput = req.headers["x-forwarded-for"] || "";
        const data = String(userInput);
        if (!/^[a-zA-Z0-9 _.\\-]+$/.test(data)) { res.status(400).json({ error: "invalid" }); return; }
        Object.assign(req.session, { data: data, expiresAt: Date.now() + 900000 });
        res.json({ done: true });
      }
      """;

  /**
   * The same value, written into an ordinary object.
   *
   * <p>An ordinary object is not a trusted store: nothing reads it back as if it were trusted.
   */
  private static final String JS_WRITTEN_INTO_A_PLAIN_OBJECT =
      """
      async function handler(req, res) {
        const userInput = req.headers["x-forwarded-for"] || "";
        const bag = {};
        bag.data = String(userInput);
        res.json({ done: true });
      }
      """;

  /**
   * The validated value, rendered as text before it is written.
   *
   * <p>This is the shape that says something about how the bound travels: the allowlist bounds the
   * VALUE, and what is written is the TEXT of that value. A rendering does not add characters of
   * its own, so the text carries the bound -- and the value did not cross unvalidated.
   */
  private static final String JS_GUARDED_RENDERED_BEFORE_THE_SESSION =
      """
      async function handler(req, res) {
        const userInput = req.headers["x-forwarded-for"] || "";
        const data = String(userInput);
        if (!/^[a-zA-Z0-9 _.\\-]+$/.test(data)) { res.status(400).json({ error: "invalid" }); return; }
        req.session.data = String(data);
        res.json({ done: true });
      }
      """;

  /** The same rendering, copied into the session. */
  private static final String JS_GUARDED_RENDERED_COPY_INTO_THE_SESSION =
      """
      async function handler(req, res) {
        const userInput = req.headers["x-forwarded-for"] || "";
        const data = String(userInput);
        if (!/^[a-zA-Z0-9 _.\\-]+$/.test(data)) { res.status(400).json({ error: "invalid" }); return; }
        Object.assign(req.session, { data: String(data), expiresAt: Date.now() + 900000 });
        res.json({ done: true });
      }
      """;

  /**
   * A value parsed into a NUMBER, written into the session.
   *
   * <p>A number carries no payload. What the session holds is a number -- the client's text was
   * read, reduced to digits, and discarded -- so there is nothing in the session that a reader
   * could be attacked by. The value is still the attacker's number, so a sink that asks about
   * numbers still sees it; this family asks about text, and a number is not text.
   */
  private static final String JS_PARSED_NUMBER_INTO_THE_SESSION =
      """
      async function handler(req, res) {
        const userInput = req.headers["x-forwarded-for"] || "";
        const parsed = parseFloat(String(userInput));
        req.session.data = String(parsed);
        res.json({ done: true });
      }
      """;

  /**
   * A value written into a FROZEN object, read out of it, and written into the session.
   *
   * <p>{@code Object.freeze(o)} returns {@code o}, so the frozen object and the object the program
   * wrote into are the SAME object. The value crosses into the session exactly as it does when it
   * is written straight into it -- freezing the object does not make the value inside it safe.
   */
  private static final String JS_FROZEN_OBJECT_INTO_THE_SESSION =
      """
      async function handler(req, res) {
        const userInput = req.headers["x-forwarded-for"] || "";
        const formData = Object.freeze({ payload: userInput });
        const data = formData.payload;
        req.session.data = String(data);
        res.json({ done: true });
      }
      """;

  /**
   * The same shape, with nothing of the client's in the frozen object.
   *
   * <p>The control. The frozen object carries a value the program made up, so nothing crosses the
   * boundary -- the alias between the frozen object and its argument must not turn every member of
   * every object into a crossing.
   */
  private static final String JS_FROZEN_OBJECT_WITHOUT_CLIENT_INPUT =
      """
      async function handler(req, res) {
        const formData = Object.freeze({ payload: "server decided" });
        const data = formData.payload;
        req.session.data = String(data);
        res.json({ done: true });
      }
      """;

  /** The TypeScript shape of the same write. */
  private static final String TS_WRITTEN_INTO_THE_SESSION =
      """
      export const handler = async (req: any, res: any): Promise<void> => {
        const userInput = req.headers["x-forwarded-for"] || "";
        req.session.data = String(userInput);
        res.json({ done: true });
      };
      """;

  @Test
  @DisplayName("a value written into the session crosses the boundary")
  void aValueWrittenIntoTheSessionCrossesTheBoundary(@TempDir Path directory) throws IOException {
    assumeTrue(scriptAvailable(), "the script front end needs Node and the typescript package");

    Path file = directory.resolve("app.js");
    Files.writeString(file, JS_WRITTEN_INTO_THE_SESSION);

    List<Finding> findings =
        scan(
            SourceLanguage.JAVASCRIPT,
            JS_WRITTEN_INTO_THE_SESSION,
            file,
            new TrustBoundaryViolationChecker());

    assertThat(findings)
        .as("the session is a trusted store and nothing checked the value on the way")
        .isNotEmpty();
  }

  @Test
  @DisplayName("a value the program validated before the session does not cross it")
  void aValueTheProgramValidatedBeforeTheSessionDoesNotCrossIt(@TempDir Path directory)
      throws IOException {
    assumeTrue(scriptAvailable(), "the script front end needs Node and the typescript package");

    Path file = directory.resolve("app.js");
    Files.writeString(file, JS_GUARDED_BEFORE_THE_SESSION);

    List<Finding> findings =
        scan(
            SourceLanguage.JAVASCRIPT,
            JS_GUARDED_BEFORE_THE_SESSION,
            file,
            new TrustBoundaryViolationChecker());

    assertThat(findings).as("the allowlist is the validation the crossing was missing").isEmpty();
  }

  @Test
  @DisplayName("a value copied into the session crosses the boundary")
  void aValueCopiedIntoTheSessionCrossesTheBoundary(@TempDir Path directory) throws IOException {
    assumeTrue(scriptAvailable(), "the script front end needs Node and the typescript package");

    Path file = directory.resolve("app.js");
    Files.writeString(file, JS_COPIED_INTO_THE_SESSION);

    List<Finding> findings =
        scan(
            SourceLanguage.JAVASCRIPT,
            JS_COPIED_INTO_THE_SESSION,
            file,
            new TrustBoundaryViolationChecker());

    assertThat(findings).as("a copy puts the value into the session just as much").isNotEmpty();
  }

  @Test
  @DisplayName("a validated value copied into the session does not cross it")
  void aValidatedValueCopiedIntoTheSessionDoesNotCrossIt(@TempDir Path directory)
      throws IOException {
    assumeTrue(scriptAvailable(), "the script front end needs Node and the typescript package");

    Path file = directory.resolve("app.js");
    Files.writeString(file, JS_GUARDED_COPY_INTO_THE_SESSION);

    List<Finding> findings =
        scan(
            SourceLanguage.JAVASCRIPT,
            JS_GUARDED_COPY_INTO_THE_SESSION,
            file,
            new TrustBoundaryViolationChecker());

    assertThat(findings).as("the allowlist is the validation the crossing was missing").isEmpty();
  }

  @Test
  @DisplayName("a value written into a plain object crosses no boundary")
  void aValueWrittenIntoAPlainObjectCrossesNoBoundary(@TempDir Path directory) throws IOException {
    assumeTrue(scriptAvailable(), "the script front end needs Node and the typescript package");

    Path file = directory.resolve("app.js");
    Files.writeString(file, JS_WRITTEN_INTO_A_PLAIN_OBJECT);

    List<Finding> findings =
        scan(
            SourceLanguage.JAVASCRIPT,
            JS_WRITTEN_INTO_A_PLAIN_OBJECT,
            file,
            new TrustBoundaryViolationChecker());

    assertThat(findings).as("a plain object is not a trusted store").isEmpty();
  }

  @Test
  @DisplayName("the TypeScript shape crosses the boundary too")
  void theTypeScriptShapeCrossesTheBoundaryToo(@TempDir Path directory) throws IOException {
    assumeTrue(scriptAvailable(), "the script front end needs Node and the typescript package");

    Path file = directory.resolve("app.ts");
    Files.writeString(file, TS_WRITTEN_INTO_THE_SESSION);

    List<Finding> findings =
        scan(
            SourceLanguage.TYPESCRIPT,
            TS_WRITTEN_INTO_THE_SESSION,
            file,
            new TrustBoundaryViolationChecker());

    assertThat(findings).as("the TypeScript session is a trusted store as well").isNotEmpty();
  }

  @Test
  @DisplayName("a validated value that is rendered as text still does not cross")
  void aValidatedValueThatIsRenderedAsTextStillDoesNotCross(@TempDir Path directory)
      throws IOException {
    assumeTrue(scriptAvailable(), "the script front end needs Node and the typescript package");

    Path file = directory.resolve("app.js");
    Files.writeString(file, JS_GUARDED_RENDERED_BEFORE_THE_SESSION);

    List<Finding> findings =
        scan(
            SourceLanguage.JAVASCRIPT,
            JS_GUARDED_RENDERED_BEFORE_THE_SESSION,
            file,
            new TrustBoundaryViolationChecker());

    assertThat(findings)
        .as("rendering the value does not add characters, so the bound travels with it")
        .isEmpty();
  }

  @Test
  @DisplayName("a validated value that is rendered and then copied still does not cross")
  void aValidatedValueThatIsRenderedAndThenCopiedStillDoesNotCross(@TempDir Path directory)
      throws IOException {
    assumeTrue(scriptAvailable(), "the script front end needs Node and the typescript package");

    Path file = directory.resolve("app.js");
    Files.writeString(file, JS_GUARDED_RENDERED_COPY_INTO_THE_SESSION);

    List<Finding> findings =
        scan(
            SourceLanguage.JAVASCRIPT,
            JS_GUARDED_RENDERED_COPY_INTO_THE_SESSION,
            file,
            new TrustBoundaryViolationChecker());

    assertThat(findings)
        .as("the copy carries the value, and the value carries the bound the program established")
        .isEmpty();
  }

  @Test
  @DisplayName("a value parsed into a number crosses no boundary")
  void aValueParsedIntoANumberCrossesNoBoundary(@TempDir Path directory) throws IOException {
    assumeTrue(scriptAvailable(), "the script front end needs Node and the typescript package");

    Path file = directory.resolve("app.js");
    Files.writeString(file, JS_PARSED_NUMBER_INTO_THE_SESSION);

    List<Finding> findings =
        scan(
            SourceLanguage.JAVASCRIPT,
            JS_PARSED_NUMBER_INTO_THE_SESSION,
            file,
            new TrustBoundaryViolationChecker());

    assertThat(findings)
        .as("a number carries no payload: the text it was read from was reduced to digits")
        .isEmpty();
  }

  @Test
  @DisplayName("a value inside a frozen object crosses the boundary too")
  void aValueInsideAFrozenObjectCrossesTheBoundaryToo(@TempDir Path directory) throws IOException {
    assumeTrue(scriptAvailable(), "the script front end needs Node and the typescript package");

    Path file = directory.resolve("app.js");
    Files.writeString(file, JS_FROZEN_OBJECT_INTO_THE_SESSION);

    List<Finding> findings =
        scan(
            SourceLanguage.JAVASCRIPT,
            JS_FROZEN_OBJECT_INTO_THE_SESSION,
            file,
            new TrustBoundaryViolationChecker());

    assertThat(findings)
        .as("freeze hands the object back, so the value inside it is the client's value")
        .isNotEmpty();
  }

  @Test
  @DisplayName("a frozen object that holds nothing of the client's crosses no boundary")
  void aFrozenObjectThatHoldsNothingOfTheClientsCrossesNoBoundary(@TempDir Path directory)
      throws IOException {
    assumeTrue(scriptAvailable(), "the script front end needs Node and the typescript package");

    Path file = directory.resolve("app.js");
    Files.writeString(file, JS_FROZEN_OBJECT_WITHOUT_CLIENT_INPUT);

    List<Finding> findings =
        scan(
            SourceLanguage.JAVASCRIPT,
            JS_FROZEN_OBJECT_WITHOUT_CLIENT_INPUT,
            file,
            new TrustBoundaryViolationChecker());

    assertThat(findings)
        .as("the value in the frozen object is the program's own, so nothing crossed")
        .isEmpty();
  }

  /**
   * Run the source through the front end, then through the engine.
   *
   * @param language the language the source is written in
   * @param source the source text
   * @param file the file the source came from
   * @param checker the checker that watches the rule
   * @return the findings the engine reported for that rule
   */
  private static List<Finding> scan(
      SourceLanguage language, String source, Path file, DfaChecker checker) {
    TacFrontend frontend = new TsTacFrontend(language);
    TacFrontend.ParseResult result = frontend.parse(source, file, null);
    assertThat(result.problems()).as("the source must lower without a problem").isEmpty();

    TacProgram program = new TacProgram(file, "app");
    for (TacFunction function : result.functions()) {
      program.addFunction(function);
    }
    EngineConfig config = ConfigLoader.loadFromClasspath();
    FindingReporter reporter =
        new DfaEngine(config, List.of(checker), "global", null)
            .runWithGlobalStore(List.of(program), 0);
    List<Finding> findings = new ArrayList<>();
    for (Finding finding : reporter.all()) {
      if (RULE.equals(finding.ruleId())) {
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
  private static boolean scriptAvailable() {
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
