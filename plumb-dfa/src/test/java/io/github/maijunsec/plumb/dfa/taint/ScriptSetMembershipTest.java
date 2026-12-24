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
 * The set allow-list, in the script languages.
 *
 * <h2>Why this is pinned</h2>
 *
 * <p>A program that asks a SET whether it holds a value, and rejects the value when it does not,
 * has said something exact: the value is one of the program's own words, so the caller does not
 * choose it. The idiom is the corpus's safe variant of the path traversal:
 *
 * <pre>
 *   const allowedFiles = new Set(["config.json", "index.html", "readme.md"]);
 *   if (!allowedFiles.has(data)) { res.status(403).json({error:"forbidden"}); return; }
 *   const checkedPath = "/var/app/data/" + data;
 *   fs.writeFileSync(checkedPath, "data");
 * </pre>
 *
 * <p>The value cannot name a file outside the directory: it is one of three names the program wrote
 * down, and none of them holds a separator.
 *
 * <h2>Why the SET has to be the one the program built</h2>
 *
 * <p>The bound is the set's ELEMENTS, so a set of values the program computed at run time says
 * nothing about the caller and the engine claims no bound for it. The set has to be one the program
 * wrote down as constants.
 *
 * <h2>Why the polarity matters</h2>
 *
 * <p>The check is written as a negation, and the negation is its own instruction. Read without the
 * negation, the engine would say "the value is one of the program's own words" on the path the
 * program REJECTS it -- which is the opposite of what the program said, and it would drop exactly
 * the findings the check was written to keep.
 *
 * <h2>Why the controls matter</h2>
 *
 * <p>Each guarded program has an unguarded twin, so the source and the sink are known to work and
 * the check is the only difference. The third program checks and carries on, and it must keep its
 * finding: the value that reaches the sink may be the one the check rejected.
 */
@DisplayName("Taint: the set allow-list in the script languages")
class ScriptSetMembershipTest {

  private static final String PATH_TRAVERSAL = "dfa-taint-path-traversal";

  /** The program that asks a set whether it holds the value. */
  private static final String JS_GUARDED =
      """
      const fs = require("fs");

      async function handler(req, res) {
        const userInput = req.headers.origin || "";
        const data = String(userInput).trim();
        const allowedFiles = new Set(["config.json", "index.html", "readme.md"]);
        if (!allowedFiles.has(data)) { res.status(403).json({error:"forbidden"}); return; }
        const checkedPath = "/var/app/data/" + data;
        fs.writeFileSync(checkedPath, "data");
        res.json({ done: true });
      }

      module.exports = { handler };
      """;

  /** The same program without the check. */
  private static final String JS_UNGUARDED =
      """
      const fs = require("fs");

      async function handler(req, res) {
        const userInput = req.headers.origin || "";
        const data = String(userInput).trim();
        const checkedPath = "/var/app/data/" + data;
        fs.writeFileSync(checkedPath, "data");
        res.json({ done: true });
      }

      module.exports = { handler };
      """;

  /**
   * A check that logs and carries on.
   *
   * <p>The control for the shape of the check: the program does not stop, so the value that reaches
   * the sink may be the one the check rejected.
   */
  private static final String JS_GUARD_THAT_CONTINUES =
      """
      const fs = require("fs");

      async function handler(req, res) {
        const userInput = req.headers.origin || "";
        const data = String(userInput).trim();
        const allowedFiles = new Set(["config.json", "index.html", "readme.md"]);
        if (!allowedFiles.has(data)) { res.status(403).json({error:"forbidden"}); }
        const checkedPath = "/var/app/data/" + data;
        fs.writeFileSync(checkedPath, "data");
        res.json({ done: true });
      }

      module.exports = { handler };
      """;

  /**
   * A set the program did NOT write down.
   *
   * <p>The control for the bound: the set holds values the program computed, so it says nothing
   * about the caller and the engine claims no bound for it.
   */
  private static final String JS_SET_OF_COMPUTED_VALUES =
      """
      const fs = require("fs");

      async function handler(req, res) {
        const userInput = req.headers.origin || "";
        const data = String(userInput).trim();
        const allowedFiles = new Set([data + ".json", "index.html", "readme.md"]);
        if (!allowedFiles.has(data)) { res.status(403).json({error:"forbidden"}); return; }
        const checkedPath = "/var/app/data/" + data;
        fs.writeFileSync(checkedPath, "data");
        res.json({ done: true });
      }

      module.exports = { handler };
      """;

  /** The same program in TypeScript. */
  private static final String TS_GUARDED =
      """
      import { Request, Response } from "express";
      import * as fs from "fs";

      export const handler = (req: Request, res: Response): void => {
        const userInput = String(req.query.name);
        const data = userInput.trim();
        const allowedFiles = new Set(["config.json", "index.html", "readme.md"]);
        if (!allowedFiles.has(data)) { res.status(403).json({error:"forbidden"}); return; }
        const checkedPath = "/var/app/data/" + data;
        fs.writeFileSync(checkedPath, "data");
        res.json({ done: true });
      };
      """;

  /** The same program without the check. */
  private static final String TS_UNGUARDED =
      """
      import { Request, Response } from "express";
      import * as fs from "fs";

      export const handler = (req: Request, res: Response): void => {
        const userInput = String(req.query.name);
        const data = userInput.trim();
        const checkedPath = "/var/app/data/" + data;
        fs.writeFileSync(checkedPath, "data");
        res.json({ done: true });
      };
      """;

  /** A value the set holds is one of the program's own words. */
  @Test
  @DisplayName("a set allow-list suppresses the path traversal finding in JavaScript")
  void aSetAllowlistSuppressesThePathTraversalFindingInJavaScript(@TempDir Path directory)
      throws IOException {
    assumeTrue(tsAvailable(), "the TypeScript front end needs Node and its compiler dependency");

    Path file = directory.resolve("app.js");
    Files.writeString(file, JS_GUARDED);

    List<Finding> findings = scan(JS_GUARDED, file, SourceLanguage.JAVASCRIPT);

    assertThat(findings).as("the value is one of the program's own file names").isEmpty();
  }

  /** The same proof, without the check: the value names a file the caller chose. */
  @Test
  @DisplayName("the path traversal is found in JavaScript when nothing asked the set")
  void thePathTraversalIsFoundInJavaScriptWhenNothingAskedTheSet(@TempDir Path directory)
      throws IOException {
    assumeTrue(tsAvailable(), "the TypeScript front end needs Node and its compiler dependency");

    Path file = directory.resolve("app.js");
    Files.writeString(file, JS_UNGUARDED);

    List<Finding> findings = scan(JS_UNGUARDED, file, SourceLanguage.JAVASCRIPT);

    assertThat(findings)
        .as("the source and the sink work; the check is the only difference")
        .isNotEmpty();
  }

  /**
   * A check that carries on proves nothing.
   *
   * <p>The value that reaches the sink may be the one the check rejected.
   */
  @Test
  @DisplayName("a set check that carries on proves nothing")
  void aSetCheckThatCarriesOnProvesNothing(@TempDir Path directory) throws IOException {
    assumeTrue(tsAvailable(), "the TypeScript front end needs Node and its compiler dependency");

    Path file = directory.resolve("app.js");
    Files.writeString(file, JS_GUARD_THAT_CONTINUES);

    List<Finding> findings = scan(JS_GUARD_THAT_CONTINUES, file, SourceLanguage.JAVASCRIPT);

    assertThat(findings)
        .as("the check did not stop the program, so the value may be the rejected one")
        .isNotEmpty();
  }

  /**
   * A set of computed values says nothing about the caller.
   *
   * <p>The bound is the set's elements, so a set the program computed at run time gives the engine
   * nothing to bound the value with.
   */
  @Test
  @DisplayName("a set the program computed proves nothing")
  void aSetTheProgramComputedProvesNothing(@TempDir Path directory) throws IOException {
    assumeTrue(tsAvailable(), "the TypeScript front end needs Node and its compiler dependency");

    Path file = directory.resolve("app.js");
    Files.writeString(file, JS_SET_OF_COMPUTED_VALUES);

    List<Finding> findings = scan(JS_SET_OF_COMPUTED_VALUES, file, SourceLanguage.JAVASCRIPT);

    assertThat(findings)
        .as("the set holds a value the caller chose, so the set says nothing about it")
        .isNotEmpty();
  }

  /** The same proof, in TypeScript. */
  @Test
  @DisplayName("a set allow-list suppresses the path traversal finding in TypeScript")
  void aSetAllowlistSuppressesThePathTraversalFindingInTypeScript(@TempDir Path directory)
      throws IOException {
    assumeTrue(tsAvailable(), "the TypeScript front end needs Node and its compiler dependency");

    Path file = directory.resolve("app.ts");
    Files.writeString(file, TS_GUARDED);

    List<Finding> findings = scan(TS_GUARDED, file, SourceLanguage.TYPESCRIPT);

    assertThat(findings).as("the value is one of the program's own file names").isEmpty();
  }

  /** The same program without the check. */
  @Test
  @DisplayName("the path traversal is found in TypeScript when nothing asked the set")
  void thePathTraversalIsFoundInTypeScriptWhenNothingAskedTheSet(@TempDir Path directory)
      throws IOException {
    assumeTrue(tsAvailable(), "the TypeScript front end needs Node and its compiler dependency");

    Path file = directory.resolve("app.ts");
    Files.writeString(file, TS_UNGUARDED);

    List<Finding> findings = scan(TS_UNGUARDED, file, SourceLanguage.TYPESCRIPT);

    assertThat(findings)
        .as("the source and the sink work; the check is the only difference")
        .isNotEmpty();
  }

  /**
   * Run the source through the front end, then through the engine.
   *
   * @param source the source text
   * @param file the file the source came from
   * @param language the language the source is written in
   * @return the findings the path-traversal rule reported
   */
  private static List<Finding> scan(String source, Path file, SourceLanguage language) {
    TacFrontend frontend = new TsTacFrontend(language);
    TacFrontend.ParseResult result = frontend.parse(source, file, null);
    assertThat(result.problems()).as("the source must lower without a problem").isEmpty();

    TacProgram program = new TacProgram(file, "app");
    for (TacFunction function : result.functions()) {
      program.addFunction(function);
    }
    EngineConfig config = ConfigLoader.loadFromClasspath();
    DfaChecker checker = new PathTraversalChecker();
    FindingReporter reporter =
        new DfaEngine(config, List.of(checker), "global", null)
            .runWithGlobalStore(List.of(program), 0);
    List<Finding> findings = new ArrayList<>();
    for (Finding finding : reporter.all()) {
      if (PATH_TRAVERSAL.equals(finding.ruleId())) {
        findings.add(finding);
      }
    }
    return findings;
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
