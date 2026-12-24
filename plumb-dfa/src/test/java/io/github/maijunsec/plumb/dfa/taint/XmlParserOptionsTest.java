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

import io.github.maijunsec.plumb.dfa.checkers.taint.TaintedXmlParserChecker;
import io.github.maijunsec.plumb.dfa.config.ConfigLoader;
import io.github.maijunsec.plumb.dfa.engine.DfaChecker;
import io.github.maijunsec.plumb.dfa.engine.DfaEngine;
import io.github.maijunsec.plumb.dfa.engine.FindingReporter;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.tac.frontend.TacFrontend;
import io.github.maijunsec.plumb.tac.frontend.ts.TsTacFrontend;
import io.github.maijunsec.plumb.tac.ir.SourceLanguage;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacProgram;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * An XML parser that is told not to expand entities cannot be made to read a file.
 *
 * <h2>Why this is pinned</h2>
 *
 * <p>An XXE needs the parser to RESOLVE the entity the document declares: the entity names a
 * resource, the parser fetches it, and the text that comes back lands in the document. The XML
 * libraries say whether the entity references are substituted, and a program that turns that
 * substitution off has closed the door:
 *
 * <pre>
 *   parseXmlString(data, { noent: false, dtdload: false, nonet: true });
 * </pre>
 *
 * <p>The options are the program's own words about what the parser will resolve, and the engine
 * reads them off the call.
 *
 * <h2>Why the direction of the switch is pinned too</h2>
 *
 * <p>{@code noent: false} keeps the entities as text; {@code noent: true} asks for exactly the
 * substitution the attack needs. A test that only checked the first case would pass for a parser
 * that ignores the value entirely.
 */
@DisplayName("Taint: an XML parser that does not expand entities is not an XXE")
class XmlParserOptionsTest {

  /** The rule that asks whether an untrusted document reached an XML parser. */
  private static final String XXE_RULE = "dfa-taint-xxe";

  /** The parser that is told to keep the entities as text. */
  private static final String TS_SAFE =
      """
      import { Request, Response } from "express";
      import { parseXmlString } from "libxmljs2";

      export const handler = (req: Request, res: Response): void => {
        const data = String(req.query.xml);
        parseXmlString(data, { noent: false, dtdload: false, nonet: true });
        res.json({ done: true });
      };
      """;

  /** The same program without the options. */
  private static final String TS_UNSAFE =
      """
      import { Request, Response } from "express";
      import { parseXmlString } from "libxmljs2";

      export const handler = (req: Request, res: Response): void => {
        const data = String(req.query.xml);
        parseXmlString(data);
        res.json({ done: true });
      };
      """;

  /**
   * The same program with the switch the other way round.
   *
   * <p>The value is what says which way the switch points, so the direction has to be pinned.
   */
  private static final String TS_EXPANDING =
      """
      import { Request, Response } from "express";
      import { parseXmlString } from "libxmljs2";

      export const handler = (req: Request, res: Response): void => {
        const data = String(req.query.xml);
        parseXmlString(data, { noent: true, dtdload: true, nonet: false });
        res.json({ done: true });
      };
      """;

  @Test
  @DisplayName("a parser that does not expand entities does not report the document")
  void aParserThatDoesNotExpandEntitiesDoesNotReportTheDocument(@TempDir Path directory)
      throws Exception {
    assumeTrue(sidecarAvailable(), "the script front end needs the side car and its runtime");

    List<Finding> findings = scanTypeScript(TS_SAFE, directory);

    assertThat(findings).as("the entity the document declares stays text").isEmpty();
  }

  @Test
  @DisplayName("the same program without the options still reaches the parser")
  void theSameProgramWithoutTheOptionsStillReachesTheParser(@TempDir Path directory)
      throws Exception {
    assumeTrue(sidecarAvailable(), "the script front end needs the side car and its runtime");

    List<Finding> findings = scanTypeScript(TS_UNSAFE, directory);

    assertThat(findings)
        .as("the source and the sink work; the options are the only difference")
        .isNotEmpty();
  }

  @Test
  @DisplayName("a parser that expands entities still reports the document")
  void aParserThatExpandsEntitiesStillReportsTheDocument(@TempDir Path directory) throws Exception {
    assumeTrue(sidecarAvailable(), "the script front end needs the side car and its runtime");

    List<Finding> findings = scanTypeScript(TS_EXPANDING, directory);

    assertThat(findings)
        .as("the switch points the other way, so the parser resolves the entity")
        .isNotEmpty();
  }

  /**
   * Run a TypeScript source through the front end, then through the engine.
   *
   * @param source the source text
   * @param directory the directory the file goes in
   * @return the findings of the XXE rule
   */
  private static List<Finding> scanTypeScript(String source, Path directory) throws Exception {
    Path file = directory.resolve("app.ts");
    Files.writeString(file, source);

    TacFrontend.ParseResult result =
        new TsTacFrontend(SourceLanguage.TYPESCRIPT).parse(source, file, null);
    assertThat(result.problems()).as("the source must lower without a problem").isEmpty();

    TacProgram program = new TacProgram(file, "app");
    for (TacFunction function : result.functions()) {
      program.addFunction(function);
    }

    List<DfaChecker> checkers = List.of(new TaintedXmlParserChecker());
    FindingReporter reporter =
        new DfaEngine(ConfigLoader.loadFromClasspath(), checkers, "global", null)
            .runWithGlobalStore(List.of(program), 1);

    List<Finding> findings = new ArrayList<>();
    for (Finding finding : reporter.all()) {
      if (XXE_RULE.equals(finding.ruleId())) {
        findings.add(finding);
      }
    }
    return findings;
  }

  /**
   * Whether the script front end can run here.
   *
   * <p>The side car needs a runtime; without one the first request would fail and the witness would
   * pass for the wrong reason.
   */
  private static boolean sidecarAvailable() {
    return io.github.maijunsec.plumb.tac.frontend.ts.TsSidecarClient.locateNode() != null
        && io.github.maijunsec.plumb.tac.frontend.ts.TsSidecarClient.locateScript(null) != null;
  }
}
