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
package io.github.maijunsec.plumb.tac.frontend.php;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.github.maijunsec.plumb.tac.frontend.TacFrontend;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The PHP frontend: a file that does not parse is still a file.
 *
 * <h2>Why this is worth pinning</h2>
 *
 * <p>A file the parser could not read produced no functions at all, so every sink in it disappeared
 * from the scan and the scan still reported success. The file that showed it was about 900 KB, and
 * the message said it was not valid PHP: a parse error on one line of a file that is perfectly
 * valid.
 *
 * <p><b>Why the size was not the cause.</b> The parser reads the same file perfectly well on its
 * own. What the frontend did BEFORE the parser read it was rewrite a few forms the parser cannot
 * read -- {@code "$_GET['x']"} -- and the rewrite was made by a scanner that did not know what a
 * COMMENT is. So an apostrophe in a comment -- {@code // the user's rights} -- was read as the
 * opening of a string, every quote after it was read at the wrong place, and a piece of CODE was
 * taken for a string body and rewritten. The file that reached the parser was no longer the file
 * the author wrote, and the parser was right to refuse it.
 *
 * <p>So the size is where the symptom showed up, and the comment is where the cause was.
 *
 * <h2>Why a partial file is still worth having</h2>
 *
 * <p>Not every file is broken by its own author. A file with a syntax error in it is still a file
 * with most of its functions in it, and a file whose findings are a lower bound is worth far more
 * to a reader than a file that was dropped: the lower bound is an answer, and no answer is not. So
 * the parser is asked to recover, and what it could not read is reported.
 *
 * <h2>Why it drives the real sidecar</h2>
 *
 * <p>The parse happens in the sidecar, and so does the rewrite that used to break the file. A
 * stand-in would only prove that the Java side reads the wire.
 */
@DisplayName("PHP: a file that does not parse is still a file")
class PhpLargeFileParseTest {

  /**
   * A file whose comment carries an apostrophe, and whose code carries a regex with a quote in it.
   *
   * <p>This is the shape the 900 KB file had. The comment is the cause and the regex is the
   * innocent code the rewrite used to land on.
   */
  private static final String APOSTROPHE_IN_A_COMMENT =
      """
      <?php
      namespace App\\Support;

      class Bag {
          public function get(string $key): string { return $key; }
      }

      class Reader {
          public function read(array $attribs): void {
              // the user's rights
              if (!preg_match('/[;\\"\\s]{1}fill[\\s]*:[\\s]*([^;\\"]*)/si', $attribs['style'], $attrval)) {
                  $attribs['fill'] = 'none';
              }
              $bag = new Bag();
              $bag->get($attribs['style']);
          }
      }
      """;

  /** A file that does not parse: the parenthesis of the condition is missing. */
  private static final String BROKEN =
      """
      <?php
      namespace App\\Support;

      class Bag {
          public function get(string $key): string { return $key; }
      }

      class Reader {
          public function first(array $rows): void { $bag = new Bag(); }
          public function second(array $rows): void { if ($rows { $bag = new Bag(); } }
          public function third(array $rows): void { $bag = new Bag(); }
      }
      """;

  @Test
  @DisplayName("a comment with an apostrophe does not cost the file its analysis")
  void aCommentWithAnApostropheDoesNotCostTheFileItsAnalysis(@TempDir Path directory)
      throws IOException {
    TacFrontend.ParseResult result = translate(APOSTROPHE_IN_A_COMMENT, directory);

    assertThat(result.problems())
        .as("the file is valid PHP, and the frontend must say so")
        .isEmpty();
    assertThat(namesOf(result))
        .as(
            "the apostrophe in the comment is not a quote, so the code after it is still code --"
                + " and the file is analysed whole")
        .contains("read");
  }

  @Test
  @DisplayName("a nine-hundred-kilobyte file is analysed whole")
  void aNineHundredKilobyteFileIsAnalysedWhole(@TempDir Path directory) throws IOException {
    String source = largeSource();
    assertThat(source.length())
        .as("the file the defect was measured on was about 900 KB")
        .isGreaterThan(900_000);

    TacFrontend.ParseResult result = translate(source, directory);

    assertThat(result.problems())
        .as("the file is valid PHP, and the frontend must say so")
        .isEmpty();
    assertThat(namesOf(result).size())
        .as("every class of the file is analysed, not just the first one")
        .isGreaterThan(500);
  }

  @Test
  @DisplayName("a file that does not parse is still analysed, and the loss is reported")
  void aFileThatDoesNotParseIsStillAnalysed(@TempDir Path directory) throws IOException {
    TacFrontend.ParseResult result = translate(BROKEN, directory);

    assertThat(namesOf(result))
        .as(
            "a file that is half valid is a file whose findings are a lower bound, which is worth"
                + " far more to a reader than a file that was dropped")
        .contains("first", "third");
    assertThat(result.problems())
        .as("what was lost is reported, never swallowed")
        .anyMatch(problem -> problem.contains("the file did not parse"));
    assertThat(result.programDrops())
        .as("the loss has a machine-readable receipt, so the engine can see it too")
        .isNotEmpty();
  }

  // ---- the harness ---------------------------------------------------------------------------

  /**
   * A PHP file of about 900 KB, of the shape the defect was measured on.
   *
   * @return the source
   */
  private static String largeSource() {
    StringBuilder out = new StringBuilder(960_000);
    out.append("<?php\nnamespace Big;\n\n");
    int index = 0;
    while (out.length() < 900_000) {
      index += 1;
      out.append("/**\n");
      out.append(" * The user's rights, entry ").append(index).append(".\n");
      out.append(" *\n");
      for (int line = 0; line < 20; line += 1) {
        out.append(" * A line of the entry's own description, repeated so that the file has the\n");
        out.append(" * size the defect was measured on.\n");
      }
      out.append(" */\n");
      out.append("class C").append(index).append(" {\n");
      out.append("    public function m").append(index).append("(array $rows): void {\n");
      out.append("        $bag = new Bag").append(index).append("();\n");
      out.append("        $bag->get($rows['k']);\n");
      out.append(
          "        if (!preg_match('/[;\\\"\\s]{1}fill[\\s]*:[\\s]*([^;\\\"]*)/si', $rows['style'],"
              + " $m)) {\n");
      out.append("            $rows['fill'] = 'none';\n");
      out.append("        }\n");
      out.append("    }\n");
      out.append("}\n\n");
    }
    return out.toString();
  }

  /**
   * Parse one file through the real sidecar.
   *
   * @param source the PHP source
   * @param directory where the file is written
   * @return the parsed functions
   * @throws IOException when the file could not be written
   */
  private static TacFrontend.ParseResult translate(String source, Path directory)
      throws IOException {
    Files.writeString(directory.resolve("composer.json"), "{\"name\": \"app/app\"}\n");
    Path file = directory.resolve("app.php");
    Files.writeString(file, source);

    try (PhpTacFrontend frontend = new PhpTacFrontend()) {
      assumeTrue(
          sidecarAvailable(),
          "the PHP front end needs Node and the sidecar's own parser dependency: run npm ci in"
              + " plumb-frontend/php-sidecar");

      return frontend.parse(source, file, null);
    }
  }

  /**
   * The names of the functions a translation holds.
   *
   * @param result the parsed functions
   * @return the names
   */
  private static List<String> namesOf(TacFrontend.ParseResult result) {
    List<String> names = new ArrayList<>();
    for (TacFunction function : result.functions()) {
      names.add(function.name());
    }
    return names;
  }

  /**
   * Whether the sidecar can run here.
   *
   * <p>Three things have to be there: Node, the sidecar's script, and the parser the script
   * imports. The third is the one that is easy to miss, and its absence would make the sidecar die
   * on its first request -- which would look like a broken product rather than a missing
   * dependency.
   */
  private static boolean sidecarAvailable() {
    if (PhpSidecarClient.locateNode() == null) {
      return false;
    }
    Path script = PhpSidecarClient.locateScript(null);
    if (script == null) {
      return false;
    }
    Path project = script.getParent();
    if (project == null) {
      return false;
    }
    Path root = project.getParent();
    return root != null && Files.isDirectory(root.resolve("node_modules").resolve("php-parser"));
  }
}
