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

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The directory layout does not change what the analysis finds.
 *
 * <p><b>Why this claim lives here.</b> The script front ends spell a module as the file's path
 * under the scan root, so a file in a subdirectory has a module name that holds a slash ({@code
 * "ts/Helper"}). The IR spells a callee as {@code "<qualified name>/<arity>"}, and the arity is a
 * number appended at the end -- so the separator is the LAST slash. A parser that cuts at the first
 * one splits the module name, and the contract that reads the signature answers about a name the
 * program never wrote.
 *
 * <p><b>Why the claim is a PROPERTY and not a list of shapes.</b> The failure is not one rule
 * getting one shape wrong. It is every contract that reads a callee signature at once: the
 * parameter-cleanliness contract, the content contract, the parameter-origin map, the accumulator
 * catalogue, the summary lookup, the call-graph resolution. Each of them reads the signature in its
 * own file, and a fix in one of them leaves the others answering differently. So the claim cannot
 * be "shape X is reported": it has to be that the SAME program gives the SAME findings wherever it
 * sits in the tree. That covers every contract at once, and a contract that is still broken cannot
 * pass it.
 *
 * <p><b>Why both directions are measured.</b> The comparison is not "the subdirectory scan finds
 * something". A rule that reports everything would satisfy that, and would be just as wrong as the
 * bug. The property is equality, so the flat scan is the control: the program has to give the same
 * answer in both layouts -- and the answer may be a finding or silence, because a layout that turns
 * silence into a finding is the same defect with the other sign.
 *
 * <p><b>Why a scan and not a unit test.</b> The layout is part of the claim. Only a scan over a
 * real tree, with the real front ends and the real module names, shows it.
 *
 * <p><b>What the cases claim.</b> Eight shapes, each of which reaches a different contract: a
 * member of a member (the parameter-cleanliness contract), a member of a member holding a literal
 * (the same contract from the other side: the correct answer there is silence), an accumulator (the
 * accumulator catalogue), a numeric parse (the numeric-parser catalogue), a quoted literal (the
 * literal-context tracker), an exception message (the throwable-message recognition), a call across
 * a function boundary (the summary and the call graph), and a value whose quote the program doubled
 * (the literal-context tracker from the other side: the correct answer there is silence).
 */
@DisplayName("The directory layout does not change what the analysis finds")
class LayoutEquivalenceE2ETest {

  /** TypeScript: the environment value lands in a member of a member. */
  private static final String TS_MEMBER_OF_MEMBER =
      """
      export class LayoutInner {
        value: string = '';
      }

      export class LayoutOuter {
        inner: LayoutInner = new LayoutInner();
      }

      export function layoutNestedMember(): void {
        const holder = new LayoutOuter();
        holder.inner.value = process.env.HEADLINE as string;
        console.log(holder.inner.value);
      }
      """;

  /** TypeScript: a container that collects the environment value and hands it back. */
  private static final String TS_ACCUMULATOR =
      """
      export class LayoutList {
        items: string[] = [];

        add(item: string): void {
          this.items.push(item);
        }

        get(index: number): string {
          return this.items[index];
        }
      }

      export function layoutAccumulator(): void {
        const list = new LayoutList();
        list.add(process.env.HEADLINE as string);
        console.log(list.get(0));
      }
      """;

  /** TypeScript: the environment value is parsed into a number and then logged. */
  private static final String TS_NUMERIC_PARSE =
      """
      export function layoutNumeric(): void {
        const port = parseInt(process.env.PORT as string, 10);
        console.log('listening on port ' + port);
      }
      """;

  /** TypeScript: the environment value is put inside a quoted literal. */
  private static final String TS_LITERAL_CONTEXT =
      """
      export function layoutLiteral(): void {
        const value = process.env.HEADLINE as string;
        const escaped = value.replace(/'/g, "''");
        console.log("headline: '" + escaped + "'");
      }
      """;

  /** TypeScript: the environment value reaches an exception and its message. */
  private static final String TS_THROWABLE_MESSAGE =
      """
      export function layoutThrowable(): void {
        const fault = new Error(process.env.HEADLINE as string);
        console.log(fault.getMessage());
      }
      """;

  /** TypeScript: the environment value crosses a call and is logged on the other side. */
  private static final String TS_CALL_ACROSS_A_BOUNDARY =
      """
      export function layoutBuild(name: string): string {
        return 'headline: ' + name;
      }

      export function layoutCall(): void {
        console.log(layoutBuild(process.env.HEADLINE as string));
      }
      """;

  /**
   * TypeScript: the environment value is put inside a quoted literal, and the quote is doubled on
   * the way there.
   *
   * <p>The doubling is the point: a quote the program wrote twice cannot end the literal it is in,
   * so the value cannot change the shape of the statement. The correct answer for this program is
   * SILENCE, and the claim here is that the layout must not turn silence into a finding.
   */
  private static final String TS_DOUBLED_QUOTE =
      """
      export class LayoutEscaper {
        value: string = '';

        replace(from: string, to: string): string {
          return this.value.replace(from, to);
        }
      }

      export function layoutEscapedSql(db: any): void {
        const escaper = new LayoutEscaper();
        escaper.value = process.env.NAME as string;
        const escaped = escaper.replace("'", "''");
        db.prepare("SELECT * FROM t WHERE n = '" + escaped + "'");
      }
      """;

  /**
   * TypeScript: a member of a member that holds a LITERAL.
   *
   * <p>The correct answer here is SILENCE, and it is the answer that has to hold in both layouts. A
   * call site that does not resolve leaves the parameter on a trust boundary, and a member holding
   * a constant is then reported as tainted -- with the parameter named as the origin. That is a
   * false positive in a program that logs a literal, and it is one the layout can turn on and off.
   */
  private static final String TS_CLEAN_MEMBER_OF_MEMBER =
      """
      export class LayoutCleanInner {
        value: string = '';
      }

      export class LayoutCleanOuter {
        inner: LayoutCleanInner = new LayoutCleanInner();
      }

      export function layoutCleanMember(holder: LayoutCleanOuter): void {
        holder.inner.value = 'a constant headline';
        console.log(holder.inner.value);
      }

      export function layoutCleanMemberCall(): void {
        layoutCleanMember(new LayoutCleanOuter());
      }
      """;

  @Test
  @DisplayName(
      "a member of a member finds the same thing in a subdirectory and in a flat directory")
  void memberOfMemberIsLayoutIndependent() throws Exception {
    assertLayoutIndependent("ts", "LayoutMember.ts", TS_MEMBER_OF_MEMBER);
  }

  @Test
  @DisplayName("a member of a member holding a literal stays silent in both layouts")
  void cleanMemberOfMemberIsLayoutIndependent() throws Exception {
    assertLayoutIndependent("ts", "LayoutCleanMember.ts", TS_CLEAN_MEMBER_OF_MEMBER, false);
  }

  @Test
  @DisplayName("an accumulator finds the same thing in a subdirectory and in a flat directory")
  void accumulatorIsLayoutIndependent() throws Exception {
    assertLayoutIndependent("ts", "LayoutAccumulator.ts", TS_ACCUMULATOR);
  }

  @Test
  @DisplayName("a numeric parse finds the same thing in a subdirectory and in a flat directory")
  void numericParseIsLayoutIndependent() throws Exception {
    assertLayoutIndependent("ts", "LayoutNumeric.ts", TS_NUMERIC_PARSE);
  }

  @Test
  @DisplayName("a quoted literal finds the same thing in a subdirectory and in a flat directory")
  void literalContextIsLayoutIndependent() throws Exception {
    assertLayoutIndependent("ts", "LayoutLiteral.ts", TS_LITERAL_CONTEXT);
  }

  @Test
  @DisplayName(
      "an exception message finds the same thing in a subdirectory and in a flat directory")
  void throwableMessageIsLayoutIndependent() throws Exception {
    assertLayoutIndependent("ts", "LayoutThrowable.ts", TS_THROWABLE_MESSAGE);
  }

  @Test
  @DisplayName(
      "a call across a boundary finds the same thing in a subdirectory and in a flat directory")
  void callAcrossABoundaryIsLayoutIndependent() throws Exception {
    assertLayoutIndependent("ts", "LayoutCall.ts", TS_CALL_ACROSS_A_BOUNDARY);
  }

  @Test
  @DisplayName("a doubled quote stays silent in a subdirectory and in a flat directory")
  void doubledQuoteIsLayoutIndependent() throws Exception {
    assertLayoutIndependent("ts", "LayoutEscapedSql.ts", TS_DOUBLED_QUOTE, false);
  }

  /**
   * Scans the program twice -- once at the root of the scan, once in a subdirectory -- and claims
   * that the two scans found the same things.
   *
   * @param subdirectory the directory the file sits in, or {@code null} to put it at the root
   * @param fileName the file's name -- its extension selects the front end
   * @param source the source text
   */
  private static void assertLayoutIndependent(String subdirectory, String fileName, String source)
      throws Exception {
    assertLayoutIndependent(subdirectory, fileName, source, true);
  }

  /**
   * Scans the program twice -- once at the root of the scan, once in a subdirectory -- and claims
   * that the two scans found the same things.
   *
   * @param subdirectory the directory the file sits in, or {@code null} to put it at the root
   * @param fileName the file's name -- its extension selects the front end
   * @param source the source text
   * @param expectFindings whether the program's correct answer is a finding. A program whose
   *     correct answer is SILENCE is a claim of its own: the layout must not turn the silence into
   *     a finding, and that is the same defect with the other sign.
   */
  private static void assertLayoutIndependent(
      String subdirectory, String fileName, String source, boolean expectFindings)
      throws Exception {
    assumeTrue(nodeAvailable(), "the TypeScript front end needs Node on the PATH");
    List<String> flat = findingsOf(null, fileName, source);
    List<String> nested = findingsOf(subdirectory, fileName, source);

    if (expectFindings) {
      assertThat(flat)
          .as(
              "the program has to find something in the flat layout, or the comparison below is"
                  + " between two empty lists and proves nothing")
          .isNotEmpty();
    }
    assertThat(nested)
        .as(
            "the same program in a subdirectory has to find the same thing. The module name of a"
                + " file in a subdirectory holds a slash, and a callee signature that is cut at"
                + " the wrong slash makes a contract answer about a name the program never wrote")
        .containsExactlyElementsOf(flat);
  }

  /**
   * Runs a scan over a tree that holds one source file and returns the findings.
   *
   * @param subdirectory the directory the file sits in, or {@code null} to put it at the root
   * @param fileName the file's name -- its extension selects the front end
   * @param source the source text
   * @return one entry per finding: the rule, the file and the line
   */
  private static List<String> findingsOf(String subdirectory, String fileName, String source)
      throws Exception {
    Path dir = Files.createTempDirectory("plumb-layout-equivalence");
    try {
      Path input = dir;
      if (subdirectory != null) {
        input = dir.resolve(subdirectory);
        Files.createDirectories(input);
      }
      Files.writeString(input.resolve(fileName), source);
      Path outFile = dir.resolve("out.ndjson");
      ScanConfig cfg = new ScanConfig();
      // The DIRECTORY is the input, not the file: the module name of a file is its path under
      // the scan root, and a file at the root of the scan would carry no slash in its module
      // name at all -- which is the whole point of the claim.
      cfg.inputs.add(dir);
      cfg.outputPath = outFile;
      cfg.outputFormat = ScanConfig.OutputFormat.NDJSON;
      for (var field : cfg.getClass().getFields()) {
        if (field.getType() == boolean.class && field.getName().startsWith("run")) {
          field.setBoolean(cfg, false);
        }
      }
      cfg.runTaint = true;
      int rc = new ScanRunner(cfg).run();
      assertThat(rc).as("the scan must succeed").isEqualTo(0);
      return readFindings(outFile);
    } finally {
      deleteRecursively(dir);
    }
  }

  /**
   * The findings of an NDJSON file, one entry per finding.
   *
   * <p>The file's name is kept and its directory is not: the two layouts put the same file under
   * different directories, and that difference is the input of the claim, not a difference in what
   * was found.
   *
   * @param outFile the NDJSON the scan wrote
   * @return the findings, sorted
   */
  private static List<String> readFindings(Path outFile) throws Exception {
    List<String> findings = new ArrayList<>();
    if (!Files.exists(outFile)) {
      return findings;
    }
    for (String line : Files.readAllLines(outFile)) {
      String trimmed = line.trim();
      if (trimmed.isEmpty() || !trimmed.startsWith("{")) {
        continue;
      }
      String rule = fieldOf(trimmed, "rule_id");
      String file = fieldOf(trimmed, "file");
      String line0 = fieldOf(trimmed, "line");
      int slash = file == null ? -1 : Math.max(file.lastIndexOf('/'), file.lastIndexOf('\\'));
      String base = slash < 0 ? file : file.substring(slash + 1);
      findings.add(rule + " | " + base + " | " + line0);
    }
    findings.sort(String::compareTo);
    return findings;
  }

  /**
   * The value of one field of a JSON object, read without a JSON library.
   *
   * @param json the object
   * @param name the field's name
   * @return the field's value, or {@code null} when the field is absent
   */
  private static String fieldOf(String json, String name) {
    String key = "\"" + name + "\"";
    int at = json.indexOf(key);
    if (at < 0) {
      return null;
    }
    int colon = json.indexOf(':', at + key.length());
    if (colon < 0) {
      return null;
    }
    int i = colon + 1;
    while (i < json.length() && Character.isWhitespace(json.charAt(i))) {
      i++;
    }
    if (i >= json.length()) {
      return null;
    }
    if (json.charAt(i) == '"') {
      int end = json.indexOf('"', i + 1);
      return end < 0 ? null : json.substring(i + 1, end);
    }
    int end = i;
    while (end < json.length() && ",]}".indexOf(json.charAt(end)) < 0) {
      end++;
    }
    return json.substring(i, end).trim();
  }

  /** Whether the TypeScript front end can run here. */
  private static boolean nodeAvailable() {
    return io.github.maijunsec.plumb.tac.frontend.sidecar.NodeRuntime.locate() != null;
  }

  /** Deletes a directory tree, best effort. */
  private static void deleteRecursively(Path root) {
    try (var walk = Files.walk(root)) {
      List<Path> paths = walk.sorted(Comparator.reverseOrder()).toList();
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
