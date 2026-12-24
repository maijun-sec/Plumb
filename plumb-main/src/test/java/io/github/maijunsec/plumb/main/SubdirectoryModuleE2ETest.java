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
import java.util.Comparator;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * A file in a subdirectory keeps its call sites.
 *
 * <p><b>Why this claim lives here.</b> The script front ends spell a module as the file's path
 * under the scan root, so a file in a subdirectory has a module name that holds a slash ({@code
 * "ts/Helper"}). The IR spells a callee as {@code "<qualified name>/<arity>"}, and the arity is a
 * number appended at the end -- so the separator is the LAST slash. Cutting at the first one split
 * the module name, and every call site of every file in a subdirectory resolved to nothing.
 *
 * <p><b>Why the consequence is a FALSE POSITIVE and not a missing one.</b> A call site that does
 * not resolve is invisible to the contracts that depend on one. The parameter-cleanliness contract
 * ("every call site passes a value the analysis can prove clean") and the content contract both
 * answer "unknown", so the parameter stays a trust boundary -- and a member holding a constant is
 * then reported as tainted, with the parameter named as the origin.
 *
 * <p><b>Why a scan and not a unit test.</b> The layout is part of the claim: the same program in
 * the same directory behaves differently, and only a scan over a real tree shows that.
 *
 * <p><b>What the cases claim.</b> The untrusted value is reported in a subdirectory -- the fix must
 * not silence the shape to make the control pass -- and the constant stays silent in a subdirectory
 * and in a flat directory alike.
 */
@DisplayName("A file in a subdirectory keeps its call sites")
class SubdirectoryModuleE2ETest {

  /** TypeScript: the environment value lands in a member of a member, in a subdirectory. */
  private static final String TS_NESTED_MEMBER =
      """
      export class TsSubdirInner {
        value: string = '';
      }

      export class TsSubdirOuter {
        inner: TsSubdirInner = new TsSubdirInner();
      }

      export function tsSubdirNestedMember(): void {
        const holder = new TsSubdirOuter();
        holder.inner.value = process.env.HEADLINE as string;
        console.log(holder.inner.value);
      }
      """;

  /** TypeScript: the same shape with a constant -- the control. */
  private static final String TS_NESTED_MEMBER_CLEAN =
      """
      export class TsSubdirFlatInner {
        value: string = '';
      }

      export class TsSubdirFlatOuter {
        inner: TsSubdirFlatInner = new TsSubdirFlatInner();
      }

      export function tsSubdirNestedMemberClean(): void {
        const holder = new TsSubdirFlatOuter();
        holder.inner.value = 'a constant headline';
        console.log(holder.inner.value);
      }
      """;

  /**
   * TypeScript: the object arrives as a PARAMETER of the function that uses it, and the caller
   * hands it a freshly allocated one.
   */
  private static final String TS_PARAMETER_OBJECT_CLEAN =
      """
      export class TsSubdirParamInner {
        value: string = '';
      }

      export class TsSubdirParamOuter {
        inner: TsSubdirParamInner = new TsSubdirParamInner();
      }

      export function tsSubdirUseHolder(holder: TsSubdirParamOuter): void {
        holder.inner.value = 'a constant headline';
        console.log(holder.inner.value);
      }

      export function tsSubdirCallWithHolder(): void {
        tsSubdirUseHolder(new TsSubdirParamOuter());
      }
      """;

  /** TypeScript: the same shape, with the environment value instead of the constant. */
  private static final String TS_PARAMETER_OBJECT =
      """
      export class TsSubdirTaintedInner {
        value: string = '';
      }

      export class TsSubdirTaintedOuter {
        inner: TsSubdirTaintedInner = new TsSubdirTaintedInner();
      }

      export function tsSubdirUseTaintedHolder(holder: TsSubdirTaintedOuter): void {
        holder.inner.value = process.env.HEADLINE as string;
        console.log(holder.inner.value);
      }

      export function tsSubdirCallWithTaintedHolder(): void {
        tsSubdirUseTaintedHolder(new TsSubdirTaintedOuter());
      }
      """;

  @Test
  @DisplayName("a TypeScript member of a member in a subdirectory is reported")
  void typeScriptNestedMemberInSubdirectoryIsReported() throws Exception {
    assumeTrue(nodeAvailable(), "the TypeScript front end needs Node on the PATH");
    String ndjson = scan("ts", "TsSubdir.ts", TS_NESTED_MEMBER);

    assertThat(ndjson)
        .as(
            "the untrusted value is in the member of a member, in a file whose module name holds a"
                + " slash. The fix must not silence the shape to make the control below pass")
        .contains("CWE-117");
  }

  @Test
  @DisplayName("a TypeScript member of a member holding a constant stays silent in a subdirectory")
  void typeScriptNestedMemberConstantInSubdirectoryStaysSilent() throws Exception {
    assumeTrue(nodeAvailable(), "the TypeScript front end needs Node on the PATH");
    String ndjson = scan("ts", "TsSubdirClean.ts", TS_NESTED_MEMBER_CLEAN);

    assertThat(ndjson)
        .as(
            "the control for the case above, in the same layout: the member of the member holds a"
                + " literal, so the constant must not be reported")
        .doesNotContain("CWE-117");
  }

  @Test
  @DisplayName(
      "a TypeScript member of a member holding a constant stays silent in a flat directory")
  void typeScriptNestedMemberConstantFlatStaysSilent() throws Exception {
    assumeTrue(nodeAvailable(), "the TypeScript front end needs Node on the PATH");
    String ndjson = scan(null, "TsSubdirFlat.ts", TS_NESTED_MEMBER_CLEAN);

    assertThat(ndjson)
        .as(
            "the same program in a flat directory: the layout is what the fix is about, so this"
                + " case has to pass in both layouts")
        .doesNotContain("CWE-117");
  }

  @Test
  @DisplayName("a TypeScript parameter that receives an object stays silent in a subdirectory")
  void typeScriptParameterObjectConstantInSubdirectoryStaysSilent() throws Exception {
    assumeTrue(nodeAvailable(), "the TypeScript front end needs Node on the PATH");
    String ndjson = scan("ts", "TsSubdirParam.ts", TS_PARAMETER_OBJECT_CLEAN);

    assertThat(ndjson)
        .as(
            "the object arrives as a PARAMETER and the caller hands it a freshly allocated one."
                + " The parameter's trust boundary is discharged by that call site, so the"
                + " constant it holds must not be reported")
        .doesNotContain("CWE-117");
  }

  @Test
  @DisplayName("a TypeScript parameter that receives an object is reported when it is tainted")
  void typeScriptParameterObjectTaintedInSubdirectoryIsReported() throws Exception {
    assumeTrue(nodeAvailable(), "the TypeScript front end needs Node on the PATH");
    String ndjson = scan("ts", "TsSubdirTaintedParam.ts", TS_PARAMETER_OBJECT);

    assertThat(ndjson)
        .as(
            "the control for the case above: the same shape with the environment value, which must"
                + " still be reported")
        .contains("CWE-117");
  }

  /**
   * Runs a scan over a tree that holds one source file.
   *
   * @param subdirectory the directory the file sits in, or {@code null} to put it at the root
   * @param fileName the file's name -- its extension selects the front end
   * @param source the source text
   * @return the NDJSON the scan produced
   */
  private static String scan(String subdirectory, String fileName, String source) throws Exception {
    Path dir = Files.createTempDirectory("plumb-subdirectory-module");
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
      // Every check family is off except the taint one these claims are about: a style rule
      // that fires on the fixture would put a CWE of its own in the NDJSON, and the claim would
      // be reading somebody else's finding.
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
