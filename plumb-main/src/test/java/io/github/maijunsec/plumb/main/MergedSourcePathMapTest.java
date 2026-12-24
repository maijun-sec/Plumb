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

import io.github.maijunsec.plumb.dfa.config.ConfigLoader;
import io.github.maijunsec.plumb.dfa.config.EngineConfig;
import io.github.maijunsec.plumb.dfa.engine.AnalysisContext;
import io.github.maijunsec.plumb.dfa.engine.DfaChecker;
import io.github.maijunsec.plumb.dfa.engine.DfaEngine;
import io.github.maijunsec.plumb.dfa.engine.FindingReporter;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.rules.RuleDef;
import io.github.maijunsec.plumb.tac.ir.IrPrecision;
import io.github.maijunsec.plumb.tac.ir.MergedProgram;
import io.github.maijunsec.plumb.tac.ir.SourceLanguage;
import io.github.maijunsec.plumb.tac.ir.SourceOrigin;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import io.github.maijunsec.plumb.tac.ir.TacProgram;
import io.github.maijunsec.plumb.tac.ir.TacType;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * A finding must point at the file the code is in.
 *
 * <h2>What went wrong</h2>
 *
 * <p>Go has no classes, so a package-level function carries its PACKAGE as the enclosing scope --
 * and every file of a package shares that scope. The source-path map was keyed on the scope, so the
 * whole package resolved to ONE file, and every finding of the package was reported against that
 * file.
 *
 * <p>The finding was not merely mislabelled. The LINE and the MESSAGE came from the right code and
 * named the right construct, while the FILE named a different file: a reader who followed the path
 * landed on a file that did not contain the construct the message described. Measured on a Go
 * corpus of 302 files, every one of the 79 findings was attributed to one shared file.
 *
 * <h2>What the fix is</h2>
 *
 * <p>A function's SIGNATURE identifies the function, and a function lives in exactly one file, so
 * the map is keyed on the signature as well and the reporter consults the signature first.
 *
 * <h2>And what the fix must NOT break</h2>
 *
 * <p>A signature is not always one function. Two classes in two files may each declare a method
 * with the same name and the same parameters, and the signature then names TWO functions -- and so
 * names no file. Resolving it to one of the two files puts both findings on that file, and the
 * de-duplication key carries the file, so two findings of two files collapse into one. That is the
 * same defect as the Go one, wearing the other hat.
 *
 * <p>The rule that serves both is: <b>a key that names more than one file names none</b>. The key
 * is dropped, and the reporter falls back to the other key -- the enclosing class, which is one
 * class in one file.
 *
 * <h2>What this test would catch</h2>
 *
 * <ul>
 *   <li>A reporter that goes back to consulting the scope first: the two findings land on the same
 *       file and this test fails.
 *   <li>A map that stops carrying the signature: the scope answers for both functions and this test
 *       fails.
 *   <li>An index that keeps a shared signature instead of dropping it: the two findings of two
 *       classes land on the same file and this test fails.
 * </ul>
 */
class MergedSourcePathMapTest {

  @TempDir Path tmp;

  /** The package every function of this fixture shares -- the Go shape. */
  private static final String PACKAGE = "benchproctor/testcode";

  /** The signature two classes of different files share -- the Java shape. */
  private static final String SHARED_SIGNATURE = "write(java.lang.String):void";

  /**
   * The signature two files of different names share -- the file-level function shape.
   *
   * <p>Two files whose module names collide ({@code shared.js} and {@code shared.mjs}) declare the
   * same top-level function, and a lambda's name is a per-file counter, so the first lambda of
   * every file of a directory is called {@code lambda$0}. Both shapes give two files one signature,
   * and the merge keeps one of the two functions.
   */
  private static final String TOP_LEVEL_SIGNATURE = "shared.passthrough(unknown):any";

  @Test
  @DisplayName("the map carries each function's signature, so it resolves to its own file")
  void theMapCarriesTheSignature() {
    Path first = tmp.resolve("first.go");
    Path second = tmp.resolve("second.go");
    MergedProgram merged =
        new MergedProgram(List.of(goProgram(first, "First", 11), goProgram(second, "Second", 22)));

    Map<String, Path> map = ScanRunner.mergedSourcePathMap(merged);

    assertThat(map)
        .as("the signature identifies the function, and the function lives in one file")
        .containsEntry(PACKAGE + ".First()", first)
        .containsEntry(PACKAGE + ".Second()", second);
  }

  @Test
  @DisplayName("a finding in each file of one package is reported against its own file")
  void aFindingIsReportedAgainstItsOwnFile() {
    Path first = tmp.resolve("first.go");
    Path second = tmp.resolve("second.go");
    MergedProgram merged =
        new MergedProgram(List.of(goProgram(first, "First", 11), goProgram(second, "Second", 22)));

    Map<String, Path> map = ScanRunner.mergedSourcePathMap(merged);
    List<Finding> findings = run(merged, map);

    assertThat(findings).as("the fixture must produce one finding per function").hasSize(2);
    assertThat(findings)
        .extracting(Finding::filePath)
        .containsExactlyInAnyOrder(first.toString(), second.toString());
  }

  @Test
  @DisplayName("a signature shared by two classes names no file, and is not carried")
  void aSharedSignatureIsNotCarried() {
    Path first = tmp.resolve("ScopeA.java");
    Path second = tmp.resolve("ScopeB.java");
    MergedProgram merged =
        new MergedProgram(
            List.of(
                classProgram(first, "ScopeA", SHARED_SIGNATURE, 11),
                classProgram(second, "ScopeB", SHARED_SIGNATURE, 22)));

    Map<String, Path> map = ScanRunner.mergedSourcePathMap(merged);

    assertThat(map)
        .as("the signature names two functions, so it names no file")
        .doesNotContainKey(SHARED_SIGNATURE);
    assertThat(map)
        .as("the enclosing class is one class in one file, so it does name a file")
        .containsEntry("ScopeA", first)
        .containsEntry("ScopeB", second);
  }

  @Test
  @DisplayName("two classes that declare a method of the same name are two findings")
  void twoClassesThatShareAMethodNameAreTwoFindings() {
    Path first = tmp.resolve("ScopeA.java");
    Path second = tmp.resolve("ScopeB.java");
    MergedProgram merged =
        new MergedProgram(
            List.of(
                classProgram(first, "ScopeA", SHARED_SIGNATURE, 11),
                classProgram(second, "ScopeB", SHARED_SIGNATURE, 22)));

    Map<String, Path> map = ScanRunner.mergedSourcePathMap(merged);
    List<Finding> findings = run(merged, map);

    assertThat(findings)
        .as(
            "the two classes declare two fields; resolving the shared signature to one of the two"
                + " files puts both findings on that file, and the de-duplication key carries the"
                + " file, so one finding is lost")
        .hasSize(2);
    assertThat(findings)
        .extracting(Finding::filePath)
        .containsExactlyInAnyOrder(first.toString(), second.toString());
  }

  @Test
  @DisplayName(
      "a top-level function of two files that share a name is reported against the file it came"
          + " from")
  void aTopLevelFunctionOfTwoFilesThatShareANameIsReportedAgainstItsOwnFile() {
    Path first = tmp.resolve("shared.js");
    Path second = tmp.resolve("shared.mjs");
    MergedProgram merged =
        new MergedProgram(
            List.of(
                topLevelProgram(first, TOP_LEVEL_SIGNATURE, 5),
                topLevelProgram(second, TOP_LEVEL_SIGNATURE, 1)));

    Map<String, Path> map = ScanRunner.mergedSourcePathMap(merged);

    assertThat(map)
        .as(
            "the merge keeps ONE of the two functions, and the file of the one it kept is the file"
                + " the finding must name")
        .containsEntry(TOP_LEVEL_SIGNATURE, second);
    List<Finding> findings = run(merged, map);

    assertThat(findings)
        .as("the fixture must produce one finding per analysed function")
        .hasSize(1);
    assertThat(findings.get(0).filePath())
        .as("a finding that names no file is a finding a reader cannot act on")
        .isEqualTo(second.toString());
  }

  @Test
  @DisplayName("the engine's own index names the file of the function it analysed")
  void theEngineIndexNamesTheFileOfTheFunctionItAnalysed() {
    Path first = tmp.resolve("shared.js");
    Path second = tmp.resolve("shared.mjs");
    MergedProgram merged =
        new MergedProgram(
            List.of(
                topLevelProgram(first, TOP_LEVEL_SIGNATURE, 5),
                topLevelProgram(second, TOP_LEVEL_SIGNATURE, 1)));

    // No caller-supplied map: the engine's own index is the only thing that can answer.
    List<Finding> findings = run(merged, Map.of());

    assertThat(findings)
        .as("the fixture must produce one finding per analysed function")
        .hasSize(1);
    assertThat(findings.get(0).filePath())
        .as("the engine has to answer from the merged view alone")
        .isEqualTo(second.toString());
  }

  /** Runs the probe checker over the merged program. */
  private static List<Finding> run(MergedProgram merged, Map<String, Path> map) {
    EngineConfig config = ConfigLoader.loadFromClasspath();
    FindingReporter reporter =
        new DfaEngine(config, List.of(new ProbeChecker()), "global", null)
            .withFunctionSourcePaths(map)
            .runWithGlobalStore(merged.sources(), 0);
    return reporter.all();
  }

  /** One function in one file, with the enclosing scope a Go package-level function carries. */
  private static TacProgram goProgram(Path file, String name, int line) {
    return program(file, name, PACKAGE + "." + name + "()", PACKAGE, line, SourceLanguage.GO);
  }

  /** One method in one file, in a class of its own -- the Java shape. */
  private static TacProgram classProgram(Path file, String className, String signature, int line) {
    return program(file, "write", signature, className, line, SourceLanguage.JAVA);
  }

  /** One file-level function in one file -- the shape of a function with no enclosing scope. */
  private static TacProgram topLevelProgram(Path file, String signature, int line) {
    return program(file, "passthrough", signature, null, line, SourceLanguage.JAVASCRIPT);
  }

  /** One function in one file, with the given name, signature and enclosing scope. */
  private static TacProgram program(
      Path file,
      String name,
      String signature,
      String enclosingClass,
      int line,
      SourceLanguage language) {
    TacOperand.TacVar temp = new TacOperand.TacVar("t0", null, true);
    TacInstruction instruction =
        TacInstruction.builder(TacInstruction.Kind.MOVE).dest(temp).line(line).column(1).build();
    TacFunction function =
        new TacFunction(
            name,
            signature,
            TacType.VOID,
            List.of(),
            List.of(temp),
            List.of(instruction),
            List.of(),
            List.of(),
            Map.of(),
            Map.of(),
            enclosingClass,
            SourceOrigin.SOURCE,
            List.of(),
            language,
            IrPrecision.SOURCE_FULL,
            false,
            Map.of(),
            null,
            List.of());
    TacProgram program = new TacProgram(file, "app");
    program.addFunction(function);
    return program;
  }

  /** A checker that reports one finding per function, at the function's first instruction. */
  private static final class ProbeChecker implements DfaChecker {
    @Override
    public String name() {
      return "probe";
    }

    @Override
    public void checkInstruction(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
      ctx.reporter()
          .report(
              Finding.violation(
                  name(),
                  "probe-rule",
                  "probe",
                  RuleDef.Severity.MEDIUM,
                  "CWE-000",
                  ins.line,
                  ins.column,
                  fn.signature(),
                  "probe"));
    }
  }
}
