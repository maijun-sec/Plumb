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
package io.github.maijunsec.plumb.tac.frontend.csharp;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.github.maijunsec.plumb.tac.frontend.CompileContext;
import io.github.maijunsec.plumb.tac.frontend.DefaultCompileContext;
import io.github.maijunsec.plumb.tac.frontend.TacFrontend;
import io.github.maijunsec.plumb.tac.ir.IrPrecision;
import io.github.maijunsec.plumb.tac.ir.TacDrop;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The C# frontend: a file whose code sits behind a conditional-compilation region.
 *
 * <p><b>What is measured here.</b> The conditional-compilation symbols are a fact about the BUILD,
 * and a scan of a source tree has no build capture -- so the symbols are unknown, and a region
 * guarded by a symbol the project defines is not compiled at all. The compiler reports <b>no
 * error</b> for an inactive region, so nothing says the file was not read: the file contributes NO
 * function, and the scan reports it as "not analysed" while the file's code sits there unread.
 *
 * <p><b>Why the file is analysed a second time.</b> The file names the symbol it is guarded by, and
 * that name is the only evidence there is about which configuration the project ships. So a file
 * that contributes nothing is analysed under the configuration its own directives name -- which is
 * an ASSUMPTION, and is recorded as one: the analysis does not know whether the project compiles
 * that code, so the functions it produces are degraded.
 *
 * <p><b>Why the errors are still reported.</b> A file that does not compile is still a file the
 * reader has to be told about. The compile errors travel as problems, and they no longer imply that
 * the file was not analysed.
 */
@DisplayName("C#: a file behind a conditional-compilation region is analysed, not dropped")
class CSharpConditionalCompilationTest {

  /** A file whose whole body sits behind a symbol the project is not known to define. */
  private static final String GUARDED =
      """
      namespace Demo;

      #if FEATURE
      public class Guarded
      {
          public string Run()
          {
              return "value";
          }
      }
      #endif
      """;

  /** A file that names a type no compilation holds: it does not compile on its own. */
  private static final String UNRESOLVED =
      """
      using Demo.Missing;

      namespace Demo;

      public class Consumer
      {
          public string Use()
          {
              return Helper.Read();
          }
      }
      """;

  /** A file with no conditional region and no unresolved type. */
  private static final String CLEAN =
      """
      namespace Demo;

      public class Plain
      {
          public string Run()
          {
              return "value";
          }
      }
      """;

  /** Where the C# sidecar is, or null when this machine has no .NET toolchain. */
  private static final Path EXECUTABLE = CSharpSidecarClient.locateExecutable(null);

  @Test
  @DisplayName("the code behind an unknown symbol is analysed, not dropped")
  void theCodeBehindAnUnknownSymbolIsAnalysed(@TempDir Path directory) throws Exception {
    assumeTrue(EXECUTABLE != null, CSharpSidecarClient.NOT_BUILT);
    Path file = directory.resolve("Guarded.cs");
    Files.writeString(file, GUARDED);

    try (CSharpTacFrontend frontend = new CSharpTacFrontend(EXECUTABLE)) {
      TacFrontend.ParseResult result = frontend.parse(GUARDED, file, context());

      assertThat(functionNamed(result.functions(), "Run"))
          .as(
              "the file's code is behind a conditional region, and with no build capture the"
                  + " project's symbols are unknown: the file used to contribute NOTHING, and the"
                  + " scan reported it as not analysed")
          .isNotNull();
      assertThat(result.functions())
          .as("a file with code must contribute functions, or the code is invisible")
          .isNotEmpty();
    }
  }

  @Test
  @DisplayName("the assumed configuration is recorded, so the analysis is degraded")
  void theAssumedConfigurationIsRecorded(@TempDir Path directory) throws Exception {
    assumeTrue(EXECUTABLE != null, CSharpSidecarClient.NOT_BUILT);
    Path file = directory.resolve("Guarded.cs");
    Files.writeString(file, GUARDED);

    try (CSharpTacFrontend frontend = new CSharpTacFrontend(EXECUTABLE)) {
      TacFrontend.ParseResult result = frontend.parse(GUARDED, file, context());

      TacFunction run = functionNamed(result.functions(), "Run");
      assertThat(run.irPrecision())
          .as(
              "the analysis does not know whether the project compiles this code, so it does not"
                  + " know what the code does")
          .isEqualTo(IrPrecision.SOURCE_DEGRADED);
      assertThat(run.drops())
          .as("the assumption has to be recorded, or the degradation has no receipt")
          .anyMatch(drop -> "csharp.conditional.assumedConfiguration".equals(drop.construct()));
      assertThat(run.drops())
          .as("the assumption costs the analysis its certainty about what the code does")
          .anyMatch(drop -> drop.impact() == TacDrop.Impact.SEMANTICS);
    }
  }

  @Test
  @DisplayName("a file that does not compile is analysed, and its errors are still reported")
  void aFileThatDoesNotCompileIsAnalysed(@TempDir Path directory) throws Exception {
    assumeTrue(EXECUTABLE != null, CSharpSidecarClient.NOT_BUILT);
    Path file = directory.resolve("Consumer.cs");
    Files.writeString(file, UNRESOLVED);

    try (CSharpTacFrontend frontend = new CSharpTacFrontend(EXECUTABLE)) {
      TacFrontend.ParseResult result = frontend.parse(UNRESOLVED, file, context());

      assertThat(functionNamed(result.functions(), "Use"))
          .as(
              "an unresolved type must not cost the file its functions: the unresolved type is"
                  + " degraded to unknown, and the rest of the file is analysed")
          .isNotNull();
      assertThat(result.problems())
          .as("the file does not compile, and the reader has to be told so")
          .anyMatch(problem -> problem.contains("does not exist in the namespace"));
    }
  }

  @Test
  @DisplayName("a file with no conditional region is analysed exactly as before")
  void aFileWithNoConditionalRegionIsUnchanged(@TempDir Path directory) throws Exception {
    assumeTrue(EXECUTABLE != null, CSharpSidecarClient.NOT_BUILT);
    Path file = directory.resolve("Plain.cs");
    Files.writeString(file, CLEAN);

    try (CSharpTacFrontend frontend = new CSharpTacFrontend(EXECUTABLE)) {
      TacFrontend.ParseResult result = frontend.parse(CLEAN, file, context());

      TacFunction run = functionNamed(result.functions(), "Run");
      assertThat(run.irPrecision())
          .as("a file the project compiles is analysed in full, and nothing about it is assumed")
          .isEqualTo(IrPrecision.SOURCE_FULL);
      assertThat(run.drops()).as("nothing was lost, so nothing is recorded as lost").isEmpty();
    }
  }

  /**
   * The compile context of a scan that names no module.
   *
   * <p>That is the case the capture has to cover: with no module, the frontend is given no file
   * list, so the project's own files are the only way a sibling's source reaches the compilation.
   */
  private static CompileContext context() {
    return new DefaultCompileContext(List.of());
  }

  private static TacFunction functionNamed(List<TacFunction> functions, String name) {
    for (TacFunction function : functions) {
      if (name.equals(function.name())) {
        return function;
      }
    }
    throw new AssertionError(
        "no function named '"
            + name
            + "' in "
            + functions.stream().map(TacFunction::name).toList());
  }
}
