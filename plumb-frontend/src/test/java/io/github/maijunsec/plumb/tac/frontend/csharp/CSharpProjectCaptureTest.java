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
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The C# project's compilation inputs, captured for a scan that had no build capture.
 *
 * <p><b>What is measured here.</b> A C# compilation needs five inputs: the source files, the
 * reference assemblies, the preprocessor symbols, the language version and the nullable context.
 * The build decides the last four, and a scan of a source tree has no build capture -- so the front
 * end captures them from the project itself.
 *
 * <p><b>Why the two cases below are the ones that matter.</b>
 *
 * <ul>
 *   <li>the <b>sibling namespace</b>: a file that names a namespace another file of the same
 *       project declares. The sibling's source has to be in the compilation, or the namespace does
 *       not exist, the file does not compile, and the call inside it is never resolved -- so the
 *       taint that flows through it is gone;
 *   <li>the <b>project's own symbol</b>: a class whose declaration sits behind {@code #if}. With no
 *       symbols the class is compiled away, and the compiler reports <b>no error</b>, because an
 *       inactive conditional region is not a mistake. The file yields no function at all, and the
 *       scan reports success.
 * </ul>
 *
 * <p>Both were measured on the sidecar before the capture existed: the sibling case reported "The
 * type or namespace name 'Sibling' does not exist in the namespace 'Demo'" and left the call
 * unresolved, and the conditional case produced <b>zero</b> functions with no diagnostic.
 */
@DisplayName("C#: the project's compilation inputs are captured")
class CSharpProjectCaptureTest {

  /** The project file that describes the project the sources belong to. */
  private static final String PROJECT_FILE =
      """
      <Project Sdk="Microsoft.NET.Sdk">
        <PropertyGroup>
          <TargetFramework>net8.0</TargetFramework>
          <DefineConstants>DEMO</DefineConstants>
          <Nullable>enable</Nullable>
        </PropertyGroup>
      </Project>
      """;

  /** A type in a sibling namespace, in a file of its own. */
  private static final String HELPER =
      """
      namespace Demo.Sibling;

      public static class Helper
      {
          public static string Read()
          {
              return "value";
          }
      }
      """;

  /** The file that names the sibling namespace. */
  private static final String CONSUMER =
      """
      using Demo.Sibling;

      namespace Demo;

      public class Consumer
      {
          public string Use()
          {
              return Helper.Read();
          }
      }
      """;

  /** A class whose declaration sits behind the project's own symbol. */
  private static final String CONDITIONAL =
      """
      namespace Demo;

      #if DEMO
      public class ConditionalOnly
      {
          public string Run()
          {
              return "demo";
          }
      }
      #endif
      """;

  /** Where the C# sidecar is, or null when this machine has no .NET toolchain. */
  private static final Path EXECUTABLE = CSharpSidecarClient.locateExecutable(null);

  @Test
  @DisplayName("a file that names a sibling namespace is analysed, and the call resolves")
  void aFileThatNamesASiblingNamespaceIsAnalysed(@TempDir Path directory) throws IOException {
    assumeTrue(EXECUTABLE != null, CSharpSidecarClient.NOT_BUILT);
    Path consumer = writeProject(directory);

    try (CSharpTacFrontend frontend = new CSharpTacFrontend(EXECUTABLE)) {
      TacFrontend.ParseResult result = frontend.parse(text(consumer), consumer, context());

      TacFunction use = functionNamed(result.functions(), "Use");
      assertThat(use.irPrecision())
          .as(
              "the sibling's source has to be in the compilation: without it the namespace does not"
                  + " exist, the file does not compile, and the call is left unresolved")
          .isEqualTo(IrPrecision.SOURCE_FULL);

      TacInstruction call = callNamed(use, "Demo.Sibling.Helper.Read/0");
      assertThat(call)
          .as("the call into the sibling namespace must be a resolved CALL")
          .isNotNull();
    }
  }

  @Test
  @DisplayName("the project's own preprocessor symbols are captured")
  void theProjectsOwnSymbolsAreCaptured(@TempDir Path directory) throws IOException {
    assumeTrue(EXECUTABLE != null, CSharpSidecarClient.NOT_BUILT);
    writeProject(directory);
    Path conditional = directory.resolve("Conditional.cs");
    Files.writeString(conditional, CONDITIONAL);

    try (CSharpTacFrontend frontend = new CSharpTacFrontend(EXECUTABLE)) {
      TacFrontend.ParseResult result = frontend.parse(text(conditional), conditional, context());

      assertThat(result.functions())
          .as(
              "the class behind `#if DEMO` must be in the TAC: with no symbols it is compiled away "
                  + "and the compiler reports no error at all")
          .isNotEmpty();
      assertThat(functionNamed(result.functions(), "Run"))
          .as("the function behind the project's own symbol must be analysed")
          .isNotNull();
    }
  }

  @Test
  @DisplayName("the compilation inputs are not reported as uncaptured")
  void theCompilationInputsAreNotReportedAsMissing(@TempDir Path directory) throws IOException {
    assumeTrue(EXECUTABLE != null, CSharpSidecarClient.NOT_BUILT);
    Path consumer = writeProject(directory);

    try (CSharpTacFrontend frontend = new CSharpTacFrontend(EXECUTABLE)) {
      TacFrontend.ParseResult result = frontend.parse(text(consumer), consumer, context());

      assertThat(result.problems())
          .as(
              "the four inputs are captured from the project, so the frontend must not report them "
                  + "as unknown")
          .noneMatch(problem -> problem.contains("compilation inputs were not captured"));
    }
  }

  /** Write the project and the file that names its sibling namespace. */
  private static Path writeProject(Path directory) throws IOException {
    Files.writeString(directory.resolve("Demo.csproj"), PROJECT_FILE);
    Path sibling = directory.resolve("Sibling");
    Files.createDirectories(sibling);
    Files.writeString(sibling.resolve("Helper.cs"), HELPER);
    Path consumer = directory.resolve("Consumer.cs");
    Files.writeString(consumer, CONSUMER);
    return consumer;
  }

  /**
   * The compile context of a scan that names no module.
   *
   * <p>That is the case the capture has to cover: with no module, the frontend is given no file
   * list, so the project's own files are the only way the sibling's source reaches the compilation.
   */
  private static CompileContext context() {
    return new DefaultCompileContext(List.of());
  }

  private static String text(Path file) throws IOException {
    return Files.readString(file);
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

  private static TacInstruction callNamed(TacFunction function, String calleeSig) {
    for (TacInstruction instruction : function.instructions()) {
      if (instruction.kind == TacInstruction.Kind.CALL && calleeSig.equals(instruction.calleeSig)) {
        return instruction;
      }
    }
    return null;
  }
}
