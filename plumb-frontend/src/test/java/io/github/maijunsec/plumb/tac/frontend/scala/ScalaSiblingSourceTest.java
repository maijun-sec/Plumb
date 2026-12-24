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
package io.github.maijunsec.plumb.tac.frontend.scala;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.maijunsec.plumb.tac.frontend.CompileContext;
import io.github.maijunsec.plumb.tac.frontend.SymbolTable;
import io.github.maijunsec.plumb.tac.frontend.TacFrontend;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * A Scala file that calls a class defined in a SIBLING Scala file must compile.
 *
 * <p><b>Why this test exists.</b> The frontend compiles the file it is given, and the compiler
 * resolves a class that exists only as SOURCE against the source path. The staging directory was
 * where the source path pointed, and only the JAVA sources were staged into it -- so a Scala class
 * defined in a sibling Scala file was not found. The compiler reported "Not found: Helper", the
 * file did not compile, and the frontend contributed NOTHING to the program: not one function of
 * that file reached the analysis, and no taint could cross from one file into the other.
 *
 * <p><b>What the fix has to achieve.</b> The sibling is staged under its package directory, so the
 * compiler finds it and the file compiles. The sibling is NOT compiled as a unit of its own, so the
 * plugin's phase still sees one unit and the sibling's functions are not lowered twice; they are
 * lowered when the scanner analyses that file in its own right.
 *
 * <p><b>Why the assertion is about the CALL.</b> A file that compiles is not enough: the call into
 * the sibling has to be resolved, because that edge is what carries the taint across the file
 * boundary.
 */
class ScalaSiblingSourceTest {

  /** The helper the analysed file calls. */
  private static final String HELPER_SOURCE =
      String.join(
          "\n",
          "package demo",
          "",
          "class Helper:",
          "  def greet(name: String): String = \"hi \" + name",
          "");

  /** The file under analysis: it calls the helper. */
  private static final String MAIN_SOURCE =
      String.join(
          "\n",
          "package demo",
          "",
          "class Main:",
          "  def run(h: Helper): String = h.greet(\"x\")",
          "");

  @Test
  @DisplayName("a Scala file that calls a sibling Scala class compiles and is analysed")
  void aFileThatCallsASiblingScalaClassCompilesAndIsAnalysed(@TempDir Path dir) throws Exception {
    Path helper = dir.resolve("Helper.scala");
    Path main = dir.resolve("Main.scala");
    Files.writeString(helper, HELPER_SOURCE);
    Files.writeString(main, MAIN_SOURCE);

    ScalaTacFrontend frontend = new ScalaTacFrontend();
    TacFrontend.ParseResult result = frontend.parse(MAIN_SOURCE, main, moduleContext(dir));

    assertThat(result.problems())
        .as("the file must compile: the sibling has to be visible to the compiler")
        .isEmpty();

    TacFunction run =
        result.functions().stream()
            .filter(fn -> "demo.Main.run".equals(fn.name()))
            .findFirst()
            .orElseThrow(() -> new AssertionError("demo.Main.run must be lowered"));
    assertThat(run.instructions()).isNotEmpty();

    // The call into the sibling is RESOLVED, and it names the sibling's method:
    // that edge is what lets the taint cross from this file into the other one.
    assertThat(callSignatures(run)).contains("demo.Helper.greet/1");
  }

  @Test
  @DisplayName("the sibling's own functions are not lowered a second time")
  void theSiblingsFunctionsAreNotLoweredTwice(@TempDir Path dir) throws Exception {
    Path helper = dir.resolve("Helper.scala");
    Path main = dir.resolve("Main.scala");
    Files.writeString(helper, HELPER_SOURCE);
    Files.writeString(main, MAIN_SOURCE);

    ScalaTacFrontend frontend = new ScalaTacFrontend();
    TacFrontend.ParseResult result = frontend.parse(MAIN_SOURCE, main, moduleContext(dir));

    // The sibling is staged under the SOURCE PATH, not handed to the compiler as
    // a unit of its own -- so the phase lowers this file and nothing else. The
    // sibling's functions arrive when the scanner analyses that file.
    assertThat(result.functions())
        .as("only the analysed file's functions are produced")
        .extracting(TacFunction::name)
        .contains("demo.Main.run")
        .noneMatch(name -> name.startsWith("demo.Helper"));
  }

  /**
   * A compile context over one module whose source root is the directory the two files live in.
   *
   * @param root the module's source root
   * @return the context
   */
  private static CompileContext moduleContext(Path root) {
    return new ModuleContext(root);
  }

  /** The callee signatures of a function's calls. */
  private static List<String> callSignatures(TacFunction fn) {
    return fn.instructions().stream()
        .filter(i -> i.kind == TacInstruction.Kind.CALL && i.calleeSig != null)
        .map(i -> i.calleeSig)
        .toList();
  }

  /** A compile context over one module, with no classpath and no cross-language symbols. */
  private static final class ModuleContext implements CompileContext {

    /** The module's source root. */
    private final Path root;

    ModuleContext(Path root) {
      this.root = root;
    }

    @Override
    public List<Module> modules() {
      return List.of(new Module("demo", root, List.of(), List.of(), List.of(), null));
    }

    @Override
    public List<Path> classpath() {
      return List.of();
    }

    @Override
    public SymbolTable symbols() {
      return new SymbolTable() {
        @Override
        public void register(String ownerType, String methodName, int arity, String signature) {}

        @Override
        public Optional<String> lookup(String ownerType, String methodName, int arity) {
          return Optional.empty();
        }

        @Override
        public List<String> lookupByName(String methodName, int arity) {
          return List.of();
        }
      };
    }

    @Override
    public <T> T computeIfAbsent(String key, java.util.function.Function<String, T> factory) {
      return factory.apply(key);
    }

    @Override
    public void close() {}
  }
}
