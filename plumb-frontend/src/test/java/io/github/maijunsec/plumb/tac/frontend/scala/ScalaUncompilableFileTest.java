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
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * A Scala file that does not compile on its own must still be ANALYSED.
 *
 * <p><b>Why this test exists.</b> The frontend compiles the file it is given with the real Scala
 * compiler, and the compiler's phase pipeline stops at the first phase that reports an error. A
 * file that names a type from the rest of its project -- a sibling class, a library the project
 * depends on -- cannot be type-checked when it is compiled alone, so the compiler reported the
 * missing member and the lowering phase never ran. The file contributed no function at all.
 *
 * <p>That is the worst possible outcome, because it is invisible: a file that produces no findings
 * and a file that was never read look exactly the same, so the scan reported the file as "not
 * analysed" and said nothing about the code in it.
 *
 * <p><b>What the fix has to achieve.</b> The file is analysed at a LOWER precision: the functions
 * that could be read are lowered, the names that could not be resolved are degraded, and the
 * compile errors are still reported so that the file is not silently clean either.
 */
class ScalaUncompilableFileTest {

  /**
   * The name the frontend gives a method of a MODULE.
   *
   * <p><b>Why the dollar sign.</b> The file under test declares an {@code object}, and the Scala
   * compiler compiles an {@code object} into a class named {@code Main$} -- the module class, which
   * holds the object's methods. The frontend names a function after the class that DECLARES it, and
   * that class is the module class, so the name carries the compiler's own spelling.
   *
   * <p><b>Why it matters that the two agree.</b> The call site and the definition are both named by
   * the compiler, so the taint crosses from one to the other. A CLASS's method has no dollar sign
   * ({@code demo.Main.run} in {@code ScalaSiblingSourceTest}), and a module's method has one. The
   * two spellings are not interchangeable, and this test used to expect the class's spelling for a
   * module.
   */
  private static final String MODULE_METHOD = "demo.Main$.run";

  /** A file that names a type that is not there. */
  private static final String BROKEN_SOURCE =
      String.join(
          "\n",
          "package demo",
          "",
          "object Main:",
          "  def run(): Unit = {",
          "    val value = Missing.thing",
          "    System.out.println(value)",
          "  }",
          "");

  /** A file that compiles. */
  private static final String CLEAN_SOURCE =
      String.join(
          "\n",
          "package demo",
          "",
          "object Main:",
          "  def run(): Unit = {",
          "    val value = \"plain\"",
          "    System.out.println(value)",
          "  }",
          "");

  /**
   * A file whose PARAMETER names a type the compiler cannot resolve.
   *
   * <p>This is the shape of a real file: a servlet handler whose request type comes from a
   * dependency that is not on the classpath. The value's TYPE is an error type, so the call on it
   * has no denotation -- and the compiler says so by throwing.
   */
  private static final String UNRESOLVED_PARAMETER_TYPE =
      String.join(
          "\n",
          "package demo",
          "",
          "object Main:",
          "  def run(request: HttpServletRequest): Unit = {",
          "    val uri = request.getRequestURI",
          "    System.out.println(uri)",
          "  }",
          "");

  @Test
  @DisplayName("a Scala file that does not compile is still analysed")
  void aFileThatDoesNotCompileIsStillAnalysed(@TempDir Path dir) throws Exception {
    Path file = dir.resolve("Main.scala");
    Files.writeString(file, BROKEN_SOURCE);

    ScalaTacFrontend frontend = new ScalaTacFrontend();
    TacFrontend.ParseResult result = frontend.parse(BROKEN_SOURCE, file, moduleContext(dir));

    // The functions are there. Before the fix this list was EMPTY: the compiler
    // reported the missing member and the lowering phase never ran.
    assertThat(result.functions())
        .as("a file that does not compile must still contribute its functions")
        .extracting(TacFunction::name)
        .contains(MODULE_METHOD);

    TacFunction run =
        result.functions().stream()
            .filter(fn -> MODULE_METHOD.equals(fn.name()))
            .findFirst()
            .orElseThrow(() -> new AssertionError(MODULE_METHOD + " must be lowered"));
    assertThat(run.instructions()).as("the body must be lowered, not dropped").isNotEmpty();

    // The compile error is still reported. The file is analysed at a lower
    // precision, and it says so -- it is not silently clean.
    assertThat(result.problems()).as("the compile error must still reach the caller").isNotEmpty();
  }

  @Test
  @DisplayName("a Scala file that compiles is unaffected")
  void aFileThatCompilesIsUnaffected(@TempDir Path dir) throws Exception {
    Path file = dir.resolve("Main.scala");
    Files.writeString(file, CLEAN_SOURCE);

    ScalaTacFrontend frontend = new ScalaTacFrontend();
    TacFrontend.ParseResult result = frontend.parse(CLEAN_SOURCE, file, moduleContext(dir));

    assertThat(result.problems()).as("a file that compiles has no problems").isEmpty();
    assertThat(result.functions())
        .as("the functions must be lowered exactly as before")
        .extracting(TacFunction::name)
        .contains(MODULE_METHOD);
  }

  @Test
  @DisplayName("a call on a value whose type could not be resolved does not crash the frontend")
  void aCallOnAValueWhoseTypeCouldNotBeResolvedDoesNotCrashTheFrontend(@TempDir Path dir)
      throws Exception {
    Path file = dir.resolve("Main.scala");
    Files.writeString(file, UNRESOLVED_PARAMETER_TYPE);

    ScalaTacFrontend frontend = new ScalaTacFrontend();
    TacFrontend.ParseResult result =
        frontend.parse(UNRESOLVED_PARAMETER_TYPE, file, moduleContext(dir));

    assertThat(result.functions())
        .as(
            "a value whose type the compiler could not resolve has no denotation, and asking it"
                + " for one must not take the whole file down with it")
        .extracting(TacFunction::name)
        .contains(MODULE_METHOD);
  }

  /**
   * A compile context over one module whose source root is the directory the file lives in.
   *
   * @param root the module's source root
   * @return the context
   */
  private static CompileContext moduleContext(Path root) {
    return new ModuleContext(root);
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
