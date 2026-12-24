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
import io.github.maijunsec.plumb.tac.ir.MergedProgram;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacProgram;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Two Scala closures with the same ERASED signature are two functions.
 *
 * <p><b>Why this shape is its own case.</b> A closure has no name a reader can use: the compiler
 * lifts a lambda into a synthetic class named after the local value it is bound to ({@code val
 * action = (v) => ...} becomes {@code _$action}), and the method that carries the body is named
 * {@code $anonfun}. Both names repeat: the synthetic class repeats across objects and across
 * methods, and the compiler's full name for the method repeats across the methods of one class.
 *
 * <p>So two closures whose erased signature is the same were ONE function to the engine. The merged
 * program keeps one function per key, so one of the two was dropped: its body was never analysed,
 * the sink inside it was never named, and the file that held it looked clean. Neither a different
 * class nor a different file saved the pair -- the collision was in the erased signature itself.
 *
 * <p><b>What the fix has to achieve.</b> A closure's identity is the chain of its owners, spelled
 * out, and the merged key follows it. Two closures are then two keys, and both bodies survive the
 * merge.
 */
class ScalaClosureIdentityTest {

  /** The first file: a closure of the type {@code String => Unit}. */
  private static final String A =
      String.join(
          "\n",
          "package demo",
          "",
          "object ProbeA {",
          "  def run(cmd: String): Unit = {",
          "    val action: String => Unit = value => Runtime.getRuntime().exec(value)",
          "    action(cmd)",
          "  }",
          "}",
          "");

  /** The second file: the same shape, so the two closures have the same erased signature. */
  private static final String B =
      String.join(
          "\n",
          "package demo",
          "",
          "object ProbeB {",
          "  def run(cmd: String): Unit = {",
          "    val action: String => Unit = value => Runtime.getRuntime().exec(value)",
          "    action(cmd)",
          "  }",
          "}",
          "");

  @Test
  @DisplayName("two closures with the same erased signature are two merged keys")
  void twoClosuresWithTheSameErasedSignatureAreTwoMergedKeys(@TempDir Path dir) throws Exception {
    Path a = dir.resolve("A.scala");
    Path b = dir.resolve("B.scala");
    Files.writeString(a, A);
    Files.writeString(b, B);

    ScalaTacFrontend frontend = new ScalaTacFrontend();
    TacFunction first = closureOf(frontend.parse(A, a, moduleContext(dir)));
    TacFunction second = closureOf(frontend.parse(B, b, moduleContext(dir)));

    assertThat(first.signature())
        .as("the two closures have the same erased shape -- the same parameters and result type")
        .endsWith("(java.lang.String):void");
    assertThat(second.signature())
        .as("the two closures have the same erased shape -- the same parameters and result type")
        .endsWith("(java.lang.String):void");
    assertThat(first.signature())
        .as("the signatures must differ now: the identity is what tells the two closures apart")
        .isNotEqualTo(second.signature());
    assertThat(TacProgram.mergedKey(first))
        .as("the two closures must not share one key, or the merge drops one of them")
        .isNotEqualTo(TacProgram.mergedKey(second));
  }

  @Test
  @DisplayName("the merged program keeps both closure bodies")
  void theMergedProgramKeepsBothClosureBodies(@TempDir Path dir) throws Exception {
    Path a = dir.resolve("A.scala");
    Path b = dir.resolve("B.scala");
    Files.writeString(a, A);
    Files.writeString(b, B);

    ScalaTacFrontend frontend = new ScalaTacFrontend();
    TacProgram first = programOf(frontend.parse(A, a, moduleContext(dir)), a);
    TacProgram second = programOf(frontend.parse(B, b, moduleContext(dir)), b);

    MergedProgram merged = new MergedProgram(List.of(first, second));

    assertThat(merged.functions())
        .as("both bodies have to survive the merge, or one file is never analysed")
        .hasSize(6);
    assertThat(merged.functions())
        .as("both closures have to be in the merged program")
        .filteredOn(fn -> fn.name().contains("anonfun"))
        .hasSize(2);
  }

  @Test
  @DisplayName("a closure's identity still says that it is a compiler-generated method")
  void aClosuresIdentityStillSaysThatItIsACompilerGeneratedMethod(@TempDir Path dir)
      throws Exception {
    Path a = dir.resolve("A.scala");
    Files.writeString(a, A);

    ScalaTacFrontend frontend = new ScalaTacFrontend();
    TacFunction closure = closureOf(frontend.parse(A, a, moduleContext(dir)));

    assertThat(closure.name())
        .as("the identity carries the compiler's own name for the method")
        .contains("anonfun");
    assertThat(closure.name())
        .as("the identity carries the class and the method the closure was written in")
        .contains("ProbeA")
        .contains("run");
  }

  /**
   * The closure of a parse result.
   *
   * @param result the parse result
   * @return the closure the frontend produced
   */
  private static TacFunction closureOf(TacFrontend.ParseResult result) {
    return result.functions().stream()
        .filter(fn -> fn.name().contains("anonfun"))
        .findFirst()
        .orElseThrow(
            () -> new AssertionError("the file declares a closure, so one must be lowered"));
  }

  /**
   * A program holding the functions of a parse result.
   *
   * @param result the parse result
   * @param path the file the functions came from
   * @return the program
   */
  private static TacProgram programOf(TacFrontend.ParseResult result, Path path) {
    TacProgram program = new TacProgram(path, path.getFileName().toString());
    for (TacFunction fn : result.functions()) {
      program.addFunction(fn);
    }
    return program;
  }

  /**
   * A compile context over one module whose source root is the directory the files live in.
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
