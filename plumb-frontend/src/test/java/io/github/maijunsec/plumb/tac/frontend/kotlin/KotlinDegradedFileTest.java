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
package io.github.maijunsec.plumb.tac.frontend.kotlin;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;

import io.github.maijunsec.plumb.tac.frontend.CompileContext;
import io.github.maijunsec.plumb.tac.frontend.SymbolTable;
import io.github.maijunsec.plumb.tac.frontend.TacFrontend;
import io.github.maijunsec.plumb.tac.ir.IrPrecision;
import io.github.maijunsec.plumb.tac.ir.TacDrop;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * A file the front end could not analyse is DEGRADED, not discarded.
 *
 * <p><b>Why this test exists.</b> A Kotlin file that carried ONE annotated property used to
 * contribute NOTHING: the front end put the property's field annotations into the finished
 * function's annotation map, that map is unmodifiable, and the {@code put} threw. The front end's
 * catch-all turned the exception into "this file could not be parsed", so the file was dropped
 * whole -- zero functions, zero findings, and a scan note that said the file was not analysed.
 *
 * <p>That is the worst shape a gap can have. A file that is not analysed looks exactly like a file
 * that has nothing in it, and the engine says so in the only language it has: no findings.
 *
 * <p>The assertions pin the two halves of the repair. The construct that used to throw is read
 * again, and the property's annotation is recorded where a checker can see it. And when the
 * analysis does fail, the failure leaves a RECEIPT: the caller can tell a degraded file from a
 * clean one, because a gap that leaves no receipt is a gap the engine cannot see.
 */
class KotlinDegradedFileTest {

  /** The shared session. */
  private static KotlinTestSupport support;

  @BeforeAll
  static void setUp() {
    support = new KotlinTestSupport();
  }

  @AfterAll
  static void tearDown() {
    // The session is a JVM-wide singleton and is released by a shutdown hook, so the
    // test classes must not release it themselves.
    if (support != null) {
      support.cleanUp();
    }
  }

  // ------------------------------------------------------------------
  // The construct that used to throw
  // ------------------------------------------------------------------

  /**
   * A class with an annotated property is analysed, and its functions are in the TAC.
   *
   * <p><b>Why this test exists.</b> {@code @Deprecated} on a property is ordinary Kotlin, and it is
   * on the properties of real libraries. The front end recorded such an annotation by putting it
   * into the finished function's annotation map; the map is unmodifiable, the {@code put} threw,
   * and the catch-all discarded the WHOLE file. The file contributed zero functions and zero
   * findings, and the scan reported it as not analysed.
   *
   * <p>The assertions: the file has no problem at all, the class's accessors are in the TAC, and
   * the property's annotation is recorded on the getter -- the receipt that the throw used to
   * destroy along with everything else.
   */
  @Test
  void anAnnotatedPropertyDoesNotCostTheFileItsFunctions() {
    TacFrontend.ParseResult result =
        support.parse(
            String.join(
                "\n",
                "package demo",
                "",
                "class Annotated {",
                "    @Deprecated(\"old\")",
                "    var value: String = \"x\"",
                "}"));

    assertThat(result.problems())
        .as("the file must be analysed, not reported as a parse problem: %s", result.problems())
        .isEmpty();

    assertThat(result.functions())
        .as("the class's members must be in the TAC: %s", result.functions())
        .isNotEmpty();

    TacFunction getter = functionNamed(result, "Annotated.getValue");
    assertThat(getter)
        .as("the property's getter must be in the TAC: %s", result.functions())
        .isNotNull();

    assertThat(getter.fieldAnnotations())
        .as("the property's annotation must be recorded where a checker can read it")
        .containsEntry("value", List.of("Deprecated"));

    assertThat(result.precision())
        .as("a file that analyses cleanly keeps its full precision")
        .isEqualTo(IrPrecision.SOURCE_FULL);
  }

  /**
   * A class WITHOUT an annotated property is read the same way.
   *
   * <p>The other half of the promise: a file that analyses cleanly is unaffected. The accessors of
   * an unannotated property are still there, and the file still carries no problem.
   */
  @Test
  void aClassWithoutAnAnnotatedPropertyIsUnaffected() {
    TacFrontend.ParseResult result =
        support.parse(
            String.join(
                "\n", "package demo", "", "class Plain {", "    var value: String = \"x\"", "}"));

    assertThat(result.problems()).as("the file must be analysed: %s", result.problems()).isEmpty();
    assertThat(functionNamed(result, "Plain.getValue"))
        .as("the getter must be in the TAC: %s", result.functions())
        .isNotNull();
    assertThat(functionNamed(result, "Plain.setValue"))
        .as("the setter must be in the TAC: %s", result.functions())
        .isNotNull();
    assertThat(result.functions().stream().filter(f -> f.name().equals("Plain.<init>")).count())
        .as("the constructor must be in the TAC")
        .isEqualTo(1L);
  }

  // ------------------------------------------------------------------
  // The failure itself
  // ------------------------------------------------------------------

  /**
   * A file whose analysis fails is reported as degraded, and the loss leaves a receipt.
   *
   * <p><b>Why this test exists.</b> The front end must be TOTAL: a failure is a problem, never an
   * exception out of the front end. But a problem alone is not enough -- the file must not look
   * CLEAN, and the loss must be visible to the caller as a loss.
   *
   * <p>The failure is injected through the compile context: its module lookup throws, which is a
   * failure of the kind a front end cannot prevent -- the analysis of the file dies half way
   * through, and the declarations that were read before it are real functions of the program.
   *
   * <p>The assertions: nothing escapes the front end, the failure is reported, and it leaves a
   * PROGRAM-scope drop -- the receipt that says "this file is a lower bound", as opposed to a file
   * that was read and is clean.
   */
  @Test
  void aFileThatCannotBeAnalysedIsDegradedAndTheLossIsRecorded() {
    CompileContext failing = new FailingModuleLookup(support.context());

    TacFrontend.ParseResult[] parsed = new TacFrontend.ParseResult[1];
    assertThatCode(
            () ->
                parsed[0] =
                    support
                        .frontend()
                        .parse(
                            String.join("\n", "package demo", "", "fun read(): String = \"x\""),
                            support.sourceRoot().resolve("Test.kt"),
                            failing))
        .as("a frontend must be total: a failure is a problem, not a crash")
        .doesNotThrowAnyException();

    TacFrontend.ParseResult result = parsed[0];

    assertThat(result.problems())
        .as("the failure must be reported: %s", result.problems())
        .isNotEmpty();
    assertThat(result.ok()).as("a file that could not be analysed must not look clean").isFalse();

    assertThat(result.programDrops())
        .as("the loss must leave a receipt: %s", result.programDrops())
        .isNotEmpty();
    TacDrop drop = result.programDrops().get(0);
    assertThat(drop.scope())
        .as("the loss belongs to the file, not to one of its functions")
        .isEqualTo(TacDrop.Scope.PROGRAM);
    assertThat(drop.construct())
        .as("the receipt must carry a stable id, so a coverage report can group it")
        .isEqualTo("kotlin.file.incomplete");
  }

  // ------------------------------------------------------------------
  // Helpers
  // ------------------------------------------------------------------

  /** The function of that name, or {@code null}. */
  private static TacFunction functionNamed(TacFrontend.ParseResult result, String name) {
    for (TacFunction function : result.functions()) {
      if (name.equals(function.name())) {
        return function;
      }
    }
    return null;
  }

  /**
   * A compile context whose module lookup fails.
   *
   * <p>It is the injected failure of the degraded-file test: everything else is the real context,
   * so the front end sees a run it cannot refuse -- and the failure lands where a failure of the
   * analysis itself lands.
   */
  private static final class FailingModuleLookup implements CompileContext {

    /** The context everything but the module lookup is answered by. */
    private final CompileContext delegate;

    FailingModuleLookup(CompileContext delegate) {
      this.delegate = delegate;
    }

    @Override
    public List<Module> modules() {
      return delegate.modules();
    }

    @Override
    public List<Path> classpath() {
      return delegate.classpath();
    }

    @Override
    public SymbolTable symbols() {
      return delegate.symbols();
    }

    @Override
    public <T> T computeIfAbsent(String key, java.util.function.Function<String, T> factory) {
      return delegate.computeIfAbsent(key, factory);
    }

    @Override
    public String moduleOf(Path file) {
      throw new IllegalStateException("the module lookup failed");
    }

    @Override
    public void close() {
      // The delegate owns the context; this one only borrows it.
    }
  }
}
