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
package io.github.maijunsec.plumb.dfa.taint;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.maijunsec.plumb.dfa.points.AbstractObject;
import io.github.maijunsec.plumb.dfa.points.AbstractObject.Policy;
import io.github.maijunsec.plumb.dfa.points.PointsToSolver;
import io.github.maijunsec.plumb.parser.JavaSourceParser;
import io.github.maijunsec.plumb.parser.ParsedSource;
import io.github.maijunsec.plumb.tac.ir.TacAccessPath;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import io.github.maijunsec.plumb.tac.ir.TacProgram;
import io.github.maijunsec.plumb.tac.ir.TacType;
import io.github.maijunsec.plumb.tac.translate.TacTranslator;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * A location inside an object is named by the path that REACHES it.
 *
 * <p><b>Why this test exists.</b> The receiver of a field access is often the result of ANOTHER
 * field read: in {@code outer.inner.cmd} the receiver of {@code .cmd} is whatever {@code
 * outer.inner} produced. Whether that value has an object identity depends on whether anything ever
 * WROTE the field -- and when nothing did, the location had no name at all. The write landed in one
 * slot and the read looked in another, and the value written was never read back.
 *
 * <p>The base path is the name that does not need the missing identity: the base object's own path,
 * then the field. The intermediate value's identity is irrelevant to it -- what matters is WHICH
 * object holds the field, and the base path says exactly that.
 *
 * <p><b>What these tests pin.</b> The two ends of one location name the SAME path, and the path is
 * the base object's path extended by the fields. The negative cases matter as much: a receiver the
 * engine knows nothing about must still yield NO path, because a fabricated path claims a location
 * the engine cannot justify.
 */
@DisplayName("Taint: a field read names the location by the path that reaches it")
class AccessPathBasePathTest {

  private static final String SIG = "com.example.Runner#run";

  /**
   * A nested field whose intermediate value is NEVER written.
   *
   * <p>{@code Outer.inner} has no initialiser, so nothing ever assigns it: the solver cannot say
   * which object the field holds, and this is exactly the shape that leaves a nested field read
   * without a name. The shape appears in three of the languages the engine reads -- a struct field
   * that is a value rather than a reference, a constructor whose initialiser runs without the
   * object, and a side car that does not lower the constructor at all.
   */
  private static final String NESTED_FIELD =
      """
      class Inner {
        String cmd;
      }
      class Outer {
        Inner inner;
      }
      class Runner {
        void run() throws Exception {
          Outer outer = new Outer();
          outer.inner.cmd = System.getenv("CMD");
          Runtime.getRuntime().exec(outer.inner.cmd);
        }
      }
      """;

  @Test
  @DisplayName("the write and the read of one nested field name ONE location")
  void theWriteAndTheReadOfOneNestedFieldNameOneLocation() throws Exception {
    TacProgram program = translate(NESTED_FIELD);
    PointsToSolver solver = new PointsToSolver(Policy.CONTEXT_INSENSITIVE);
    solver.solve(program.functions());

    TacFunction runner = functionNamed(program, "run");
    TacInstruction write = instructionFor(runner, TacInstruction.Kind.FIELDSTORE, "cmd");
    TacInstruction read = instructionFor(runner, TacInstruction.Kind.FIELDLOAD, "cmd");
    assertThat(write).as("the write of the nested field").isNotNull();
    assertThat(read).as("the read of the nested field").isNotNull();

    List<TacAccessPath> writePaths = pathsOf(solver, runner, write);
    List<TacAccessPath> readPaths = pathsOf(solver, runner, read);

    assertThat(writePaths).as("the write's location").hasSize(1);
    assertThat(readPaths).as("the read's location").hasSize(1);
    assertThat(writePaths.get(0))
        .as(
            "the two ends of the path must name ONE location -- two names for one location is how"
                + " the value written is lost")
        .isEqualTo(readPaths.get(0));
  }

  @Test
  @DisplayName("the location is the base object's path extended by the fields")
  void theLocationIsTheBaseObjectsPathExtendedByTheFields() throws Exception {
    TacProgram program = translate(NESTED_FIELD);
    PointsToSolver solver = new PointsToSolver(Policy.CONTEXT_INSENSITIVE);
    solver.solve(program.functions());

    TacFunction runner = functionNamed(program, "run");
    TacInstruction write = instructionFor(runner, TacInstruction.Kind.FIELDSTORE, "cmd");

    List<TacAccessPath> paths = pathsOf(solver, runner, write);
    TacAccessPath path = paths.get(0);

    assertThat(path.depth()).as("the base object and the two fields").isEqualTo(2);
    assertThat(path.selectors())
        .as("the fields the path walks")
        .containsExactly(new TacAccessPath.Reference("inner"), new TacAccessPath.Reference("cmd"));

    TacOperand.TacVar outer = localNamed(runner, "outer");
    assertThat(outer).as("the base variable").isNotNull();
    assertThat(path.root())
        .as(
            "the root is the base OBJECT's identity, not the variable's name -- the name would"
                + " merge two objects that the path keeps apart")
        .isNotEqualTo("outer");
    assertThat(solver.pointsToAcrossContexts(runner.signature(), outer))
        .as("the base object the solver knows")
        .isNotEmpty();
    assertThat(path.root())
        .as("the root is the base object's allocation identity")
        .isEqualTo(
            solver.pointsToAcrossContexts(runner.signature(), outer).iterator().next().label());
  }

  @Test
  @DisplayName("a receiver the engine knows nothing about still yields no path")
  void aReceiverTheEngineKnowsNothingAboutStillYieldsNoPath() {
    PointsToSolver solver = new PointsToSolver(Policy.CONTEXT_INSENSITIVE);

    List<TacAccessPath> paths = AccessPathBuilder.fieldPaths(solver, SIG, var("h"), "data");

    assertThat(paths)
        .as(
            "no object and no definition means no location -- a fabricated path would claim a"
                + " location the engine cannot justify, and the caller keeps the coarse behaviour")
        .isEmpty();
  }

  @Test
  @DisplayName("a parameter is not a definition, so it names no base path")
  void aParameterIsNotADefinitionSoItNamesNoBasePath() {
    PointsToSolver solver = new PointsToSolver(Policy.CONTEXT_INSENSITIVE);
    AbstractObject.Obj base =
        AbstractObject.Obj.at(SIG, 0, "com.example.Box", AbstractObject.Context.empty());
    solver.addPointsTo(SIG, var("other"), List.of(base));

    // A parameter named "h", and a LOCAL of the same name that a field read assigns. The
    // local's definition is the one that must NOT be used: the parameter's value comes from
    // the caller, so this function cannot say which object it holds.
    TacFunction fn =
        new TacFunction(
            "run",
            SIG,
            TacType.VOID,
            List.of(var("h")),
            List.of(var("h"), var("other"), var("t")),
            List.of(
                TacInstruction.builder(TacInstruction.Kind.FIELDLOAD)
                    .dest(var("h"))
                    .lhs1(var("other"))
                    .fieldName("data")
                    .build(),
                TacInstruction.builder(TacInstruction.Kind.FIELDLOAD)
                    .dest(var("t"))
                    .lhs1(var("h"))
                    .fieldName("cmd")
                    .build()));

    List<TacAccessPath> paths =
        AccessPathBuilder.fieldPaths(solver, fn.signature(), var("h"), "cmd", fn, null);

    assertThat(paths)
        .as(
            "the value of a parameter comes from the caller, so this function cannot say which"
                + " object it holds -- naming one would invent a location")
        .isEmpty();
  }

  // ---- helpers -------------------------------------------------------------------------------

  /**
   * The paths of the location a field instruction names.
   *
   * @param solver the points-to solver
   * @param fn the function the instruction is in
   * @param ins the field instruction
   * @return the paths
   */
  private static List<TacAccessPath> pathsOf(
      PointsToSolver solver, TacFunction fn, TacInstruction ins) {
    TacOperand.TacVar receiver = (TacOperand.TacVar) ins.lhs1;
    return AccessPathBuilder.fieldPaths(solver, fn.signature(), receiver, ins.fieldName, fn, ins);
  }

  private static TacProgram translate(String source) throws Exception {
    Path dir = Files.createTempDirectory("access-path-base-test");
    Path file = dir.resolve("Runner.java");
    Files.writeString(file, source);
    ParsedSource ps = new JavaSourceParser().parse(file);
    return new TacTranslator(ps).translate();
  }

  private static TacFunction functionNamed(TacProgram program, String simpleName) {
    for (TacFunction fn : program.functions()) {
      if (simpleName.equals(fn.name())) {
        return fn;
      }
    }
    return null;
  }

  /**
   * The first instruction of a kind that touches a field.
   *
   * @param fn the function
   * @param kind the instruction kind
   * @param fieldName the field's name
   * @return the instruction, or {@code null} when there is none
   */
  private static TacInstruction instructionFor(
      TacFunction fn, TacInstruction.Kind kind, String fieldName) {
    for (TacInstruction ins : fn.instructions()) {
      if (ins.kind != kind) {
        continue;
      }
      if (fieldName.equals(ins.fieldName)) {
        return ins;
      }
    }
    return null;
  }

  private static TacOperand.TacVar localNamed(TacFunction fn, String name) {
    for (TacOperand local : fn.locals()) {
      if (local instanceof TacOperand.TacVar v && name.equals(v.name())) {
        return v;
      }
    }
    return null;
  }

  private static TacOperand.TacVar var(String name) {
    return new TacOperand.TacVar(name, null, true);
  }
}
