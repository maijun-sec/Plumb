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
package io.github.maijunsec.plumb.dfa.points;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.maijunsec.plumb.dfa.points.AbstractObject.Policy;
import io.github.maijunsec.plumb.parser.JavaSourceParser;
import io.github.maijunsec.plumb.parser.ParsedSource;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import io.github.maijunsec.plumb.tac.ir.TacProgram;
import io.github.maijunsec.plumb.tac.translate.TacTranslator;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * A recursive call must reach ONE context, not one per level of the recursion.
 *
 * <h2>Why this matters</h2>
 *
 * <p>The solver used to build the context of a callee by APPENDING the call site to the CALLER's
 * context: {@code callerContext + callerSignature#index}. That shape looks like a deeper context
 * sensitivity, and on an acyclic program it behaves like one. On a RECURSIVE call it is unbounded:
 * the recursive call's context is the caller's context plus one element, so every level of the
 * recursion is a new context, every allocation site in it is a new abstract object, and the fact
 * space grows without limit.
 *
 * <p>The growth was measured, not inferred. A 37-line TypeScript function that recursed over an
 * array never finished; the same growth showed up as an {@code OutOfMemoryError} on a 68 KB PHP
 * file. Fourteen probes narrowed the trigger to a recursive function that allocates an array AND
 * writes into an object at a dynamic key: with the array branch alone it finished in under ten
 * seconds, with the dynamic-key write alone it finished in under ten seconds, and with both it did
 * not finish at all.
 *
 * <h2>What is pinned here</h2>
 *
 * <p>The context of a callee is a function of the CALL SITE ({@code callerSignature#index}) and of
 * nothing else. So a method that calls itself reaches the same context on every level of the
 * recursion, and the allocations inside it are the same allocations on every level. That is what
 * makes the recursion terminate, and it is also what 1-CFA means -- the semantics the solver's own
 * documentation already claimed.
 *
 * <p>The assertion is on the OBSERVABLE: every context the recursive method is analysed under has
 * ONE element -- the call site -- and never a chain of them. Under the old shape the solver
 * discovered a new context per level (up to its worklist cap), each level allocated its own array,
 * and the same query returned dozens of objects, each carrying a context that grew with the
 * recursion.
 */
class RecursiveCallContextBoundTest {

  @TempDir Path tmp;

  /**
   * A method that calls itself and allocates on the way down.
   *
   * <p>The allocation is the witness: an allocation is recorded per (allocation site, context), so
   * a method analysed in N contexts holds N distinct array objects, and the number of objects it
   * holds is a direct reading of how many contexts it was analysed in.
   */
  private static final String RECURSIVE =
      """
      class Recur {
        Object[] build(int n) {
          if (n <= 0) {
            return new Object[1];
          }
          Object[] head = new Object[n];
          Object[] tail = build(n - 1);
          return tail;
        }

        void main() {
          build(3);
        }
      }
      """;

  private TacProgram parse(String source, String name) throws Exception {
    Path f = tmp.resolve(name);
    Files.writeString(f, source);
    ParsedSource ps = new JavaSourceParser().parse(f);
    return new TacTranslator(ps).translate();
  }

  private TacOperand.TacVar var(TacProgram p, String fnName, String varName) {
    for (TacFunction fn : p.functions()) {
      if (fn.name() == null || !fn.name().equals(fnName)) continue;
      for (TacOperand.TacVar v : fn.locals()) {
        if (v.name().equals(varName)) return v;
      }
      for (TacOperand.TacVar v : fn.params()) {
        if (v.name().equals(varName)) return v;
      }
    }
    throw new AssertionError("no variable " + varName + " in " + fnName);
  }

  private String signatureOf(TacProgram p, String fnName) {
    for (TacFunction fn : p.functions()) {
      if (fn.name() != null && fn.name().equals(fnName)) return fn.signature();
    }
    throw new AssertionError("no function " + fnName);
  }

  @Test
  void aRecursiveCallReachesOneContextOnEveryLevel() throws Exception {
    TacProgram p = parse(RECURSIVE, "Recur.java");
    PointsToSolver solver = new PointsToSolver(Policy.CALL_SITE);
    solver.solve(p.functions());

    String buildSig = signatureOf(p, "build");
    TacOperand.TacVar head = var(p, "build", "head");

    Set<AbstractObject.Obj> objects = solver.pointsToAcrossContexts(buildSig, head);
    assertThat(objects).as("the method must allocate something").isNotEmpty();

    // The context a callee is analysed under is a function of the CALL SITE, so
    // it carries AT MOST ONE element: the call site. The method is also analysed
    // on its own -- the root analysis -- and that context carries none.
    //
    // When the context inherited the caller's, the element list grew by one per
    // call edge: a recursive call produced a context per level, every level was
    // a new context, and every allocation in it was a new abstract object.
    List<AbstractObject.Context> contexts = new ArrayList<>();
    for (AbstractObject.Obj object : objects) {
      contexts.add(object.context());
    }
    assertThat(contexts)
        .as("the context of a callee is the call site, not the caller's context")
        .allSatisfy(context -> assertThat(context.elements()).hasSizeLessThanOrEqualTo(1));
    assertThat(contexts)
        .as("the method must also be analysed in the context of the call sites that reach it")
        .anySatisfy(context -> assertThat(context.elements()).hasSize(1));

    // The method is analysed in the context of the call sites it is reached
    // from: the one in `main` and the one inside itself. Two contexts, whatever
    // depth the recursion reaches.
    assertThat(objects)
        .as(
            "a recursive method must be analysed in the contexts of its call sites, not one per"
                + " level")
        .hasSizeLessThanOrEqualTo(3);
  }

  @Test
  void theFactSpaceStaysBoundedOnARecursiveMethod() throws Exception {
    TacProgram p = parse(RECURSIVE, "RecurBounded.java");
    PointsToSolver solver = new PointsToSolver(Policy.CALL_SITE);
    solver.solve(p.functions());

    // Two allocation sites (`new Object[1]` and `new Object[n]`), each in the
    // contexts the method is analysed in. The count is a function of the
    // PROGRAM. Under the unbounded shape the recursive levels each contributed
    // their own pair, and the count grew with the solver's worklist instead.
    assertThat(solver.allObjects())
        .as("the number of abstract objects must be bounded by the program, not by the recursion")
        .hasSizeLessThanOrEqualTo(6);
  }
}
