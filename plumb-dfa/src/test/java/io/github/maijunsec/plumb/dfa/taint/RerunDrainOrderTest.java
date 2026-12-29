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

import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacType;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The re-analysis queue must be drained in a CANONICAL order.
 *
 * <h2>Why this test exists</h2>
 *
 * <p>When a {@code FIELDSTORE} populates the cross-function field taint for a field that another
 * function had already read, that function is queued for re-analysis: its first walk ran before the
 * field taint existed, so it missed the finding. The queue is a set of function OBJECTS, and a
 * {@link TacFunction} does not override {@code equals} or {@code hashCode} -- so the set ordered
 * its members by their IDENTITY hash, and the identity hash is a fresh number in every JVM run.
 *
 * <p>Two runs of the same sources therefore re-analysed the same functions in a different order,
 * and the findings those re-analyses produced came out in that order. It is not only cosmetic: a
 * re-analysis writes the cross-function field taint that a LATER re-analysis reads, so the order is
 * part of the answer.
 *
 * <p>Measured on a 200-file corpus, two sequential runs of the same sources produced the same 2 820
 * findings in a different sequence -- the difference was exactly the re-analysed functions.
 *
 * <h2>What the test pins</h2>
 *
 * <p>The drain order is a property of the PROGRAM (the declaring class and the signature), not of
 * the run. The test enqueues the same two functions in two different orders and asserts that both
 * drains come out in the same canonical order.
 */
public class RerunDrainOrderTest {

  @Test
  @DisplayName(
      "the re-analysis queue is drained in the canonical order, whatever order it filled in")
  void drainOrderIsCanonical() {
    TacFunction first = functionOfClass("Alpha", "run");
    TacFunction second = functionOfClass("Beta", "run");

    List<String> drainedFromOneOrder = new ArrayList<>();
    TaintedCheckerBase.requestRerun(second);
    TaintedCheckerBase.requestRerun(first);
    TaintedCheckerBase.drainRerunFns(
        (fn, ctx) -> drainedFromOneOrder.add(fn.enclosingClass()), null);

    List<String> drainedFromTheOther = new ArrayList<>();
    TaintedCheckerBase.requestRerun(first);
    TaintedCheckerBase.requestRerun(second);
    TaintedCheckerBase.drainRerunFns(
        (fn, ctx) -> drainedFromTheOther.add(fn.enclosingClass()), null);

    assertThat(drainedFromOneOrder).containsExactly("Alpha", "Beta");
    assertThat(drainedFromTheOther).containsExactly("Alpha", "Beta");
  }

  @Test
  @DisplayName("the queue is empty after the drain -- a function is not re-analysed twice")
  void drainEmptiesTheQueue() {
    TaintedCheckerBase.requestRerun(functionOfClass("Gamma", "run"));
    List<String> drained = new ArrayList<>();
    TaintedCheckerBase.drainRerunFns((fn, ctx) -> drained.add(fn.enclosingClass()), null);
    assertThat(drained).containsExactly("Gamma");

    List<String> secondDrain = new ArrayList<>();
    TaintedCheckerBase.drainRerunFns((fn, ctx) -> secondDrain.add(fn.enclosingClass()), null);
    assertThat(secondDrain).isEmpty();
  }

  /** A function of the named class, with the identity the engine keys its summaries by. */
  private static TacFunction functionOfClass(String enclosingClass, String method) {
    return new TacFunction(
        method,
        method + "():void",
        TacType.VOID,
        List.of(),
        List.of(),
        List.of(),
        List.of(),
        List.of(),
        java.util.Map.of(),
        java.util.Map.of(),
        enclosingClass);
  }
}
