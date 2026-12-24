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
package io.github.maijunsec.plumb.dfa.summary;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.maijunsec.plumb.dfa.config.ConfigLoader;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * A call may dispatch to the subclass's method, and only to the subclass the object really is.
 *
 * <h2>Why this test exists</h2>
 *
 * <p>A call names the receiver's STATIC type. The body that runs is the one the OBJECT's class
 * declares, so a lookup that only asks under the static type answers a question nobody asked: it
 * reports the base class's implementation for a call that ran the subclass's.
 *
 * <p>That cuts both ways, and the two errors are what this test pins down:
 *
 * <ul>
 *   <li>the lookup that never looks at the subclasses loses a real finding -- the subclass's
 *       tainted value never reaches the caller's sink;
 *   <li>the lookup that merges the WHOLE subtree reports a finding that is not there -- the
 *       subclass's tainted value reaches a sink whose receiver is an instance of a DIFFERENT
 *       subclass, whose own method returns a constant.
 * </ul>
 *
 * <h2>How the classes tell each other apart</h2>
 *
 * <p>Each class's summary carries a taint cause on a DIFFERENT formal: the child's on formal 0, the
 * unrelated class's on formal 1, the base's on none. A summary that mixes two classes' facts
 * therefore shows a cause the class it came from never had, and the assertions can say which class
 * answered the call.
 */
class CalleeSummaryKeysVirtualLookupTest {

  /** The base class: its method returns a constant, so its summary carries no taint. */
  private static final String BASE = "Base";

  /** The subclass that overrides the method and returns the environment. */
  private static final String CHILD = "Child";

  /** A class that shares the method's name but does NOT inherit from the base. */
  private static final String OTHER = "Other";

  /** The method the fixtures declare. */
  private static final String BARE = "run/0";

  /** The formal the child's taint comes back on. */
  private static final int CHILD_CAUSE = 0;

  /** The formal the unrelated class's taint comes back on. */
  private static final int OTHER_CAUSE = 1;

  private FunctionSummaryCache newCache() {
    return new FunctionSummaryCache(ConfigLoader.loadFromClasspath().tuning());
  }

  /** The hierarchy the fixtures describe: the child extends the base. */
  private static Map<String, String> hierarchy() {
    return Map.of(CHILD, BASE);
  }

  /** The reverse hierarchy the fixtures describe. */
  private static Map<String, List<String>> children() {
    return Map.of(BASE, List.of(CHILD));
  }

  /** A summary that carries no taint, the way a method that returns a constant does. */
  private static FunctionSummary cleanSummary() {
    return new FunctionSummary.Builder("clean").markHasBody().build();
  }

  /**
   * A cache holding the three classes' summaries.
   *
   * <p>The bare key is written too, the way the engine writes it, so that a lookup which falls
   * through to it finds one class's summary and not none.
   *
   * @return the cache
   */
  private FunctionSummaryCache cacheWithTheThreeClasses() {
    FunctionSummaryCache cache = newCache();
    cache.put(CalleeSummaryKeys.aliasKey(BASE, BARE), cleanSummary());
    cache.put(CalleeSummaryKeys.qualifiedKey(BASE, BARE), cleanSummary());
    for (String[] entry :
        new String[][] {
          {CHILD, String.valueOf(CHILD_CAUSE)}, {OTHER, String.valueOf(OTHER_CAUSE)}
        }) {
      FunctionSummary summary =
          new FunctionSummary.Builder(entry[0])
              .markHasBody()
              .recordReturnTaintCause(Integer.parseInt(entry[1]))
              .build();
      cache.put(CalleeSummaryKeys.aliasKey(entry[0], BARE), summary);
      cache.put(CalleeSummaryKeys.qualifiedKey(entry[0], BARE), summary);
    }
    cache.put(BARE, cleanSummary());
    return cache;
  }

  @Test
  @DisplayName("a receiver that is a subclass runs the subclass's method")
  void aReceiverThatIsASubclassRunsTheSubclasssMethod() {
    FunctionSummaryCache cache = cacheWithTheThreeClasses();

    CalleeSummaryKeys.Resolution resolution =
        CalleeSummaryKeys.lookupVirtual(
            cache, "Base.run/0", null, hierarchy(), children(), Set.of(CHILD));

    assertThat(resolution.summary().returnTaintCauses())
        .as(
            "the object is a Child, so the Child's method is the one that runs, and the taint it"
                + " returns has to reach the caller's sink")
        .containsExactly(CHILD_CAUSE);
  }

  @Test
  @DisplayName("a receiver that is the base class does not run the subclass's method")
  void aReceiverThatIsTheBaseClassDoesNotRunTheSubclasssMethod() {
    FunctionSummaryCache cache = cacheWithTheThreeClasses();

    CalleeSummaryKeys.Resolution resolution =
        CalleeSummaryKeys.lookupVirtual(
            cache, "Base.run/0", null, hierarchy(), children(), Set.of(BASE));

    assertThat(resolution.summary().returnTaintCauses())
        .as(
            "the object is a Base, so the base's method is the one that runs, and the subclass's"
                + " taint has no path to the sink")
        .isEmpty();
  }

  @Test
  @DisplayName("an unknown runtime type lets every subclass run the call")
  void anUnknownRuntimeTypeLetsEverySubclassRunTheCall() {
    FunctionSummaryCache cache = cacheWithTheThreeClasses();

    CalleeSummaryKeys.Resolution resolution =
        CalleeSummaryKeys.lookupVirtual(
            cache, "Base.run/0", null, hierarchy(), children(), Set.of());

    assertThat(resolution.summary().returnTaintCauses())
        .as(
            "the runtime type is unknown, so the call may dispatch to the Child, and the Child's"
                + " taint may reach the sink")
        .containsExactly(CHILD_CAUSE);
  }

  @Test
  @DisplayName("a call with no receiver dispatches on nothing")
  void aCallWithNoReceiverDispatchesOnNothing() {
    FunctionSummaryCache cache = cacheWithTheThreeClasses();

    CalleeSummaryKeys.Resolution resolution =
        CalleeSummaryKeys.lookupVirtual(cache, "Base.run/0", null, hierarchy(), children(), null);

    assertThat(resolution.summary().returnTaintCauses())
        .as(
            "a static method is not overridden, so the subclass's method cannot be what runs, and"
                + " its taint has no path to the sink")
        .isEmpty();
  }

  @Test
  @DisplayName("a class that does not inherit never takes part in the dispatch")
  void aClassThatDoesNotInheritNeverTakesPartInTheDispatch() {
    FunctionSummaryCache cache = cacheWithTheThreeClasses();

    CalleeSummaryKeys.Resolution narrow =
        CalleeSummaryKeys.lookupVirtual(
            cache, "Base.run/0", null, hierarchy(), children(), Set.of(CHILD));
    CalleeSummaryKeys.Resolution wide =
        CalleeSummaryKeys.lookupVirtual(
            cache, "Base.run/0", null, hierarchy(), children(), Set.of());

    assertThat(narrow.summary().returnTaintCauses())
        .as("the Child's own summary answers the call")
        .containsExactly(CHILD_CAUSE);
    assertThat(wide.summary().returnTaintCauses())
        .as(
            "the Other class shares the method's name but does not inherit from the base, so the"
                + " call cannot reach it and its taint is not part of the answer")
        .containsExactly(CHILD_CAUSE)
        .doesNotContain(OTHER_CAUSE);
  }

  @Test
  @DisplayName("the arity a signature declares counts the callee's own parameters")
  void theArityASignatureDeclaresCountsTheCalleesOwnParameters() {
    assertThat(CalleeSummaryKeys.declaredArityOf("Base.run/0")).isEqualTo(0);
    assertThat(CalleeSummaryKeys.declaredArityOf("Base.run/2")).isEqualTo(2);
    assertThat(CalleeSummaryKeys.declaredArityOf("Base.run")).isEqualTo(-1);
    assertThat(CalleeSummaryKeys.declaredArityOf(null)).isEqualTo(-1);
  }

  @Test
  @DisplayName("a signature that names no class names no class to dispatch on")
  void aSignatureThatNamesNoClassNamesNoClassToDispatchOn() {
    assertThat(CalleeSummaryKeys.ownerClassOf("Base.run/0")).isEqualTo("Base");
    assertThat(CalleeSummaryKeys.ownerClassOf("run/0")).isNull();
    assertThat(CalleeSummaryKeys.ownerClassOf(null)).isNull();
  }
}
