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
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The upward walk follows the hierarchy as a GRAPH, not as one chain.
 *
 * <h2>Why this test exists</h2>
 *
 * <p>The hierarchy table holds ONE parent per class -- the class it extends -- and the upward walks
 * followed that single chain. A class that extends a class AND implements an interface has TWO
 * supertypes and one slot, so the interface was on no chain the walk could follow: the method the
 * interface declares was invisible, the lookup fell through to the bare key (the one key every
 * class of that method name shares), and the value the interface's method returned never reached
 * the caller's sink.
 *
 * <h2>What the edge set adds</h2>
 *
 * <p>The program already keeps every edge; the walks simply were not given it. With the edge set
 * the walk asks under EVERY supertype, and follows each of them -- so it reaches the interface, and
 * the interface's own supertypes, not only the class the slot names.
 *
 * <p><b>The old forms stay.</b> The calls that have no edge set walk the chain they always walked,
 * so a caller that does not know about interfaces keeps its old answer.
 *
 * <h2>How the fixtures tell the classes apart</h2>
 *
 * <p>Each class's summary carries a taint cause on a DIFFERENT formal: the interface's on formal 0,
 * the base's on formal 1, and the bare key's on formal 2. A summary that mixes two classes' facts
 * therefore shows a cause the class it came from never had, and the assertions can say which class
 * answered the call.
 */
class CalleeSummaryKeysGraphWalkTest {

  /** The method the fixtures declare. */
  private static final String BARE = "run/0";

  /** The class the child extends. */
  private static final String BASE = "Base";

  /** The interface the child implements. */
  private static final String RUNNER = "Runner";

  /** The class that extends the base and implements the interface. */
  private static final String IMPL = "Impl";

  /** The formal the interface's taint comes back on. */
  private static final int RUNNER_CAUSE = 0;

  /** The formal the base's taint comes back on. */
  private static final int BASE_CAUSE = 1;

  /** The formal the bare key's taint comes back on. */
  private static final int BARE_CAUSE = 2;

  private FunctionSummaryCache newCache() {
    return new FunctionSummaryCache(ConfigLoader.loadFromClasspath().tuning());
  }

  /** The parent slot the fixtures describe: the child extends the base. */
  private static Map<String, String> parents() {
    return Map.of(IMPL, BASE);
  }

  /**
   * The edge set the fixtures describe: the child extends the base AND implements the interface.
   */
  private static Map<String, List<String>> edges() {
    return Map.of(IMPL, List.of(BASE, RUNNER));
  }

  /**
   * A cache holding the interface's summary and the bare key's.
   *
   * <p>The base declares NO method: that is the shape the defect is about -- the class inherits a
   * method from the interface and from nothing else. The bare key is there to be the wrong answer:
   * the engine publishes it under the name that names no class, and a lookup that falls through to
   * it gets somebody else's facts.
   *
   * @return the cache
   */
  private FunctionSummaryCache cacheWithTheInterfaceAndTheBareKey() {
    FunctionSummaryCache cache = newCache();
    put(cache, RUNNER, RUNNER_CAUSE);
    put(cache, null, BARE_CAUSE);
    return cache;
  }

  /**
   * A cache holding the base's summary and the interface's.
   *
   * <p>Both declare the method, so the question is which one answers -- and the answer is the
   * nearer supertype, the class the child extends.
   *
   * @return the cache
   */
  private FunctionSummaryCache cacheWithTheBaseAndTheInterface() {
    FunctionSummaryCache cache = newCache();
    put(cache, BASE, BASE_CAUSE);
    put(cache, RUNNER, RUNNER_CAUSE);
    return cache;
  }

  /**
   * Publishes a summary under the two spellings a class's method is stored under.
   *
   * @param cache the cache to publish into
   * @param className the declaring class, or null for the bare key
   * @param cause the formal the taint comes back on
   */
  private static void put(FunctionSummaryCache cache, String className, int cause) {
    FunctionSummary summary =
        new FunctionSummary.Builder(className == null ? "bare" : className)
            .markHasBody()
            .recordReturnTaintCause(cause)
            .build();
    cache.put(className == null ? BARE : CalleeSummaryKeys.aliasKey(className, BARE), summary);
    cache.put(className == null ? BARE : CalleeSummaryKeys.qualifiedKey(className, BARE), summary);
  }

  @Test
  @DisplayName("a class that extends a base and implements an interface is asked under both")
  void aClassThatExtendsABaseAndImplementsAnInterfaceIsAskedUnderBoth() {
    List<String> keys = CalleeSummaryKeys.keysFor(IMPL + "." + BARE, null, parents(), edges());

    assertThat(keys)
        .as(
            "the class inherits from two supertypes, and the method it inherits may be declared by"
                + " either of them -- so the candidates have to ask under both")
        .contains(CalleeSummaryKeys.qualifiedKey(BASE, BARE))
        .contains(CalleeSummaryKeys.qualifiedKey(RUNNER, BARE));
  }

  @Test
  @DisplayName("a caller with no edge set walks the chain it always walked")
  void aCallerWithNoEdgeSetWalksTheChainItAlwaysWalked() {
    List<String> keys = CalleeSummaryKeys.keysFor(IMPL + "." + BARE, null, parents());

    assertThat(keys)
        .as(
            "the interface edge is not in the parent slot, so a caller that does not know about"
                + " edges cannot see it -- and its answer stays the old one")
        .contains(CalleeSummaryKeys.qualifiedKey(BASE, BARE))
        .doesNotContain(CalleeSummaryKeys.qualifiedKey(RUNNER, BARE));
  }

  @Test
  @DisplayName("the summary the interface declares is the one that answers the call")
  void theSummaryTheInterfaceDeclaresIsTheOneThatAnswersTheCall() {
    FunctionSummaryCache cache = cacheWithTheInterfaceAndTheBareKey();

    CalleeSummaryKeys.Resolution resolution =
        CalleeSummaryKeys.lookup(cache, IMPL + "." + BARE, null, parents(), edges());

    assertThat(resolution.summary().returnTaintCauses())
        .as(
            "the method the call names is declared by the interface, and only the edge set names"
                + " it -- so its taint is what reaches the caller's sink, and not the bare key's")
        .containsExactly(RUNNER_CAUSE);
  }

  @Test
  @DisplayName("the base class's method wins over the interface's")
  void theBaseClasssMethodWinsOverTheInterfaces() {
    FunctionSummaryCache cache = cacheWithTheBaseAndTheInterface();

    CalleeSummaryKeys.Resolution resolution =
        CalleeSummaryKeys.lookup(cache, IMPL + "." + BARE, null, parents(), edges());

    assertThat(resolution.summary().returnTaintCauses())
        .as(
            "both supertypes declare the method, and the class the child EXTENDS is the nearer one"
                + " -- so its method is the one that runs, the way the language itself resolves it")
        .containsExactly(BASE_CAUSE);
  }

  @Test
  @DisplayName("the walk follows the interface's own supertypes")
  void theWalkFollowsTheInterfacesOwnSupertypes() {
    Map<String, List<String>> deep = Map.of(IMPL, List.of(BASE, RUNNER), RUNNER, List.of("Marker"));

    List<String> keys = CalleeSummaryKeys.keysFor(IMPL + "." + BARE, null, parents(), deep);

    assertThat(keys)
        .as(
            "the hierarchy is a graph, not a fan-out of one level: the interface's own supertype is"
                + " a supertype of the class as well")
        .contains(CalleeSummaryKeys.qualifiedKey("Marker", BARE));
  }

  @Test
  @DisplayName("a class's supertypes are the base and the interface beside it")
  void aClasssSupertypesAreTheBaseAndTheInterfaceBesideIt() {
    assertThat(CalleeSummaryKeys.supertypesOf(IMPL, parents(), edges()))
        .as(
            "the parent slot names the base and the edge set names the interface, and both are"
                + " asked")
        .containsExactly(BASE, RUNNER);
  }

  @Test
  @DisplayName("a class with no supertypes has none")
  void aClassWithNoSupertypesHasNone() {
    assertThat(CalleeSummaryKeys.supertypesOf("Plain", parents(), edges())).isEmpty();
    assertThat(CalleeSummaryKeys.supertypesOf(null, parents(), edges())).isEmpty();
  }
}
