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

import io.github.maijunsec.plumb.parser.JavaSourceParser;
import io.github.maijunsec.plumb.parser.ParsedSource;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import io.github.maijunsec.plumb.tac.ir.TacProgram;
import io.github.maijunsec.plumb.tac.translate.TacTranslator;
import java.lang.reflect.Field;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The copy-equivalence structure must be READ-ONLY once it has been built.
 *
 * <h2>Why this test exists</h2>
 *
 * <p>One {@code CopyEquivalence} is installed on the analysis context, and every analysis worker
 * reads it. The engine runs the analysis on a pool of workers, so a query that WRITES to the
 * structure is a concurrent write from several threads.
 *
 * <p>The structure is a union-find over {@code (function, variable)} pairs, and the classic
 * union-find query shortens the path it walks. That is what made it write: the query compressed the
 * path, so asking a question changed the structure. And a {@code HashMap} does not survive
 * concurrent writes -- two workers compressing different paths at the same time can leave a node
 * pointing at the wrong root, and two classes that were never related then look like one class.
 *
 * <p>That is not a cosmetic difference. "These two names are the same reference" is what lets a
 * null guard on one name silence a dereference of another, so a class merged by accident silences a
 * finding that was real.
 *
 * <h2>What the queries actually wrote</h2>
 *
 * <p>The forest this class builds is flat -- a union always links one root to another -- so the
 * path compression had nothing to shorten, and the write that remained was the one the query made
 * for a node it had never seen: the query ADDED that node to the map. A query about a variable the
 * analysis never saw therefore changed the structure, and did so from whichever worker asked.
 *
 * <p>The fix is to answer the query with a read: the forest is fully compressed while it is still
 * single-threaded, and the query path never touches the map again.
 */
class CopyEquivalenceReadOnlyTest {

  @TempDir Path tmp;

  /**
   * A function whose assignments form a chain: {@code c = b; b = a;}.
   *
   * <p>All three names are one reference, which is the case the rule asks about: a guard on one
   * name has to decide whether it covers another.
   */
  private static final String CHAIN =
      """
      class Chain {
        void go(Object a) {
          Object b = a;
          Object c = b;
        }
      }
      """;

  private static final String SIG = "go(Object):void";

  private TacProgram parse(String source, String name) throws Exception {
    Path f = tmp.resolve(name);
    Files.writeString(f, source);
    ParsedSource ps = new JavaSourceParser().parse(f);
    return new TacTranslator(ps).translate();
  }

  private TacOperand.TacVar var(TacProgram p, String varName) {
    for (TacFunction fn : p.functions()) {
      if (!fn.name().equals("go")) continue;
      for (TacOperand.TacVar v : fn.locals()) {
        if (v.name().equals(varName)) return v;
      }
      for (TacOperand.TacVar v : fn.params()) {
        if (v.name().equals(varName)) return v;
      }
    }
    throw new AssertionError("no variable " + varName);
  }

  /** The union-find's internal links, rendered so two snapshots can be compared. */
  private static Map<String, String> links(CopyEquivalence eq) throws Exception {
    Field field = CopyEquivalence.class.getDeclaredField("parent");
    field.setAccessible(true);
    Map<?, ?> parent = (Map<?, ?>) field.get(eq);
    Map<String, String> out = new LinkedHashMap<>();
    for (Map.Entry<?, ?> entry : parent.entrySet()) {
      out.put(String.valueOf(entry.getKey()), String.valueOf(entry.getValue()));
    }
    return out;
  }

  @Test
  @DisplayName("asking about a name the analysis never saw does not change the structure")
  void aQueryDoesNotAddToTheStructure() throws Exception {
    TacProgram p = parse(CHAIN, "Chain.java");
    CopyEquivalence eq = CopyEquivalence.of(p.functions());
    TacOperand.TacVar ghost = new TacOperand.TacVar("never_seen", null, true);

    Map<String, String> before = links(eq);
    // The contract says a name the analysis never saw forms a singleton class. Answering that
    // question must not be a reason to change the structure.
    assertThat(eq.classOf(SIG, ghost))
        .as("a name the analysis never saw is its own class")
        .isEmpty();
    Map<String, String> after = links(eq);

    assertThat(after)
        .as(
            "the union-find is shared by every analysis worker, so a query that writes to it is a"
                + " concurrent write: a HashMap does not survive that, and a node left pointing at"
                + " the wrong root merges two classes that were never related")
        .isEqualTo(before);
  }

  @Test
  @DisplayName("asking about a name the analysis did see does not change the structure")
  void aKnownQueryDoesNotRewriteTheStructure() throws Exception {
    TacProgram p = parse(CHAIN, "Chain.java");
    CopyEquivalence eq = CopyEquivalence.of(p.functions());

    Map<String, String> before = links(eq);
    var cls = eq.classOf(SIG, var(p, "c"));
    Map<String, String> after = links(eq);

    assertThat(cls)
        .as(
            "the fixture must actually put the three names in one class, or the comparison below"
                + " is vacuous")
        .hasSize(3);
    assertThat(after).as("the structure is read-only after it is built").isEqualTo(before);
  }

  @Test
  @DisplayName("asking the same question many times does not change the structure")
  void repeatedQueriesDoNotRewriteTheStructure() throws Exception {
    TacProgram p = parse(CHAIN, "Chain.java");
    CopyEquivalence eq = CopyEquivalence.of(p.functions());
    Map<String, String> before = links(eq);
    for (int i = 0; i < 50; i++) {
      eq.classOf(SIG, var(p, "c"));
      eq.sameReference(SIG, var(p, "a"), var(p, "b"));
      eq.sameReference(SIG, var(p, "a"), var(p, "c"));
      eq.classOf(SIG, new TacOperand.TacVar("never_seen", null, true));
    }
    assertThat(links(eq)).as("the structure is read-only after it is built").isEqualTo(before);
  }

  @Test
  @DisplayName("concurrent readers all see the same class")
  void concurrentReadersAgree() throws Exception {
    TacProgram p = parse(CHAIN, "Chain.java");
    CopyEquivalence eq = CopyEquivalence.of(p.functions());
    int threads = 8;
    ExecutorService pool = Executors.newFixedThreadPool(threads);
    CountDownLatch start = new CountDownLatch(1);
    AtomicBoolean changed = new AtomicBoolean(false);
    List<Future<?>> futures = new ArrayList<>();
    try {
      for (int t = 0; t < threads; t++) {
        futures.add(
            pool.submit(
                () -> {
                  try {
                    start.await();
                    for (int i = 0; i < 500; i++) {
                      if (eq.classOf(SIG, var(p, "c")).size() != 3) {
                        changed.set(true);
                      }
                    }
                  } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                  }
                }));
      }
      start.countDown();
      for (Future<?> f : futures) {
        f.get(60, TimeUnit.SECONDS);
      }
    } finally {
      pool.shutdownNow();
    }
    assertThat(changed.get())
        .as(
            "every reader must see the same class: a class that changes under a reader means the"
                + " structure was being rewritten while it was read")
        .isFalse();
  }
}
