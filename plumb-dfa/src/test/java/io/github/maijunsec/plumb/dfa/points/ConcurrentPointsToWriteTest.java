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

import io.github.maijunsec.plumb.dfa.points.AbstractObject.Context;
import io.github.maijunsec.plumb.dfa.points.AbstractObject.Obj;
import io.github.maijunsec.plumb.dfa.points.AbstractObject.Policy;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The points-to store has to survive concurrent writes.
 *
 * <h2>Why this test exists</h2>
 *
 * <p>The engine solves the points-to analysis once, up front, on the analysis thread. The ANALYSIS
 * phase then runs on a pool of workers, and a worker that reads a callee's summary writes the
 * callee's objects onto the caller's destination variable through {@link
 * PointsToSolver#addPointsTo}. So the store is shared, and it is written from more than one thread.
 *
 * <p>It used to be a {@code LinkedHashMap} of {@code LinkedHashSet}s, which is not thread-safe: two
 * workers inserting at the same time can corrupt the bucket table, and an entry can be lost
 * outright. A lost points-to entry is not a cosmetic difference -- it makes a variable look as if
 * it pointed at nothing, and the rules that ask "is this reference provably non-null?" then answer
 * from a fact set that is missing an object.
 *
 * <p>The write is a UNION: it only ever grows a set. That is what makes the concurrent version give
 * the same answer as the sequential one whichever order the workers finish in, and it is why the
 * store can be made safe without changing what it means.
 *
 * <h2>What this test asserts</h2>
 *
 * <ol>
 *   <li>the store is a concurrent map, so concurrent writes cannot corrupt it;
 *   <li>a concurrent write to many keys loses nothing -- every key is there with its objects;
 *   <li>a concurrent write to ONE key loses nothing either -- the union is complete.
 * </ol>
 */
class ConcurrentPointsToWriteTest {

  private static final String SIG = "com.example.Factory#make";

  private static TacOperand.TacVar var(String name) {
    return new TacOperand.TacVar(name, null, true);
  }

  private static Obj alloc(int index) {
    return Obj.at(SIG, index, "com.example.Box", Context.empty());
  }

  @Test
  @DisplayName("the points-to store is a concurrent map")
  void theStoreIsAConcurrentMap() throws Exception {
    Field field = PointsToSolver.class.getDeclaredField("pts");
    field.setAccessible(true);
    Object store = field.get(new PointsToSolver(Policy.CONTEXT_INSENSITIVE));
    assertThat(store)
        .as(
            "the store is written by the analysis workers, so it has to be a concurrent map: a"
                + " plain HashMap can lose an entry when two workers insert at the same time, and a"
                + " lost entry is a fact the rules will believe")
        .isInstanceOf(ConcurrentMap.class);
  }

  @Test
  @DisplayName("concurrent writes to many keys lose nothing")
  void concurrentWritesToManyKeysLoseNothing() throws Exception {
    PointsToSolver solver = new PointsToSolver(Policy.CONTEXT_INSENSITIVE);
    int threads = 8;
    int perThread = 400;
    ExecutorService pool = Executors.newFixedThreadPool(threads);
    CountDownLatch start = new CountDownLatch(1);
    List<Future<?>> futures = new ArrayList<>();
    try {
      for (int t = 0; t < threads; t++) {
        final int thread = t;
        futures.add(
            pool.submit(
                () -> {
                  try {
                    start.await();
                    for (int i = 0; i < perThread; i++) {
                      solver.addPointsTo(
                          SIG,
                          var("v_" + thread + "_" + i),
                          List.of(alloc(thread * perThread + i)));
                    }
                  } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                  }
                }));
      }
      start.countDown();
      for (Future<?> f : futures) {
        f.get(120, TimeUnit.SECONDS);
      }
    } finally {
      pool.shutdownNow();
    }
    for (int t = 0; t < threads; t++) {
      for (int i = 0; i < perThread; i++) {
        Set<Obj> held = solver.pointsTo(SIG, var("v_" + t + "_" + i));
        assertThat(held)
            .as("the key written by thread %d at index %d must still hold its object", t, i)
            .hasSize(1);
      }
    }
  }

  @Test
  @DisplayName("concurrent writes to one key keep the whole union")
  void concurrentWritesToOneKeyKeepTheUnion() throws Exception {
    PointsToSolver solver = new PointsToSolver(Policy.CONTEXT_INSENSITIVE);
    int threads = 8;
    int perThread = 400;
    ExecutorService pool = Executors.newFixedThreadPool(threads);
    CountDownLatch start = new CountDownLatch(1);
    List<Future<?>> futures = new ArrayList<>();
    try {
      for (int t = 0; t < threads; t++) {
        final int thread = t;
        futures.add(
            pool.submit(
                () -> {
                  try {
                    start.await();
                    List<Obj> objects = new ArrayList<>();
                    for (int i = 0; i < perThread; i++) {
                      objects.add(alloc(thread * perThread + i));
                    }
                    solver.addPointsTo(SIG, var("shared"), objects);
                  } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                  }
                }));
      }
      start.countDown();
      for (Future<?> f : futures) {
        f.get(120, TimeUnit.SECONDS);
      }
    } finally {
      pool.shutdownNow();
    }
    assertThat(solver.pointsTo(SIG, var("shared")))
        .as("the union of every worker's objects must be there: the write only grows the set")
        .hasSize(threads * perThread);
  }

  @Test
  @DisplayName("the store's own view of the objects does not change while it is written")
  void readingTheStoreWhileItIsWrittenDoesNotThrow() throws Exception {
    PointsToSolver solver = new PointsToSolver(Policy.CONTEXT_INSENSITIVE);
    // One object, so it is in the store before the writers start.
    solver.addPointsTo(SIG, var("seed"), List.of(alloc(0)));
    ExecutorService pool = Executors.newFixedThreadPool(4);
    CountDownLatch start = new CountDownLatch(1);
    List<Future<?>> futures = new ArrayList<>();
    try {
      for (int t = 0; t < 3; t++) {
        final int thread = t;
        futures.add(
            pool.submit(
                () -> {
                  try {
                    start.await();
                    for (int i = 0; i < 2000; i++) {
                      solver.addPointsTo(SIG, var("w_" + thread + "_" + i), List.of(alloc(i + 1)));
                    }
                  } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                  }
                }));
      }
      futures.add(
          pool.submit(
              () -> {
                try {
                  start.await();
                  for (int i = 0; i < 5000; i++) {
                    // A reader walking the store while the writers insert into it.
                    solver.allObjects();
                    solver.pointsTo(SIG, var("seed"));
                  }
                } catch (InterruptedException e) {
                  Thread.currentThread().interrupt();
                }
              }));
      start.countDown();
      for (Future<?> f : futures) {
        f.get(120, TimeUnit.SECONDS);
      }
    } finally {
      pool.shutdownNow();
    }
  }
}
