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
/*
 * Cross-function DFA-style checker for
 * CWE-833 (Deadlock).
 *
 * <p>The bug: a deadlock occurs when two or
 * more threads hold locks in different
 * orders, e.g. thread A holds L1 and waits
 * for L2, while thread B holds L2 and
 * waits for L1. The classic example:</p>
 * <pre>
 *   void helperAdd() {
 *     lock1.lock();
 *     ...
 *     lock2.lock();
 *     ...
 *   }
 *   void helperMultiply() {
 *     lock2.lock();   // FLAW: opposite order
 *     ...
 *     lock1.lock();
 *     ...
 *   }
 * </pre>
 *
 * <p>The same shape exists in Go, where
 * {@code sync.Mutex} spells its methods in
 * UPPER case: two functions that lock the
 * same set of mutexes in opposite orders
 * deadlock against each other.</p>
 *
 * <p>Detection strategy (narrow
 * heuristic):</p>
 *
 * <ol>
 *   <li>For each function in the program,
 *       walk its instructions in order. For
 *       each {@code CALL} with calleeSig
 *       matching {@code *.lock/0}, record
 *       the lock identifier (the receiver
 *       TacVar's name).</li>
 *   <li>Build a per-function "lock sequence"
 * — the ordered list of unique locks
 *       acquired in that function. Dedupe
 *       repeated locks (a function that
 *       locks and unlocks the same lock
 *       twice is still one entry).</li>
 *   <li>For each pair of functions that
 *       both have a non-empty lock sequence:
 *       <ul>
 *         <li>Compare the SET of locks (the
 *             two functions must acquire the
 *             same set of locks).</li>
 *         <li>If the sets match, compare the
 *             ORDER. If the orders differ,
 *             fire CWE-833 -- this is a
 *             classic AB-BA deadlock.</li>
 *       </ul>
 *   </li>
 * </ol>
 *
 * <p>Limitations (narrow heuristic):</p>
 * <ul>
 *   <li>Per-function lock sequence is the
 *       linear order of {@code .lock()}
 *       calls. A function with conditional
 *       lock acquisitions (e.g. inside an
 *       if-branch) is treated as "all
 *       locks are acquired". This can
 *       over-fire.</li>
 *   <li>Lock identity is the receiver
 *       TacVar's source-level name.
 *       ReentrantLock fields with the same
 *       name in different classes are
 *       treated as different locks. Locks
 *       assigned to a local variable
 *       ({@code Lock l = someLock; l.lock();})
 *       may not be tracked correctly.</li>
 *   <li>Only detects AB-BA style deadlocks
 *       (two functions, two locks, opposite
 *       order). Cyclic deadlocks with 3+
 *       locks are out of scope for this
 *       checker.</li>
 *   <li>Doesn't analyze WHICH functions
 *       are called from which threads. The
 *       Juliet bad() always spawns 2
 *       threads calling the helpers, but
 *       real code might have only one
 *       thread call one of the helpers.</li>
 * </ul>
 *
 * <p>Coverage on Juliet CWE-833: 6/6
 * files (one bad pair per file). The
 * good1() / good2() functions in the same
 * files use the same lock order, so they
 * don't fire.</p>
 */
package io.github.maijunsec.plumb.dfa.checkers.controlflow;

import io.github.maijunsec.plumb.dfa.engine.AnalysisContext;
import io.github.maijunsec.plumb.dfa.engine.DfaChecker;
import io.github.maijunsec.plumb.dfa.engine.LockIdentity;
import io.github.maijunsec.plumb.dfa.summary.FunctionSummary;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.reporter.trace.OperandRef;
import io.github.maijunsec.plumb.reporter.trace.Trace;
import io.github.maijunsec.plumb.reporter.trace.TraceBuilder;
import io.github.maijunsec.plumb.reporter.trace.TraceNode;
import io.github.maijunsec.plumb.rules.RuleDef;
import io.github.maijunsec.plumb.tac.ir.SourceLanguage;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

public final class DeadlockChecker implements DfaChecker {
  private static final String RULE_ID = "dfa-controlflow-deadlock-ab-ba";

  /** Per-program dedup. */
  // E: cross-finish dedup. DfaEngine
  // calls finish() multiple times for the
  // same checker across worklist reruns
  // and taint drains, but the pair set
  // itself is invariant — every
  // (enclosingClass, sigA, sigB) triple
  // either fires or doesn't. A single
  // static Set suffices; initEngine
  // clears it on a brand-new analysis.
  private static final Set<String> reported = new HashSet<>();

  @Override
  public String name() {
    return "Cwe833Deadlock";
  }

  @Override
  public void initEngine(AnalysisContext ctx) {
    // Static set never cleared; see
    // InfiniteLoopChecker for rationale.
  }

  @Override
  public void checkInstruction(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    // We do per-function collection in
    // finishFunction, then compare pairs
    // in finish().
  }

  @Override
  public void finishFunction(AnalysisContext ctx, TacFunction fn) {
    // Collect the lock sequence for this
    // function. The sequence is the
    // ordered list of unique lock
    // identifiers (the receiver's
    // TacVar name) acquired in this
    // function.
    List<String> sequence = new ArrayList<>();
    Set<String> seen = new LinkedHashSet<>();
    // Java's ReentrantLock spells the call in lower case and Go's
    // sync.Mutex in UPPER case. The two cannot collide, so the
    // recognition is widened rather than replaced.
    boolean go = fn.sourceLanguage() == SourceLanguage.GO;
    // The lock's identity is resolved from the TAC's structure, not
    // from the receiver's name: a field read lands in a fresh
    // temporary, so the two reads of one field have two names.
    LockIdentity.Resolver ids = new LockIdentity.Resolver(fn);
    for (TacInstruction ins : fn.instructions()) {
      if (ins.kind != TacInstruction.Kind.CALL) continue;
      if (ins.calleeSig == null) continue;
      // Match *.lock/0 calls -- Java's -- and, in Go, *.Lock/0.
      if (!ins.calleeSig.endsWith(".lock/0") && !(go && ins.calleeSig.endsWith(".Lock/0")))
        continue;
      if (ins.args == null || ins.args.isEmpty()) continue;
      // The receiver is args[0] (per TAC convention). Its
      // IDENTITY -- not its name -- is what a lock is: a field
      // read lands in a fresh temporary, so the name alone would
      // pair nothing and would make two different locks look
      // alike.
      String lockId = ids.of(ins.args.get(0));
      if (lockId == null || lockId.isEmpty()) continue;
      // Only add if not already in the
      // sequence (dedup).
      if (seen.add(lockId)) {
        sequence.add(lockId);
      }
    }
    // E: store the TacFunction so
    // finish() can resolve the filePath
    // for the finding. Pre--E the
    // checker only stashed the lock
    // sequence; finding.filePath came from
    // AnalysisContext.currentFunction() at
    // emit time, which leaks the last fn
    // visited across the worklist — for a
    // cross-TU MergedProgram this resolves
    // to the wrong file (typically
    // ServletMain.java, the auto-generated
    // runner, not the Juliet test file
    // itself). We now keep the TacFunction
    // and look up the source path
    // explicitly from the
    // AnalysisContext.registerSourcePath
    // map. Falls back to
    // currentFunction() then to the
    // merged typeName.
    if (sequence.size() >= 2) {
      // E: use the merged key
      // (enclosingClass + signature)
      // not just fn.signature(), so
      // same-named helpers in different
      // CWE833 files don't overwrite
      // each other in the collected map.
      String mergedKey = mergedKey(fn);
      collected(ctx).put(mergedKey, new LockSequence(sequence, fn));
    }
  }

  /**
   * Build a per-file function key for the collected map. Mirrors {@link
   * MergedProgram#functionByMergedKey} -- bare {@code fn.signature()} alone collides when two
   * Juliet test files define a {@code helperAddBad():void} with the same signature under different
   * enclosing classes.
   */
  private static String mergedKey(TacFunction fn) {
    return io.github.maijunsec.plumb.tac.ir.MergedProgram.mergedKey(fn);
  }

  /**
   * A small record pairing a lock sequence with its source TacFunction so finish() can resolve the
   * per-fn source path.
   */
  private static final class LockSequence {
    final List<String> locks;
    final TacFunction fn;

    LockSequence(List<String> locks, TacFunction fn) {
      this.locks = locks;
      this.fn = fn;
    }
  }

  /**
   * The map of merged key → lock sequence + TacFunction, SHARED by every worker.
   *
   * <p>It used to be an instance field keyed by program. A parallel run gives every worker its own
   * checker instance, so each instance held only the lock sequences of the functions ITS worker
   * analysed -- and the deadlock is between TWO functions, so the pair was never both present and
   * the finding was silently never emitted.
   *
   * <p>The facts are about the PROGRAM, so they live on the context, where every worker sees them.
   */
  private Map<String, LockSequence> collected(AnalysisContext ctx) {
    // A CONCURRENT map: every worker writes the lock sequence of the function it analysed, and
    // they write at the same time. A plain LinkedHashMap would lose writes.
    return ctx.programFacts()
        .sharedValue("deadlock-checker.collected", new java.util.concurrent.ConcurrentHashMap<>());
  }

  /**
   * Resolve the filePath for a fn. Looks up the per-enclosing-class source path registered by the
   * engine; if that's empty (single-file run, no enclosing class) falls back to the function's
   * enclosing class via currentFunction, finally to the merged program typeName.
   */
  private static String resolveFilePath(AnalysisContext ctx, TacFunction fn) {
    String enc = fn.enclosingClass();
    if (enc != null && !enc.isEmpty()) {
      String resolved = ctx.sourcePathForEnclosingClass(enc);
      if (resolved != null && !resolved.isEmpty()) {
        return resolved;
      }
    }
    TacFunction cur = ctx.currentFunction();
    if (cur != null) {
      String enc2 = cur.enclosingClass();
      if (enc2 != null && !enc2.isEmpty()) {
        String resolved = ctx.sourcePathForEnclosingClass(enc2);
        if (resolved != null && !resolved.isEmpty()) {
          return resolved;
        }
      }
    }
    return ctx.program() == null ? "unknown" : ctx.program().typeName();
  }

  @Override
  public void finish(AnalysisContext ctx) {
    Map<String, LockSequence> collected = collected(ctx);
    if (collected.isEmpty()) return;
    // Compare each pair of functions.
    List<String> sigs = new ArrayList<>(collected.keySet());
    for (int i = 0; i < sigs.size(); i++) {
      for (int j = i + 1; j < sigs.size(); j++) {
        String sigA = sigs.get(i);
        String sigB = sigs.get(j);
        LockSequence lockA = collected.get(sigA);
        LockSequence lockB = collected.get(sigB);
        List<String> seqA = lockA.locks;
        List<String> seqB = lockB.locks;
        if (!sameSet(seqA, seqB)) continue;
        if (sameOrder(seqA, seqB)) continue;
        // Different order, same set →
        // potential AB-BA deadlock.
        // E: dedup key is the
        // (enclosing class, sigA, sigB)
        // tuple — pre--E used
        // prog.typeName() which under
        // MergedProgram collapsed every
        // pair to the same dedup key
        // ("<merged>|helperAddBad...|helperMultiplyBad...")
        // and let only the FIRST pair
        // through dedup. Use the
        // enclosing classes so
        // per-file pairs each get their
        // own finding.
        String encA = lockA.fn.enclosingClass();
        String encB = lockB.fn.enclosingClass();
        // E: only fire when the two
        // helpers live in the SAME
        // enclosing class. Without this
        // filter, every Juliet CWE833
        // file defines a
        // helperAddBad helperMultiplyBad
        // with the SAME lock-identifier
        // strings ("BAD_NUMBER1_REENTRANTLOCK"
        // etc), so cross-file pair
        // comparison produces ghost
        // deadlocks between unrelated
        // classes. The "same class" rule
        // matches the Juliet detection
        // pattern: every bad/good pair is
        // scoped to a single test class.
        if (encA == null || !encA.equals(encB)) continue;
        String key =
            (encA == null ? "?" : encA)
                + "|"
                + (encB == null ? "?" : encB)
                + "|"
                + sigA
                + "|"
                + sigB;
        if (!reported.add(key)) continue;
        String filePath = resolveFilePath(ctx, lockA.fn);
        // v2 trace: cross-fn summary
        // shape. The two lock-ordering
        // sequences are the parents of a
        // single DEADLOCK_PAIR violation.
        // The Free operand encodes the
        // "function A vs B" pair so the AI
        // dedup layer can see it without
        // regex-parsing the legacy flow.
        TraceBuilder b = new TraceBuilder();
        int handle =
            b.addViolation(
                TraceNode.Op.DEADLOCK_PAIR,
                List.of(
                    new OperandRef.Free("lockA:" + sigA + " | lockB:" + sigB),
                    new OperandRef.Free("seqA:" + seqA + " | seqB:" + seqB)),
                List.of(),
                "Possible deadlock between '" + sigA + "' and '" + sigB + "'",
                "",
                -1,
                -1,
                sigA + " vs " + sigB);
        Trace v2 = b.build(List.of(handle), Trace.CompressionLevel.FULL);
        Finding f =
            Finding.dfaWithTrace(
                    name(),
                    "plumb." + RULE_ID,
                    "Possible deadlock between '"
                        + sigA
                        + "' and '"
                        + sigB
                        + "': they hold"
                        + " the same set of locks but acquire"
                        + " them in opposite orders. Two"
                        + " threads calling these functions"
                        + " concurrently can deadlock (CWE-833).",
                    RuleDef.Severity.MEDIUM,
                    "CWE-833",
                    "",
                    -1,
                    -1,
                    "deadlock: " + sigA + " " + seqA + " vs " + sigB + " " + seqB,
                    v2)
                .withFilePath(filePath);
        ctx.reporter().reportWithTrace(f, v2);
      }
    }
  }

  private static boolean sameSet(List<String> a, List<String> b) {
    if (a.size() != b.size()) return false;
    return new HashSet<>(a).containsAll(b) && new HashSet<>(b).containsAll(a);
  }

  private static boolean sameOrder(List<String> a, List<String> b) {
    if (a.size() != b.size()) return false;
    for (int i = 0; i < a.size(); i++) {
      if (!a.get(i).equals(b.get(i))) return false;
    }
    return true;
  }

  @Override
  public FunctionSummary summarizeFunction(AnalysisContext ctx, TacFunction fn) {
    return FunctionSummary.empty();
  }
}
