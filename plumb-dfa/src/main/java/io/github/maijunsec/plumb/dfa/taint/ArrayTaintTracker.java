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

import io.github.maijunsec.plumb.reporter.FlowStep;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Per-function tracker for per-element taint propagation through arrays ({@code a[i] = v}, {@code x
 * = a[i]}).
 *
 * <p>task T1: addresses ARRAY-INSENSITIVITY (where the taint framework previously treated whole
 * arrays as either tainted or clean via a single {@code propagateMOVE} on {@code ARRAYLOAD}). The
 * tracker keeps a per-array {@code Map<IndexKey, TaintedEntry>}, allowing taint to flow through
 * {@code a[0] = tainted; x = a[0]} without contaminating unrelated indices.
 *
 * <h2>Index keys</h2>
 *
 * <p>The {@link IndexKey} distinguishes three flavours:
 *
 * <ul>
 *   <li>{@code CONSTANT n} -- literal integer {@code n}. Stored as-is, so {@code a[0]} and {@code
 *       a[1]} can carry independent taint.
 *   <li>{@code VAR aTacVar} -- symbolic index (e.g. {@code a[i]} where {@code i} is a local). Two
 *       {@code ARRAYLOAD}s with the same symbolic index share taint state. If the index is itself
 *       tainted, the tracker maps the symbolic index to the {@code ANY} marker, so any subsequent
 *       load through any index is treated as tainted.
 *   <li>{@code ANY} — "taint on any index". A {@code ARRAYSTORE} with a tainted index promotes the
 *       array to {@code ANY}: every subsequent {@code ARRAYLOAD} is tainted.
 * </ul>
 *
 * <h2>Clearing</h2>
 *
 * <p>The tracker is per-function; {@link #clear()} is called from {@code
 * TaintedCheckerBase.initFunction} at every function boundary. The tracker does NOT persist across
 * functions. The cross-function flow goes through {@link
 * io.github.maijunsec.plumb.dfa.summary.FunctionSummary}, which records {@link
 * io.github.maijunsec.plumb.dfa.summary.StringOp} passthroughs and {@link
 * io.github.maijunsec.plumb.dfa.summary.FieldOp} field writes -- but NOT array accesses: there is
 * no array-op summary, so an array element's taint does not currently cross a function boundary.
 *
 * <h2>Soundness / false-positive control</h2>
 *
 * <p>When {@code a[i] = tainted} and {@code i} is itself tainted, the tracker marks the array
 * {@code ANY}-tainted (one tainted write touches all subsequent reads). This is sound
 * (last-write-wins overapproximation) and matches what whole-array tracking would give, but with
 * per-element precision for the common case where the index is constant or untainted.
 */
public final class ArrayTaintTracker {

  /**
   * A snapshot of an array element's taint state.
   *
   * <p><b> follow-up</b> — {@code v2Handle} is the v2 {@code Trace} node id of the source this
   * array store propagated from. When a subsequent {@code ARRAYLOAD} reads the array, the loader
   * attaches a real parent to the new PROPAGATE node via {@code addPropagate(parents=[v2Handle],
   * ...)} instead of treating the load as a fresh orphan SOURCE. {@code v2Handle=-1} means no
   * recovered handle (legacy / non-tracked) -- loaders fall back to the orphan-SOURCE shape from .
   */
  public record TaintedEntry(String label, List<FlowStep> path, int v2Handle) {
    public TaintedEntry {
      Objects.requireNonNull(label, "label");
      path = path == null ? List.of() : List.copyOf(path);
    }

    /** Convenience for callers that don't have a v2 handle — defaults to {@code -1} (unknown). */
    public TaintedEntry(String label, List<FlowStep> path) {
      this(label, path, -1);
    }
  }

  /** Discriminator for an array index. */
  public sealed interface IndexKey {
    /** Integer literal index. */
    record Constant(long value) implements IndexKey {}

    /**
     * A string-literal index -- the key of a keyed namespace.
     *
     * <p><b>Why this exists next to {@link Constant}.</b> An array's index is a position, and a
     * position is an integer. A keyed namespace's index is a KEY, and a key is a string. Before
     * this case existed, a string key fell through to {@link Any}, which made the whole container
     * tainted -- so a write to {@code obj.userId} made a read of {@code obj.role} look tainted too.
     *
     * <p><b>Why it is safe to add.</b> The languages whose subscripts are array positions never
     * produce a string-literal index: a string-keyed container in those languages is reached
     * through a CALL, not through a subscript. So this case is only ever reached by a frontend that
     * means "keyed namespace" by it.
     */
    record Str(String value) implements IndexKey {}

    /**
     * Symbolic index identified by the TacVar's name. We use the name (not the SSA version) because
     * the array-tracker's lifetime is local to one function; SSA versions don't cross basic-block
     * boundaries for the same source-level variable.
     */
    record Var(String name) implements IndexKey {}

    /** "Tainted index" marker — any read through any index returns tainted. */
    record Any() implements IndexKey {}
  }

  /** Singleton for the {@link IndexKey.Any} case. */
  public static final IndexKey ANY = new IndexKey.Any();

  /** Per-function map: {@code arrayVar} → {indexKey → taint}. */
  private final Map<TacOperand.TacVar, Map<IndexKey, TaintedEntry>> arrays = new HashMap<>();

  /**
   * Resolve the {@link IndexKey} for a {@link TacOperand}. Returns {@link IndexKey#Any} for null /
   * non-TacVar (treats the index as opaque → if the stored value is tainted, every subsequent load
   * is tainted).
   */
  public static IndexKey indexKeyFor(TacOperand op) {
    if (op == null) return ANY;
    if (op instanceof TacOperand.TacVar tv) {
      return new IndexKey.Var(tv.name());
    }
    // Non-TacVar (literal int) — extract the value
    // if possible. The IR builder usually represents
    // integer literals as Const; if we can't extract,
    // fall back to ANY so the taint is conservative.
    if (op instanceof TacOperand.Const c) {
      Object v = c.value();
      if (v instanceof Integer i) return new IndexKey.Constant(i);
      if (v instanceof Long l) return new IndexKey.Constant(l);
      // A string literal is a KEY, not a position: it
      // names one entry of a keyed namespace, so it
      // must not collapse into "the whole container".
      if (v instanceof String s) return new IndexKey.Str(s);
    }
    return ANY;
  }

  /**
   * Record a store {@code arr[index] = value} where {@code value} is currently tainted with the
   * given label/path. The write OVERWRITES any prior taint for the same {@code (arr, index)} pair
   * (last-write-wins, which is sound for path-insensitive intra-function analysis).
   *
   * <p>Side effect: if {@code indexOp} is currently tainted in the caller's taint map, the array is
   * promoted to {@link IndexKey#Any} so subsequent loads through any index return tainted.
   *
   * @param arr the array TacVar
   * @param indexOp the index operand
   * @param label taint label of the stored value
   * @param path taint path of the stored value
   * @param indexTainted true if the index itself is currently tainted (causes the ANY promotion)
   */
  public void recordStore(
      TacOperand.TacVar arr,
      TacOperand indexOp,
      String label,
      List<FlowStep> path,
      boolean indexTainted) {
    recordStore(arr, indexOp, label, path, indexTainted, -1);
  }

  /**
   * follow-up -- overload that records the v2 {@code Trace} handle of the source this array store
   * propagated from. The handle is later recovered by {@link #readLoad} consumers (notably {@code
   * TaintedCheckerBase}'s {@code restoreArrayTaintOnLoad} site) so the load can attach a real
   * parent to the v2 PROPAGATE node instead of a fresh orphan SOURCE. Pass {@code -1} if the source
   * is unknown.
   */
  public void recordStore(
      TacOperand.TacVar arr,
      TacOperand indexOp,
      String label,
      List<FlowStep> path,
      boolean indexTainted,
      int v2Handle) {
    if (arr == null || label == null) return;
    Map<IndexKey, TaintedEntry> idx = arrays.computeIfAbsent(arr, k -> new HashMap<>());
    if (indexTainted || indexOp == null) {
      // ANY promotion: store taint under the ANY
      // marker so subsequent loads (regardless of
      // index) return tainted.
      idx.put(
          ANY, new TaintedEntry(label, path == null ? List.of() : new ArrayList<>(path), v2Handle));
      // Also erase any per-index entries — they
      // can no longer be soundly distinguished.
      idx.remove(new IndexKey.Var(indexOp instanceof TacOperand.TacVar tv ? tv.name() : ""));
      return;
    }
    IndexKey k = indexKeyFor(indexOp);
    idx.put(k, new TaintedEntry(label, path == null ? List.of() : new ArrayList<>(path), v2Handle));
    // If we're writing under ANY, no further work
    // needed (already overwrites). Otherwise, if we
    // previously had an ANY entry, it stays (taint
    // from any index is still seen).
  }

  /**
   * Read {@code arr[index]}'s taint state. Returns {@code null} when no taint state matches either:
   *
   * <ul>
   *   <li>The {@code (arr, index)} pair has no entry AND the array has no {@link IndexKey#Any}
   *       entry.
   * </ul>
   *
   * <p>Lookup order: {@link IndexKey#Any} first (conservative -- any-tainted array → every load is
   * tainted), then exact key.
   */
  public TaintedEntry readLoad(TacOperand.TacVar arr, TacOperand indexOp) {
    if (arr == null) return null;
    Map<IndexKey, TaintedEntry> idx = arrays.get(arr);
    if (idx == null) return null;
    TaintedEntry any = idx.get(ANY);
    if (any != null) return any;
    if (indexOp == null) return null;
    return idx.get(indexKeyFor(indexOp));
  }

  /**
   * Whether any taint has been recorded for the given array. Useful for diagnostics and for the
   * summary-collection code that wants to know if an array element has been written tainted.
   */
  public boolean hasArray(TacOperand.TacVar arr) {
    if (arr == null) return false;
    return arrays.containsKey(arr);
  }

  /**
   * Make {@code dest} name the same array as {@code source}: copy the source's per-element taint
   * entries onto the destination.
   *
   * <p>A MOVE that copies an array reference does not copy the array -- both names denote the SAME
   * array. The TAC models an array initializer as {@code NEWARRAY} into a fresh temp followed by
   * {@code MOVE} into the user's variable, so the elements are stored against the temp while the
   * user later reads through the variable. Without this alias the elements looked empty and the
   * read produced a clean value.
   *
   * <p>The copy is one-way (source to dest) and does not remove the source's own entries: both
   * names stay valid handles on the same array, and a later write through either name must still be
   * visible through the other.
   *
   * @param source the array whose entries are copied
   * @param dest the array name that starts denoting the same array
   */
  public void alias(TacOperand.TacVar source, TacOperand.TacVar dest) {
    if (source == null || dest == null) return;
    Map<IndexKey, TaintedEntry> src = arrays.get(source);
    if (src == null || src.isEmpty()) return;
    Map<IndexKey, TaintedEntry> dst = arrays.computeIfAbsent(dest, k -> new HashMap<>());
    dst.putAll(src);
  }

  /**
   * The element taint an iterator over {@code source} would yield, or {@code null} when the array
   * has no tainted element.
   *
   * <p>An iterator hands out the array's elements one at a time, so the taint of a tainted element
   * is the taint of every value the iterator returns. The enhanced-for loop
   *
   * <pre>
   *   for (String s : arr) { exec(s); }
   * </pre>
   *
   * is modelled as {@code it = arr.iterator(); ... s = it.next(); ...}, and the taint has to cross
   * that indirection. Without it the loop variable came out clean and the sink never fired.
   *
   * <p>The lookup is conservative: if the array carries ANY tainted element, the iterator is
   * treated as yielding tainted values, because the analysis does not know which element the
   * iterator will reach first.
   *
   * @param source the array the iterator walks
   * @return the tainted entry the iterator yields, or {@code null}
   */
  public TaintedEntry elementTaintOf(TacOperand.TacVar source) {
    if (source == null) return null;
    Map<IndexKey, TaintedEntry> idx = arrays.get(source);
    if (idx == null || idx.isEmpty()) return null;
    TaintedEntry any = idx.get(ANY);
    if (any != null) return any;
    for (TaintedEntry entry : idx.values()) {
      if (entry != null) return entry;
    }
    return null;
  }

  /** Clear all state. Called at every function boundary. */
  public void clear() {
    arrays.clear();
  }
}
