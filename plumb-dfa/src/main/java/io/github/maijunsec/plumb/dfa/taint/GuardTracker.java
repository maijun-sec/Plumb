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

import io.github.maijunsec.plumb.tac.ir.BinaryOperator;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import io.github.maijunsec.plumb.tac.ir.UnaryOperator;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Lightweight path-sensitive guard tracker for DFA checkers.
 *
 * <p>The Juliet "goodB2G" pattern is the classic false-positive source for path-insensitive
 * dataflow analysis:
 *
 * <pre>
 *     if (data &lt; Byte.MAX_VALUE) {
 *         byte result = (byte)(data + 1);
 *         // ^ safe: data is bounded by
 *         //   MAX, so data+1 cannot overflow
 *     }
 * </pre>
 *
 * <p>A flow-insensitive check (the {@link TaintedCheckerBase} default) sees the {@code data + 1}
 * and fires a CWE-190 finding --but the operation is provably safe. The guard tracker maintains a
 * stack of "currently-active" comparison conditions so the check can suppress the finding when the
 * operation is in the "if-true" block of a comparison that bounds the operand.
 *
 * <h2>Algorithm</h2>
 *
 * <p>The linear IR has the shape {@code ... BRANCH t LABEL ... JUMP LABEL ...} where the LABEL
 * after BRANCH is the if-true block. The tracker:
 *
 * <ol>
 *   <li>Records every comparison {@code BINOP t = a &lt;relop&gt; b} (where one operand is a
 *       literal or a simple constant) into {@link #lastCompare}.
 *   <li>On {@code BRANCH t}, looks up {@code t} in {@code lastCompare} and pushes the resulting
 *       guard onto the stack.
 *   <li>On {@code JUMP} (end of if-true block), pops the stack.
 *   <li>Checkers ask {@link #isGuarded(TacOperand.TacVar)} to find out whether the current var is
 *       provably bounded by an active guard. If so, the finding is suppressed.
 * </ol>
 *
 * <p>The tracker is per-function; reset via {@link #clear()} from {@link
 * TaintedCheckerBase#initFunction}.
 */
public final class GuardTracker {

  /**
   * What kind of bound a {@link Guard} carries.
   *
   * <p>The distinction matters because the two kinds answer different questions. A {@link #NUMERIC}
   * bound says "this variable is below some number", and a number can be compared against the
   * type's range -- {@code data < 100} justifies suppressing an overflow of {@code data + 1}. An
   * {@link #ARRAY_LENGTH} bound says "this variable is below the length of this array", which is
   * not a number at all: {@code data < array.length} says nothing about {@code Integer.MAX_VALUE},
   * so it must never justify suppressing an overflow.
   *
   * <p>Conflating the two is not hypothetical. An earlier attempt modelled the array length as a
   * constant named {@code "<array-length>"}, which made it answer numeric queries, and it cost 555
   * true positives in the merged-program analysis because every array-length comparison started
   * looking like an overflow guard.
   */
  public enum GuardKind {
    /** The bound is a number: a literal or a constant-like field such as {@code Byte.MAX_VALUE}. */
    NUMERIC,
    /** The bound is the {@code length} of the array named by {@link Guard#boundArray()}. */
    ARRAY_LENGTH
  }

  /**
   * A single guard expression. The {@code literalDescription} is a human-readable form of the RHS
   * of the comparison (e.g. "5" for a literal int, "Byte.MAX_VALUE" for a static-final field load).
   * It's stored as a string rather than a {@link TacOperand} because the literal may be a
   * FIELDLOAD-loaded constant that doesn't fit the {@code TacOperand} sealed hierarchy.
   *
   * <p>{@code boundArray} names the array whose {@code length} bounds {@code boundedVar}, and is
   * {@code null} for every guard that compares against a literal or a constant-like field. It
   * exists because an array's length is a <i>dynamic</i> bound: {@code data < array.length} proves
   * an upper bound, but only for the array it was measured against. Treating the length as a
   * constant would either lose the bound or apply it to the wrong array, so the array identity
   * travels with the guard.
   */
  public record Guard(
      TacOperand.TacVar boundedVar,
      BinaryOperator op,
      String literalDescription,
      TacOperand.TacVar boundArray,
      GuardKind kind) {

    public Guard {
      Objects.requireNonNull(boundedVar, "boundedVar");
      Objects.requireNonNull(op, "op");
      Objects.requireNonNull(literalDescription, "literalDescription");
      Objects.requireNonNull(kind, "kind");
    }

    /** A numeric guard: the bound is a literal or a constant-like field. */
    public Guard(TacOperand.TacVar boundedVar, BinaryOperator op, String literalDescription) {
      this(boundedVar, op, literalDescription, null, GuardKind.NUMERIC);
    }

    /** Is this guard a numeric bound, the kind that answers "is the variable below a number"? */
    public boolean isNumeric() {
      return kind == GuardKind.NUMERIC;
    }

    /**
     * Is this guard an upper bound against an array's length? True when the guard names the array
     * it bounds and the operator is one of the "less than the length" forms.
     */
    public boolean isArrayLengthBound() {
      return kind == GuardKind.ARRAY_LENGTH && boundArray != null;
    }

    /** Human description: "data < Byte.MAX_VALUE". */
    public String description() {
      return boundedVar.name() + " " + op + " " + literalDescription;
    }
  }

  /**
   * Comparison operators that produce a useful bound on the variable. {@code EQ} / {@code NE} are
   * not useful for bounding the LHS in the general case (e.g. {@code data == 0} is a precise value,
   * not a bound --the underflow check {@code data - 1} would still be wrong; skip these).
   */
  private static final Set<BinaryOperator> BOUNDING_OPS =
      Set.of(BinaryOperator.LT, BinaryOperator.LE, BinaryOperator.GT, BinaryOperator.GE);

  /**
   * Comparison operators that indicate the variable is provably non-zero. Used by DivByZero-style
   * checkers which want to suppress fires when the divisor is guarded by {@code data != 0} (e.g.
   * the Juliet CWE-369 goodB2G pattern).
   */
  private static final Set<BinaryOperator> NON_ZERO_OPS = Set.of(BinaryOperator.NE);

  /**
   * operators whose <i>false</i> edge excludes exactly one value.
   *
   * <p>{@code EQ} is deliberately absent from {@link #BOUNDING_OPS} — "the variable equals a
   * literal" is not a range bound, so it can never help the overflow / bounds checkers. But it is
   * exactly what the early-return idiom is built from:
   *
   * <pre>
   *   if (data == 0) { return 0; }
   *   return a / data;          // reached only on the false edge: data != 0
   * </pre>
   *
   * <p>So EQ is recorded here and used only for {@link #recordFalseEdge}. It is never treated as an
   * active bound, which keeps {@link #isGuardedBy} and the Range lattice semantics unchanged.
   */
  private static final Set<BinaryOperator> FALSE_EDGE_OPS = Set.of(BinaryOperator.EQ);

  // lastCompare maps a comparison's dest
  // to the list of Guards it represents.
  // The list form supports short-circuit
  // && / || compound guards: when a
  // BINOP is LAND/LOR, the result's
  // lastCompare entry holds the union of
  // the underlying guard lists. The
  // active stack still pushes one Guard
  // at a time, so JUMP pop logic is
  // unaffected.
  private final Map<TacOperand.TacVar, java.util.List<Guard>> lastCompare = new HashMap<>();

  /**
   * The temporaries whose value is the result of a SINGLE comparison.
   *
   * <p><b>Why the tracker has to tell one comparison from a conjunction.</b> {@code lastCompare}
   * holds the guards a value PROVES, and a branch on that value pushes them on its true edge. A
   * conjunction's guards are the union of its arms' guards, because a conjunction that is true
   * makes every arm true. The NEGATION of a conjunction is a DISJUNCTION, and a disjunction proves
   * nothing about either arm:
   *
   * <pre>
   *   !(v >= 0 &amp;&amp; v &lt; len)   ==   v &lt; 0 || v &gt;= len
   * </pre>
   *
   * <p>Negating each arm of that would claim both {@code v < 0} and {@code v >= len} at once -- a
   * contradiction, and a contradiction reads as "impossible", which would silence every finding
   * behind it. So a value has a negation only when it came from ONE comparison.
   *
   * <p>The set holds the comparison's own destination only. A NAME that received a comparison's
   * result is not in it: the name may hold something else on another path, and a bound that follows
   * from the comparison is not a bound on the name.
   */
  private final Set<TacOperand.TacVar> plainComparisonResults = new HashSet<>();

  /**
   * The bound that holds when a NEGATED comparison's value is true.
   *
   * <p><b>Why this is a separate table.</b> {@code lastCompare} holds what a value PROVES, and a
   * branch on that value pushes it on its true edge. The negation of a comparison proves something
   * else: {@code !(v < L)} proves {@code v >= L}, and that is what a branch on the negated value
   * pushes on its true edge.
   *
   * <p><b>Why the bound does not go into {@code lastCompare}.</b> A name that receives the negated
   * value would carry the bound with it, and a name may hold something else on another path --
   * {@code b = !(v < 0)} on one path and {@code b = false} on another says nothing about {@code v}
   * when {@code !b} is true. So the bound stays with the temporary that holds the negated value,
   * and a branch reads it from here.
   */
  private final Map<TacOperand.TacVar, java.util.List<Guard>> negatedBound = new HashMap<>();

  /**
   * The guards that were in force when each comparison was COMPUTED, keyed by the temporary the
   * comparison wrote.
   *
   * <p><b>Why the context travels with the comparison.</b> A comparison is evaluated where it
   * stands, and the guards that hold there hold for its RESULT. Python's chained comparison and
   * TypeScript's {@code &&} both accumulate onto one temporary, and the branch that gates the body
   * tests that temporary -- so the branch sees the LAST comparison only, and the earlier bound is
   * lost:
   *
   * <pre>{@code
   * if 0 <= n <= 2:      # t_t1 = (0 <= n); t_t3 = (n <= 2); acc = t_t3; if acc:
   *     idx = n          # the branch sees `n <= 2` and not `n >= 0`
   * }</pre>
   *
   * <p>But the earlier comparison was evaluated INSIDE the arm the first comparison opened, so
   * {@code n >= 0} holds wherever that result is true. Carrying the context with the comparison
   * puts the bound back: the branch that gates the body then pushes both.
   *
   * <p>The context is captured where the comparison is computed, not where the result is copied:
   * the copy may sit on a path the comparison's own context does not hold on, and then the bound
   * would not be a fact about that path.
   */
  private final Map<TacOperand.TacVar, java.util.List<Guard>> comparisonContext = new HashMap<>();

  /**
   * The arms of a DISJUNCTION, keyed by the temporary that holds its result.
   *
   * <p>A disjunction's TRUE edge proves almost nothing (only a guard both arms establish), but its
   * FALSE edge proves the negation of every arm -- which is the useful half, and the half the
   * early-return idiom is built from:
   *
   * <pre>
   *   if (index < 0 || index > 2) { return null; }
   *   return arr[index];              // reached only when NEITHER arm holds
   * </pre>
   *
   * <p>So the arm lists are kept here, and the false edge negates them. Without this the branch
   * activated nothing at all -- the intersection of two unrelated bounds is empty -- and the
   * guarded access was reported as unchecked.
   */
  private final Map<TacOperand.TacVar, java.util.List<java.util.List<Guard>>> disjunctionArms =
      new HashMap<>();

  private final Deque<Guard> activeGuards = new ArrayDeque<>();

  /**
   * Frame markers for multi-guard BRANCH push / JUMP pop pairing. Each BRANCH that pushes N guards
   * records the stack size BEFORE the push. The matching JUMP pops until reaching that size, so a
   * short-circuit LAND/LOR BRANCH that pushed multiple guards pops them all on exit (instead of
   * leaking 1+ to the outer scope).
   */
  private final Deque<Integer> frameMarkers = new ArrayDeque<>();

  private final Set<TacOperand.TacVar> guardedVars = new HashSet<>();

  /**
   * negation of every {@code ==} / {@code !=} guard seen in this function, keyed by the false-edge
   * label that establishes it.
   *
   * <p>The linear IR puts an if-else like this:
   *
   * <pre>
   *   BINOP t0 = data EQ 0
   *   BRANCH t0, L_THEN_0, L_ELSE_1
   *   L_THEN_0:
   *     return 0
   *   JUMP L_END_IF_2          // pops the EQ guard (true branch done)
   *   L_ELSE_1:                // &lt;-- arriving here means `data != 0`
   *   L_END_IF_2:
   *     a / data
   * </pre>
   *
   * <p>The guard is popped by the JUMP before the else block is reached, so the active stack is
   * empty at the sink and the early-return idiom looks unguarded -- which is why {@code if (data ==
   * 0) return 0; a / data} fired while the symmetric {@code if (data != 0) { a / data; }} was
   * correctly suppressed.
   *
   * <p>Recording the negation against the BRANCH's {@code falseLabel} and consulting it when that
   * label is reached is the only reading under which the fact is sound: the negation holds on the
   * false edge and nowhere else.
   *
   * <p>Bounding operators are excluded: negating {@code v < L} yields {@code v >= L}, a range fact
   * the Range lattice already models, not an excluded value.
   */
  private final Map<String, java.util.List<Guard>> guardsPendingFalseEdge = new HashMap<>();

  /** False-edge negations currently in force, keyed by the label that established each. */
  private final Map<String, java.util.List<Guard>> activeFalseEdgeGuards = new HashMap<>();

  /**
   * All guards that were ever active during this function. Used by subclasses (e.g. {@code
   * IntOverflowChecker}) to emit the guards to the function summary for cross-function propagation.
   * Populated when a guard is pushed onto the active stack; cleared by {@link #clear()}.
   */
  private final java.util.LinkedHashSet<Guard> allGuardsSeen = new java.util.LinkedHashSet<>();

  /**
   * TacVars that are known to hold a compile-time constant. Populated by {@link
   * #recordConstantLoadIfApplicable} when a {@code FIELDLOAD} matches the "static final uppercase"
   * pattern (e.g. {@code Byte.MAX_VALUE}, {@code Integer.MIN_VALUE}). Used by {@link
   * #recordCompareIfApplicable} to recognise comparisons against such "constants" even though the
   * IR doesn't fold them to a literal.
   */
  private final Map<TacOperand.TacVar, String> knownConstants = new HashMap<>();

  /**
   * Vars that hold a value <b>computed from constants</b>.
   *
   * <p>The translator folds {@code Integer.MAX_VALUE} into a literal, so {@code Integer.MAX_VALUE /
   * 2} reaches the IR as the result of dividing two literals -- a <b>computed</b> constant: it is
   * neither a literal nor in {@link #knownConstants} (that one holds the symbolic names that come
   * from a FIELDLOAD).
   *
   * <p>The consequence is that the guard <b>cannot recognise it</b>: the right-hand bound of {@code
   * data < (Integer.MAX_VALUE / 2)} is a temporary variable, so none of {@link
   * #recordCompareIfApplicable}'s branches match =&gt; there is <b>no guard at all</b> =&gt; the
   * multiplication is reported as an overflow. That is the most common fix shape in Juliet's CWE190
   * / CWE191 families.
   *
   * <p>Recording the result of "constant op constant" lets a comparison use it as a bound -- the
   * same thing the Java compiler does. An arithmetic overflow is <b>not</b> folded: better no guard
   * than a wrong guard.
   */
  private final Map<TacOperand.TacVar, Folded> knownFoldedConstants = new HashMap<>();

  /**
   * A folded constant, carrying its <b>width</b>.
   *
   * <p>The width is not a detail: {@code Integer.MAX_VALUE * 2} overflows in int arithmetic, so its
   * value is not the number long arithmetic would compute. Folding int arithmetic at long width
   * yields a plausible-looking bound that is actually wrong -- and a wrong bound silences a real
   * finding.
   */
  private record Folded(long value, boolean isLong) {
    /** The value as the text a guard's bound is written in. */
    String text() {
      return String.valueOf(value);
    }
  }

  /**
   * Vars that hold an array's {@code length}, mapped to the array they were read from.
   *
   * <p>Populated by {@link #recordConstantLoadIfApplicable} when a {@code FIELDLOAD} reads the
   * {@code length} field of an array-typed receiver. An array's length is a genuine bound, but it
   * is a <i>dynamic</i> one -- it holds only for the array it was read from, so the array's
   * identity has to travel with the fact.
   */
  private final Map<TacOperand.TacVar, TacOperand.TacVar> arrayLengthVars = new HashMap<>();

  /**
   * Arrays whose length is a compile-time constant, mapped to that length.
   *
   * <p>Populated from a {@code NEWARRAY} with a literal size: {@code new String[3]} has length 3,
   * and that is a fact about the array itself, not about a variable.
   *
   * <p>It exists because a bound against a LITERAL can be transferred to an array of KNOWN length,
   * which is what makes
   *
   * <pre>
   *   String[] arr = new String[3];
   *   if (index &lt; 0 || index &gt; 2) { return null; }
   *   return arr[index];              // index is in [0,2], and 2 &lt; 3 = arr.length
   * </pre>
   *
   * <p>recognisable. Without it the upper bound had to be spelled {@code index < arr.length}, and a
   * literal bound proved nothing about the array -- so the guarded access was reported as
   * unchecked.
   *
   * <p>The array's identity travels with the fact: a bound of {@code index <= 2} against an array
   * of length 3 says nothing about a DIFFERENT array of length 2.
   */
  private final Map<TacOperand.TacVar, Long> knownArrayLengths = new HashMap<>();

  /**
   * Guards propagated through arithmetic and MOVE. When we see {@code BINOP dest = var ± literal}
   * and {@code var} is currently active-guarded, or {@code MOVE dest = var} and {@code var} is
   * active-guarded, we add {@code dest} to {@link #derivedGuards} with the same operator and an
   * adjusted literal. This is the "guarded base" support that lets the ArrayIndexChecker recognise
   * patterns like:
   *
   * <pre>
   *     if (3 &lt;= pos) {
   *         int idx = pos - 3;          // BINOP: derived guard
   *         use(src[idx]);              // ArrayIndex: suppress
   *     }
   * </pre>
   *
   * <p>The derived guards are PER-FUNCTION (not popped on JUMP). This is conservative: it may cause
   * some false negatives if a derived var is reused outside the original if-block, but the typical
   * pattern (the BINOP is the index of an ARRAYLOAD inside the same if-block) is correctly
   * suppressed. The set is cleared by {@link #clear()}.
   */
  private final Map<TacOperand.TacVar, java.util.List<Guard>> derivedGuards = new HashMap<>();

  private final Set<TacOperand.TacVar> derivedGuardedVars = new HashSet<>();

  /**
   * maximum entries kept per derived-guard list. Without this DERIVED_GUARD_CAP, Juliet cross-file
   * scans (variant 22 / 51 / 81 with 1000+ files) blow up the per-dest / per-src lists unbounded.
   * 64 is well above the realistic per-var guard count (single digits), so the FP / FN surface is
   * unchanged for typical Juliet inputs.
   */
  private static final int DERIVED_GUARD_CAP = 64;

  /**
   * Fast-path index. Set of vars that have ever been bounded (or derived from a bounded var).
   * Populated when a guard is pushed onto {@link #activeGuards} (mirroring {@link #guardedVars})
   * and when a derived guard is added (mirroring {@link #derivedGuardedVars}). Used by {@link
   * #recordArithIfApplicable} and {@link #recordMoveIfApplicable} as an O(1) gate: if the source
   * var is not in this set, no propagation can happen, so skip the more expensive lookups. Cleared
   * by {@link #clear()}.
   */
  private final Set<TacOperand.TacVar> propagatableSources = new HashSet<>();

  /**
   * Recognises a {@code FIELDLOAD} that loads a "constant-like" value: a static final uppercase
   * field (e.g. {@code Byte.MAX_VALUE}, {@code Long.MIN_VALUE}). The dest is recorded in {@link
   * #knownConstants}.
   *
   * <p>A {@code FIELDLOAD} of an array's {@code length} is recorded separately, in {@link
   * #arrayLengthVars}. An array's length is a real bound, but a dynamic one: it holds only for the
   * array it was read from, so the array's identity is kept alongside the fact.
   */
  private void recordConstantLoadIfApplicable(TacInstruction ins) {
    if (ins.dest == null || !(ins.dest instanceof TacOperand.TacVar dest)) {
      return;
    }
    if (ins.fieldName == null) return;
    // The `length` field of an array is a bound, not a constant. It is tracked by array identity
    // because `data < array.length` says nothing about `other.length`.
    //
    // `String.length()` is a CALL, not a FIELDLOAD, so a FIELDLOAD named `length` is an array
    // length. The receiver's declared type is checked when it is known: a class field that
    // happens to be named `length` is not an array length. An UNKNOWN receiver is accepted,
    // because the translator projects some array-typed expressions onto an unresolved type and
    // rejecting them would lose the bound for no gain.
    if ("length".equals(ins.fieldName) && ins.lhs1 instanceof TacOperand.TacVar receiver) {
      io.github.maijunsec.plumb.tac.ir.TacType.Kind receiverKind = receiver.type().kind();
      if (receiverKind == io.github.maijunsec.plumb.tac.ir.TacType.Kind.ARRAY
          || receiverKind == io.github.maijunsec.plumb.tac.ir.TacType.Kind.UNKNOWN) {
        arrayLengthVars.put(dest, receiver);
        return;
      }
    }
    // Standard "constant-like" field names
    // for integral types.
    if (!isConstantFieldName(ins.fieldName)) return;
    // The lhs1 is the receiver (the class
    // name in source). The IR translator
    // emits a synthetic TacVar for
    // unresolved names (e.g. "Byte"),
    // not a Const. Accept either:
    // a synthetic var whose name starts
    // with an uppercase letter, or a
    // Const literal whose value starts
    // with an uppercase letter.
    String receiverName = null;
    if (ins.lhs1 instanceof TacOperand.TacVar v) {
      receiverName = v.name();
    } else if (ins.lhs1 instanceof TacOperand.Const c) {
      receiverName = c.toString();
    }
    if (receiverName == null || receiverName.isEmpty()) return;
    // First char should be a letter (class
    // names start with uppercase; we
    // accept lowercase too as a fallback).
    if (!Character.isLetter(receiverName.charAt(0))) return;
    String kind = receiverName + "." + ins.fieldName;
    knownConstants.put(dest, kind);
  }

  private static boolean isConstantFieldName(String name) {
    if (name == null || name.isEmpty()) return false;
    // All-uppercase (and underscores).
    for (int i = 0; i < name.length(); i++) {
      char ch = name.charAt(i);
      if (!Character.isUpperCase(ch) && ch != '_' && !Character.isDigit(ch)) {
        return false;
      }
    }
    return true;
  }

  /**
   * Fold an arithmetic operation over two CONSTANTS into a constant.
   *
   * <p>Only what the Java language itself folds at compile time is folded here, and only when the
   * result is exact: an arithmetic overflow means the expression does NOT have the value we would
   * compute, so nothing is recorded. A missing constant loses a guard (and with it, a suppression);
   * a wrong one would lose a finding, so the asymmetry is deliberate.
   *
   * <p>The folded value is kept as its TEXT, so that the guard that uses it reads as the number it
   * is: the arithmetic contradiction check and the solver both need a number, and a symbolic name
   * like {@code "Integer.MAX_VALUE"} is neither.
   */
  private void recordConstantFoldIfApplicable(TacInstruction ins) {
    if (ins.dest == null || !(ins.dest instanceof TacOperand.TacVar dest)) return;
    if (ins.kind == TacInstruction.Kind.UNARYOP) {
      Folded folded = foldUnaryConstant(ins);
      if (folded == null) return;
      knownFoldedConstants.put(dest, folded);
      return;
    }
    if (ins.binop == null) return;
    Folded left = foldedValueOf(ins.lhs1);
    Folded right = foldedValueOf(ins.lhs2);
    if (left == null || right == null) return;
    Folded folded = foldConstants(ins.binop, left, right);
    if (folded == null) return;
    knownFoldedConstants.put(dest, folded);
  }

  /**
   * The value of a unary operation over a constant, or {@code null} when it is not one.
   *
   * <p><b>Why the negation of a literal has to fold.</b> The translator lowers a negative literal
   * into a negation of a positive one:
   *
   * <pre>{@code
   * while (index > -5) { ... }     // t_t1 = NEG 5;  t_t2 = GT index, t_t1
   * }</pre>
   *
   * <p>The comparison's right-hand side is then a VARIABLE, and a comparison against a variable is
   * only a guard when the variable holds a constant the tracker knows. Without the fold there is no
   * guard at all: the loop's condition says nothing, and every bound the condition states is lost
   * -- the index a loop counts down looks like it cannot go below zero.
   */
  private Folded foldUnaryConstant(TacInstruction ins) {
    if (ins.unop == null) return null;
    Folded operand = foldedValueOf(ins.lhs1);
    if (operand == null) return null;
    switch (ins.unop) {
      case NEG -> {
        try {
          return new Folded(Math.negateExact(operand.value()), operand.isLong());
        } catch (ArithmeticException ae) {
          return null;
        }
      }
      case BITNOT -> {
        return new Folded(~operand.value(), operand.isLong());
      }
      default -> {
        return null;
      }
    }
  }

  /**
   * The value of an operand, when it is a constant.
   *
   * <p>A literal counts, with the width its own Java type gives it. So does a var that holds a
   * previously folded constant, which is what makes a chain like {@code Integer.MAX_VALUE / 2 / 3}
   * fold all the way down.
   */
  private Folded foldedValueOf(TacOperand operand) {
    if (operand instanceof TacOperand.Const c) {
      Object v = c.value();
      if (v instanceof Long l) return new Folded(l, true);
      if (v instanceof Integer i) return new Folded(i, false);
      if (v instanceof Short s) return new Folded(s, false);
      if (v instanceof Byte b) return new Folded(b, false);
      if (v instanceof Character ch) return new Folded(ch, false);
      return null;
    }
    if (operand instanceof TacOperand.TacVar v) {
      return knownFoldedConstants.get(v);
    }
    return null;
  }

  /**
   * The result of an arithmetic operation over two constants, or {@code null} when the operation is
   * not arithmetic or the result is not exact.
   *
   * <p>The width of the operands decides the width of the arithmetic: Java's {@code int} does not
   * silently widen, so {@code Integer.MAX_VALUE * 2} overflows and has NO value we could record.
   * Folding it in long arithmetic would produce a plausible-looking number that is not the
   * expression's value.
   */
  private static Folded foldConstants(BinaryOperator op, Folded left, Folded right) {
    if (op == null) return null;
    boolean isLong = left.isLong() || right.isLong();
    try {
      if (isLong) {
        long a = left.value();
        long b = right.value();
        switch (op) {
          case ADD:
            return new Folded(Math.addExact(a, b), true);
          case SUB:
            return new Folded(Math.subtractExact(a, b), true);
          case MUL:
            return new Folded(Math.multiplyExact(a, b), true);
          case DIV:
            // Java's integer division truncates toward zero. Dividing by zero is not a
            // constant expression at all.
            if (b == 0) return null;
            return new Folded(a / b, true);
          default:
            return null;
        }
      }
      int a = (int) left.value();
      int b = (int) right.value();
      switch (op) {
        case ADD:
          return new Folded(Math.addExact(a, b), false);
        case SUB:
          return new Folded(Math.subtractExact(a, b), false);
        case MUL:
          return new Folded(Math.multiplyExact(a, b), false);
        case DIV:
          if (b == 0) return null;
          return new Folded(a / b, false);
        default:
          return null;
      }
    } catch (ArithmeticException overflow) {
      return null;
    }
  }

  /**
   * Record the length of an array allocated with a LITERAL size.
   *
   * <p>{@code new String[3]} has length 3. The size arrives in {@code lhs1} per the TAC's NEWARRAY
   * shape, and it is only a fact about the array when it is a constant -- a computed size ({@code
   * new String[n]}) is not.
   *
   * <p>The array may be bound to a name afterwards ({@code String[] arr = new String[3];}), so the
   * length follows the MOVE as well.
   */
  private void recordArrayLengthIfApplicable(TacInstruction ins) {
    if (!(ins.dest instanceof TacOperand.TacVar dest)) return;
    if (!(ins.lhs1 instanceof TacOperand.Const c)) return;
    Long len = parseLongConst(c);
    if (len == null || len < 0) return;
    knownArrayLengths.put(dest, len);
  }

  /** Per-function reset. Called from the checker's {@code initFunction}. */
  public void clear() {
    lastCompare.clear();
    plainComparisonResults.clear();
    negatedBound.clear();
    comparisonContext.clear();
    activeGuards.clear();
    frameMarkers.clear();
    guardedVars.clear();
    allGuardsSeen.clear();
    knownConstants.clear();
    knownFoldedConstants.clear();
    arrayLengthVars.clear();
    knownArrayLengths.clear();
    derivedGuards.clear();
    derivedGuardedVars.clear();
    propagatableSources.clear();
    guardsPendingFalseEdge.clear();
    activeFalseEdgeGuards.clear();
    guardsByPosition.clear();
    falseEdgeGuardsByPosition.clear();
  }

  /**
   * Feed one instruction into the tracker. Subclass overrides of {@code checkInstruction} should
   * call this AFTER {@code super.checkInstruction} so the inherited MOVE/BINOP propagation has
   * already happened, and BEFORE the checker's own sink check (so {@link #isGuarded} reflects the
   * current instruction's context).
   *
   * <p>Only BRANCH, JUMP, BINOP-with-compare, FIELDLOAD-with-constant, and LABEL are interesting.
   * All other instruction kinds are ignored.
   */
  public void track(TacInstruction ins) {
    switch (ins.kind) {
      case FIELDLOAD -> recordConstantLoadIfApplicable(ins);
      case NEWARRAY -> recordArrayLengthIfApplicable(ins);
      case BINOP -> {
        // The constant fold comes FIRST: a later comparison may use the folded value as its
        // bound.
        recordConstantFoldIfApplicable(ins);
        recordCompareIfApplicable(ins);
        recordLogicalOpIfApplicable(ins);
        // Only call the arith
        // propagator if at least one var
        // is propagatable. The common
        // case (functions with no guards)
        // skips the call entirely.
        if (!propagatableSources.isEmpty()) {
          recordArithIfApplicable(ins);
        }
      }
      case UNARYOP -> {
        // The negation of a literal is a constant, and a comparison against a constant is a
        // guard. Without the fold the comparison's right-hand side is an ordinary variable and
        // the guard is lost.
        recordConstantFoldIfApplicable(ins);
        // The negation of a COMPARISON is a bound too: `!(v < 0)` says `v >= 0`.
        recordNegatedCompareIfApplicable(ins);
      }
      case BRANCH -> onBranch(ins);
      case JUMP -> onJump(ins.label);
      case LABEL -> onLabel(ins);
      case MOVE -> {
        // An array's known length follows the binding: `String[] arr = new String[3];` binds the
        // length-3 array to `arr`, and the fact has to travel with it.
        if (ins.dest instanceof TacOperand.TacVar moveDest
            && ins.lhs1 instanceof TacOperand.TacVar moveSrc) {
          Long len = knownArrayLengths.get(moveSrc);
          if (len != null) knownArrayLengths.put(moveDest, len);
          // A folded constant follows the binding, the same way an array's known length does:
          // `int limit = Integer.MAX_VALUE / 2;` and then `data < limit` are about the same
          // bound.
          Folded folded = knownFoldedConstants.get(moveSrc);
          if (folded != null) knownFoldedConstants.put(moveDest, folded);
        }
        // rebinding a variable retires every guard proved for its previous value.
        //
        // A guard constrains a binding, not a name. `if (x == null) { break; }` establishes
        // `x != null` for whatever `x` holds at that point; a later `x = peek(cur)` binds a
        // different value, and consulting the old fact by name alone hides a real dereference:
        //
        //     while (cur != null) {
        //       StringBuilder x = peek(cur);
        //       if (x == null) { break; }
        //       x = peek(cur);        // new binding
        //       x.length();           // suppressed by the PREVIOUS binding's guard
        //     }
        //
        // Retiring early can only regain a false positive, so this is the safe direction.
        if (ins.dest instanceof TacOperand.TacVar rebound
            && ins.lhs1 instanceof TacOperand.TacVar source
            && rebound != source) {
          retireGuardsFor(rebound);
        }
        // A temporary that holds a comparison result keeps it when it is copied, and keeps the
        // context the comparison was computed in.
        //
        // The comparison's result is what the branch will test, so a copy that loses the
        // comparison leaves the branch with nothing to push -- and the bound the comparison
        // proved is lost with it. The context is the bound that held where the comparison was
        // computed, so the copy carries that too.
        if (ins.dest instanceof TacOperand.TacVar moveDest
            && ins.lhs1 instanceof TacOperand.TacVar moveSrc) {
          java.util.List<Guard> srcCompare = lastCompare.get(moveSrc);
          if (srcCompare != null) {
            java.util.List<Guard> combined = new java.util.ArrayList<>(srcCompare);
            for (Guard g : comparisonContext.getOrDefault(moveSrc, java.util.List.of())) {
              if (!containsGuard(combined, g)) combined.add(g);
            }
            lastCompare.put(moveDest, combined);
            comparisonContext.put(
                moveDest, comparisonContext.getOrDefault(moveSrc, java.util.List.of()));
          }
        }
        if (!propagatableSources.isEmpty()) {
          recordMoveIfApplicable(ins);
        }
      }
      default -> {
        /* LABEL etc. --no-op */
      }
    }
  }

  /**
   * Returns true if {@code var} is currently bounded by an active guard. The check is
   * "best-effort": it returns true if any active guard names this var, regardless of whether the
   * literal bound is the actual MAX/MIN of the type. The sink-specific check (e.g. IntOverflow)
   * does the final semantic check.
   */
  public boolean isGuarded(TacOperand.TacVar var) {
    return guardedVars.contains(var);
  }

  /**
   * Returns true if {@code var} is guarded by an active guard whose operator is {@code op}. Used by
   * checkers that need a specific guard direction (e.g. IntOverflowChecker wants {@code v < MAX}
   * for an ADD op).
   *
   * <p>Only <i>numeric</i> guards answer this query. An array-length bound is not a number, so
   * {@code data < array.length} cannot stand in for {@code data < Integer.MAX_VALUE} -- treating it
   * as if it could is what cost 555 true positives when array-length tracking was first tried.
   */
  public boolean isGuardedBy(TacOperand.TacVar var, BinaryOperator op) {
    for (Guard g : activeGuards) {
      if (g.isNumeric() && g.boundedVar().equals(var) && g.op() == op) return true;
    }
    return false;
  }

  /**
   * Returns the most-specific active guard for {@code var}, or {@code null} if no guard applies.
   * The "most specific" is the top of the active stack (innermost if-block), which is the most
   * relevant for path-sensitive analysis.
   */
  public Guard currentGuardFor(TacOperand.TacVar var) {
    // Search from innermost (top of stack)
    // to outermost. Innermost is most
    // relevant.
    for (Guard g : activeGuards) {
      if (g.boundedVar().equals(var)) return g;
    }
    return null;
  }

  /** Visible for testing. Active guards as an unmodifiable snapshot. */
  public java.util.List<Guard> activeGuards() {
    return new java.util.ArrayList<>(activeGuards);
  }

  /**
   * The bound that holds when this NEGATED comparison's value is true.
   *
   * <p>A checker that builds its own path condition needs this: the guard it recorded for the
   * comparison is the comparison as written ({@code v < L}), and the bound the branch's true edge
   * establishes is the NEGATION of it ({@code v >= L}). The two do not match, and a path condition
   * that conjoins the comparison as written with the sink predicate would refute a path that really
   * exists.
   *
   * @param v the negated value
   * @return the bound, or an empty list when the value is not a negated comparison
   */
  public java.util.List<Guard> negatedBoundFor(TacOperand.TacVar v) {
    if (v == null) return java.util.List.of();
    final java.util.List<Guard> out = negatedBound.get(v);
    return out == null ? java.util.List.of() : out;
  }

  /**
   * All guards that have ever been pushed onto the active stack during this function. Includes
   * guards that have since been popped (e.g. after the if-true block ends). Used by {@code
   * IntOverflowChecker}'s {@code emitSummaryOps} to record bounds on the function summary.
   */
  public java.util.List<Guard> allGuardsSeen() {
    return new java.util.ArrayList<>(allGuardsSeen);
  }

  /**
   * The guards that were ACTIVE at each instruction position, keyed by the instruction's index in
   * the function.
   *
   * <p><b>Why this exists.</b> {@link #allGuardsSeen()} is the union over the whole function, and
   * two guards recorded at different points are <em>not both in force</em> at a given sink. A
   * disjunction of them would be a statement about no path at all: {@code n &gt; 5} from one branch
   * and {@code n &lt; 3} from another can both hold, just not at the same time. Treating them as
   * simultaneous produces a condition that is UNSAT for a path that exists, and suppresses a real
   * finding.
   *
   * <p>The active stack IS path-scoped — a guard is pushed on its BRANCH and popped at the end of
   * its block — so recording the stack's contents at each instruction gives the guards that are
   * genuinely in force there.
   *
   * <p>Recording happens per instruction index, and the snapshot is taken BEFORE the instruction is
   * tracked: the guards in force AT an instruction are the ones established by the branches that
   * lead to it, not the ones the instruction itself establishes.
   */
  private final Map<Integer, java.util.List<Guard>> guardsByPosition = new HashMap<>();

  /**
   * The FALSE-edge facts in force at each instruction position, keyed by the instruction's index.
   *
   * <p>The false-edge table itself is keyed by LABEL and never retires: a fact proved on a branch's
   * false edge stays true for the rest of the function, which is right for the code that FOLLOWS
   * the branch and wrong for a SIBLING arm that the branch's false edge does not reach.
   *
   * <p>Snapshotting it per position is what makes the difference. The engine walks the function's
   * blocks in reverse post-order, and that order visits a branch's false arm BEFORE the true arm's
   * terminator — so a tracker that is fed in walk order hands the false-edge fact to the true arm,
   * and a division by zero that the true arm performs deterministically goes unreported.
   */
  private final Map<Integer, java.util.List<Guard>> falseEdgeGuardsByPosition = new HashMap<>();

  /**
   * Record the guards in force at the instruction at {@code index}.
   *
   * <p>Called by the engine's guard pre-pass, once per instruction, BEFORE the instruction is
   * tracked — so the snapshot describes the state the instruction is reached in.
   *
   * @param index the instruction's index in the function
   */
  public void recordPosition(int index) {
    guardsByPosition.put(index, new java.util.ArrayList<>(activeGuards));
    falseEdgeGuardsByPosition.put(index, falseEdgeGuards());
  }

  /**
   * The guards in force at the instruction at {@code index}.
   *
   * @param index the instruction's index in the function
   * @return the active guards there, or an empty list when the position was not recorded
   */
  public java.util.List<Guard> guardsAt(int index) {
    java.util.List<Guard> guards = guardsByPosition.get(index);
    return guards == null ? java.util.List.of() : guards;
  }

  /**
   * The FALSE-edge facts in force at the instruction at {@code index}.
   *
   * <p>A false-edge fact says what the branch's condition does NOT hold on that edge: the code
   * after {@code if (data == 0) { return 0; }} is reached with {@code data != 0}, and the fact
   * belongs to that code and not to the arm the branch tested.
   *
   * @param index the instruction's index in the function
   * @return the false-edge facts there, or an empty list when the position was not recorded
   */
  public java.util.List<Guard> falseEdgeGuardsAt(int index) {
    java.util.List<Guard> guards = falseEdgeGuardsByPosition.get(index);
    return guards == null ? java.util.List.of() : guards;
  }

  /**
   * Every false-edge fact the tracker holds right now, across all labels.
   *
   * <p>This is the function-wide union, and it is NOT path-scoped: a fact proved on one branch's
   * false edge says nothing about a sibling arm. A caller that needs the facts in force at one
   * point reads {@link #falseEdgeGuardsAt(int)} instead.
   */
  public java.util.List<Guard> falseEdgeGuards() {
    java.util.List<Guard> out = new java.util.ArrayList<>();
    for (java.util.List<Guard> gs : activeFalseEdgeGuards.values()) {
      out.addAll(gs);
    }
    return out;
  }

  /** Whether any position was recorded at all. */
  public boolean hasRecordedPositions() {
    return !guardsByPosition.isEmpty();
  }

  // ─── internal ─────────────────────────────────

  private void recordCompareIfApplicable(TacInstruction ins) {
    BinaryOperator op = ins.binop;
    if (op == null) return;
    // We track BOUNDING_OPS for IntOverflow
    // and NON_ZERO_OPS for DivByZero.
    // Both sets are recorded so the
    // checker can ask isGuardedBy(op) to
    // see which kind of guard applies.
    // FALSE_EDGE_OPS is recorded too, so the BRANCH's false edge can carry the
    // "this literal is excluded here" fact. It is not a bound and never becomes an
    // active guard -- see the FALSE_EDGE_OPS javadoc.
    if (!BOUNDING_OPS.contains(op) && !NON_ZERO_OPS.contains(op) && !FALSE_EDGE_OPS.contains(op)) {
      return;
    }
    if (ins.dest == null || !(ins.dest instanceof TacOperand.TacVar dest)) {
      return;
    }
    TacOperand.TacVar var = null;
    String literalDesc = null;
    boolean flipped = false;
    TacOperand.TacVar boundArray = null;
    if (ins.lhs1 instanceof TacOperand.TacVar v && ins.lhs2 instanceof TacOperand.Const c) {
      var = v;
      literalDesc = c.toString();
    } else if (ins.lhs2 instanceof TacOperand.TacVar v && ins.lhs1 instanceof TacOperand.Const c) {
      // Literal on LHS (e.g. `3 LE pos`).
      // The guard semantics is `pos >= 3`,
      // not `pos <= 3`. Flip the operator so
      // isGuardedBy(pos, GE) matches the
      // intended lower bound.
      var = v;
      literalDesc = c.toString();
      flipped = true;
    } else if (ins.lhs1 instanceof TacOperand.TacVar v
        && ins.lhs2 instanceof TacOperand.TacVar v2
        && knownFoldedConstants.containsKey(v2)) {
      // Compare against a value COMPUTED from constants (e.g. `data < t` where t holds
      // `Integer.MAX_VALUE / 2`). The bound is a NUMBER, so the arithmetic checks and the solver
      // can both read it.
      var = v;
      literalDesc = knownFoldedConstants.get(v2).text();
    } else if (ins.lhs2 instanceof TacOperand.TacVar v
        && ins.lhs1 instanceof TacOperand.TacVar v2
        && knownFoldedConstants.containsKey(v2)) {
      // Same flip, with the computed constant on the LHS.
      var = v;
      literalDesc = knownFoldedConstants.get(v2).text();
      flipped = true;
    } else if (ins.lhs1 instanceof TacOperand.TacVar v
        && ins.lhs2 instanceof TacOperand.TacVar v2
        && knownConstants.containsKey(v2)) {
      // Compare against a
      // FIELDLOAD-loaded "constant"
      // (e.g. `data < t_t24` where
      // t_t24 was loaded from
      // `Byte.MAX_VALUE`).
      var = v;
      literalDesc = knownConstants.get(v2);
    } else if (ins.lhs2 instanceof TacOperand.TacVar v
        && ins.lhs1 instanceof TacOperand.TacVar v2
        && knownConstants.containsKey(v2)) {
      // Same flip for FIELDLOAD-loaded
      // constant on LHS (e.g. `MAX_VALUE GE data`).
      var = v;
      literalDesc = knownConstants.get(v2);
      flipped = true;
    } else if (ins.lhs1 instanceof TacOperand.TacVar v
        && ins.lhs2 instanceof TacOperand.TacVar v2
        && arrayLengthVars.containsKey(v2)) {
      // Compare against an array's length (e.g. `data < array.length`). The bound is dynamic,
      // so the array's identity travels with the guard.
      var = v;
      boundArray = arrayLengthVars.get(v2);
      literalDesc = boundArray.name() + ".length";
    } else if (ins.lhs2 instanceof TacOperand.TacVar v
        && ins.lhs1 instanceof TacOperand.TacVar v2
        && arrayLengthVars.containsKey(v2)) {
      // Same flip, with the array's length on the LHS (e.g. `array.length > data`).
      var = v;
      boundArray = arrayLengthVars.get(v2);
      literalDesc = boundArray.name() + ".length";
      flipped = true;
    }
    if (var == null || literalDesc == null) return;
    BinaryOperator recordedOp = flipped ? flipOperator(op) : op;
    Guard g =
        new Guard(
            var,
            recordedOp,
            literalDesc,
            boundArray,
            boundArray == null ? GuardKind.NUMERIC : GuardKind.ARRAY_LENGTH);
    lastCompare.put(dest, java.util.List.of(g));
    comparisonContext.put(dest, new java.util.ArrayList<>(activeGuards));
    // This value is the result of ONE comparison, so it has a negation: `!(v < L)` proves
    // `v >= L`. Only a conjunction's negation is a disjunction, and a disjunction proves
    // nothing about either arm (see plainComparisonResults).
    plainComparisonResults.add(dest);
  }

  /**
   * Flip a comparison operator when the literal is on the LHS of the comparison (e.g. {@code 3 LE
   * pos} means {@code pos GE 3}, so the recorded op is GE not LE).
   */
  private static BinaryOperator flipOperator(BinaryOperator op) {
    return switch (op) {
      case LE -> BinaryOperator.GE;
      case GE -> BinaryOperator.LE;
      case LT -> BinaryOperator.GT;
      case GT -> BinaryOperator.LT;
      // EQ / NE / non-comparison --no flip
      // (flipping doesn't make semantic sense
      // for these; they remain unchanged).
      default -> op;
    };
  }

  /**
   * Handle short-circuit {@code &&} (LAND) and {@code ||} (LOR). The Juliet goodB2G pattern {@code
   * if (data >= 0 && data < length)} lowers to:
   *
   * <pre>
   *   BINOP t1 = data GE 0
   *   BINOP t3 = data LT length
   *   BINOP t4 = t1 LAND t3   // combined boolean
   *   BRANCH t4, L_then, ...
   * </pre>
   *
   * Without this fix, the {@code BRANCH} on {@code t4} finds no entry in {@code lastCompare} (only
   * {@code t1} and {@code t3} are recorded), so no guard is pushed and the inner if-block is
   * treated as unguarded. CWE-129 fires a false positive on the goodB2G case.
   *
   * <p>The fix: when seeing a {@code LAND} or {@code LOR} BINOP, look up the operand guards in
   * {@code lastCompare} and combine them under the result's destination. The two operators have
   * <i>different</i> semantics, and conflating them was the defect:
   *
   * <ul>
   *   <li>{@code A && B} being true implies A is true <i>and</i> B is true, so the union of the
   *       operands' guards holds. One operand may carry no guard at all -- {@code data >= 0 &&
   *       somethingElse} still proves {@code data >= 0} -- so the union must not require both
   *       operands to be recognised.
   *   <li>{@code A || B} being true implies only that <i>one</i> of them is true, so a guard
   *       established by a single arm does <i>not</i> hold. Only a guard that both arms establish
   *       holds, which is the intersection.
   * </ul>
   *
   * <p>Reading {@code ||} as {@code &&} pushed guards that did not hold, which could hide a real
   * finding. Reading {@code &&} as requiring both arms to be recognised dropped the guards that did
   * hold, which produced a false positive on the corpus's fixed shape {@code data >= 0 && data <
   * array.length}: the second arm bounds the index from above and the first from below, and losing
   * either one makes the index look unchecked.
   */
  private void recordLogicalOpIfApplicable(TacInstruction ins) {
    if (ins.binop != BinaryOperator.LAND && ins.binop != BinaryOperator.LOR) return;
    if (!(ins.dest instanceof TacOperand.TacVar dest)) return;
    if (!(ins.lhs1 instanceof TacOperand.TacVar lhs1)) return;
    if (!(ins.lhs2 instanceof TacOperand.TacVar lhs2)) return;
    final java.util.List<Guard> g1 = lastCompare.get(lhs1);
    final java.util.List<Guard> g2 = lastCompare.get(lhs2);
    final java.util.List<Guard> combined;
    if (ins.binop == BinaryOperator.LAND) {
      // Union: if the conjunction is true, every arm's guard holds.
      if (g1 == null && g2 == null) return;
      combined = new java.util.ArrayList<>();
      if (g1 != null) combined.addAll(g1);
      if (g2 != null) combined.addAll(g2);
    } else {
      // Intersection: if the disjunction is true, only a guard that BOTH arms establish holds.
      //
      // The intersection is often EMPTY -- `index < 0 || index > 2` shares no guard between its
      // arms -- and an empty intersection means the TRUE edge activates nothing, which is correct.
      // The FALSE edge is where the arms pay off, so they are kept for it BEFORE the early return:
      // the empty intersection is the COMMON case, and returning before the arms were kept left
      // the false edge with nothing to negate.
      if (g1 == null || g2 == null) return;
      disjunctionArms.put(dest, java.util.List.of(g1, g2));
      combined = intersectGuards(g1, g2);
      if (combined.isEmpty()) return;
    }
    lastCompare.put(dest, combined);
    // The conjunction was evaluated where its operands were evaluated, so the context of the
    // operands is the context of the conjunction.
    java.util.List<Guard> context = new java.util.ArrayList<>();
    context.addAll(comparisonContext.getOrDefault(lhs1, java.util.List.of()));
    context.addAll(comparisonContext.getOrDefault(lhs2, java.util.List.of()));
    comparisonContext.put(dest, context);
  }

  /**
   * Record the bound that the NEGATION of a comparison proves.
   *
   * <p><b>Why the negation needs its own step.</b> A comparison and its negation are two different
   * facts, and the branch needs the one that matches the value it tests:
   *
   * <pre>
   *   if (v &lt; 0) { ... }        // the TRUE edge proves v &lt; 0
   *   if (!(v &lt; 0)) { ... }      // the TRUE edge proves v &gt;= 0
   * </pre>
   *
   * <p>The second one is the same guard written the other way round, and the program that wrote it
   * means exactly what the first one means. The front end lowers it to a negation of the
   * comparison's result, so the branch tests a value that holds no comparison of its own -- and
   * without this step the branch activates nothing, and the arm is analysed as if it had no guard
   * at all.
   *
   * <p><b>Why only a plain comparison has a negation here.</b> A conjunction's negation is a
   * disjunction, and a disjunction proves nothing about either arm. See {@link
   * #plainComparisonResults}.
   *
   * <p><b>Why the bound stays with the temporary.</b> A NAME that receives the negated value may
   * hold something else on another path, so the bound does not travel with it. See {@link
   * #negatedBound}.
   *
   * @param ins the instruction
   */
  private void recordNegatedCompareIfApplicable(TacInstruction ins) {
    if (ins.unop != UnaryOperator.NOT) return;
    if (!(ins.dest instanceof TacOperand.TacVar dest)) return;
    if (!(ins.lhs1 instanceof TacOperand.TacVar src)) return;
    if (!plainComparisonResults.contains(src)) return;
    final java.util.List<Guard> guards = lastCompare.get(src);
    if (guards == null || guards.size() != 1) return;
    final Guard negated = negate(guards.get(0));
    if (negated == null) return;
    negatedBound.put(dest, java.util.List.of(negated));
  }

  /**
   * Is this guard already in the list?
   *
   * <p>Two guards are the same when they constrain the same variable with the same operator and the
   * same bound -- the array identity counts, because a length bound against one array says nothing
   * about another.
   */
  private static boolean containsGuard(java.util.List<Guard> guards, Guard g) {
    for (Guard other : guards) {
      if (other.boundedVar().equals(g.boundedVar())
          && other.op() == g.op()
          && other.literalDescription().equals(g.literalDescription())
          && java.util.Objects.equals(other.boundArray(), g.boundArray())) {
        return true;
      }
    }
    return false;
  }

  /**
   * The guards that hold under <i>both</i> operand lists.
   *
   * <p>Two guards are the same when they constrain the same variable with the same operator and the
   * same bound -- the array identity counts, because a length bound against one array says nothing
   * about another.
   */
  private static java.util.List<Guard> intersectGuards(
      java.util.List<Guard> a, java.util.List<Guard> b) {
    final java.util.List<Guard> out = new java.util.ArrayList<>();
    for (Guard g1 : a) {
      for (Guard g2 : b) {
        if (g1.boundedVar().equals(g2.boundedVar())
            && g1.op() == g2.op()
            && g1.literalDescription().equals(g2.literalDescription())
            && java.util.Objects.equals(g1.boundArray(), g2.boundArray())) {
          out.add(g1);
          break;
        }
      }
    }
    return out;
  }

  private void onBranch(TacInstruction ins) {
    if (!(ins.lhs1 instanceof TacOperand.TacVar branchCond)) return;
    java.util.List<Guard> guards = lastCompare.get(branchCond);
    if (guards == null || guards.isEmpty()) {
      // A branch on the NEGATION of a comparison proves the negated bound: `!(v < 0)` says
      // `v >= 0`, and the branch's TRUE edge is where that holds.
      guards = negatedBound.get(branchCond);
    }
    if (guards == null || guards.isEmpty()) {
      // The condition may be a disjunction whose arms share no guard, so its TRUE edge proves
      // nothing -- but its FALSE edge proves the negation of every arm, and that is the half the
      // early-return idiom relies on:
      //
      //     if (index < 0 || index > 2) { return null; }
      //     return arr[index];          // index is in [0,2] here
      //
      // So the arms are negated and recorded against the false target.
      java.util.List<java.util.List<Guard>> arms = disjunctionArms.get(branchCond);
      if (arms != null) {
        java.util.List<Guard> negated = negatedArmBounds(arms);
        if (!negated.isEmpty() && ins.falseLabel != null && !ins.falseLabel.isEmpty()) {
          guardsPendingFalseEdge
              .computeIfAbsent(ins.falseLabel, k -> new java.util.ArrayList<>())
              .addAll(negated);
        }
      }
      return;
    }
    // A single BRANCH may activate multiple
    // guards (when the branch cond is a LAND/LOR
    // combination). Push all of them onto the
    // active stack, then mirror onto guardedVars
    // and allGuardsSeen.
    //
    // only push a frame marker if something is actually going on the active
    // stack. A BRANCH whose guards are all false-edge-only (EQ) pushes nothing, and a
    // marker with no matching push would desynchronise the JUMP pop counts.
    final boolean anyPushable = guards.stream().anyMatch(g -> !FALSE_EDGE_OPS.contains(g.op()));
    if (anyPushable) {
      frameMarkers.push(activeGuards.size());
    }
    for (Guard g : guards) {
      allGuardsSeen.add(g);
      // an EQ guard is NOT a bound. "data == 0" says the variable equals a literal,
      // which cannot justify the interval reasoning that isGuarded / isGuardedBy / the Range
      // lattice perform, so it must never enter the active stack or guardedVars. It is
      // recorded against the false edge below and consulted only through isRefutedBy.
      if (FALSE_EDGE_OPS.contains(g.op())) {
        recordFalseEdge(ins.falseLabel, g);
        continue;
      }
      activeGuards.push(g);
      guardedVars.add(g.boundedVar());
      // Mirror onto the fast-path
      // propagation source index.
      propagatableSources.add(g.boundedVar());
    }
  }

  /**
   * record, against the BRANCH's false target, the single value an {@code ==} / {@code !=} guard
   * rules out on that edge.
   *
   * <p>{@code if (v == L) {...} else {...}} reaching the else block means {@code v != L}, and
   * {@code if (v != L) {...} else {...}} means {@code v == L} -- neither excludes a value, so only
   * the EQ case records anything. Bounding operators are skipped: their negation is a range, not an
   * excluded value.
   */
  private void recordFalseEdge(String falseLabel, Guard g) {
    if (falseLabel == null || falseLabel.isEmpty()) return;
    if (g.op() != BinaryOperator.EQ) return;
    guardsPendingFalseEdge.computeIfAbsent(falseLabel, k -> new java.util.ArrayList<>()).add(g);
  }

  /**
   * The bounds that hold on a branch's FALSE edge when its condition is a DISJUNCTION.
   *
   * <p>Reaching the false edge of {@code if (A || B)} means neither arm holds, and De Morgan turns
   * that into the conjunction of the negations:
   *
   * <pre>
   *   !(index &lt; 0 || index &gt; 2)  ==  index &gt;= 0 &amp;&amp; index &lt;= 2
   * </pre>
   *
   * <p>Each negation is expressed in the tracker's own vocabulary: {@code v < L} becomes {@code v
   * >= L} and {@code v <= L} becomes {@code v > L}, and so on. A negation that is not a BOUND is
   * skipped -- the negation of {@code ==} excludes a value rather than bounding it, and the
   * negation of an array-length bound is only meaningful against the same array, so the array
   * identity travels with it.
   *
   * @param arms the two arm guard lists
   * @return the bounds that hold when NEITHER arm holds
   */
  private static java.util.List<Guard> negatedArmBounds(
      java.util.List<java.util.List<Guard>> arms) {
    final java.util.List<Guard> out = new java.util.ArrayList<>();
    for (java.util.List<Guard> arm : arms) {
      if (arm == null) continue;
      for (Guard g : arm) {
        Guard negated = negate(g);
        if (negated != null) out.add(negated);
      }
    }
    return out;
  }

  /**
   * The bound that contradicts {@code g}, or {@code null} when there is none to express.
   *
   * <p>The strictness flips with the operator: {@code v < L} excludes {@code L} and everything
   * above it, so what remains is {@code v >= L}; {@code v <= L} leaves {@code v < L}; {@code v > L}
   * leaves {@code v <= L}; {@code v >= L} leaves {@code v < L}.
   *
   * <p>A bound against an array's length negates to a bound against the SAME array -- the identity
   * has to travel, because a length bound against one array says nothing about another.
   */
  private static Guard negate(Guard g) {
    if (g == null) return null;
    final BinaryOperator op;
    switch (g.op()) {
      case LT -> op = BinaryOperator.GE;
      case LE -> op = BinaryOperator.LT;
      case GT -> op = BinaryOperator.LE;
      case GE -> op = BinaryOperator.GT;
      default -> {
        // `==` excludes a value rather than bounding it, and `!=` has no range meaning.
        return null;
      }
    }
    return new Guard(g.boundedVar(), op, g.literalDescription(), g.boundArray(), g.kind());
  }

  /**
   * activate the guards whose <i>false</i> edge is this label.
   *
   * <p>Reaching {@code L_ELSE_1} in {@code if (v == L) {...} else {...}} proves {@code v != L}. The
   * corresponding true-branch guard was already popped by the JUMP that skips the else block, so
   * without this the else body looks unguarded.
   *
   * <p>False-edge guards are never deactivated here. In a linear IR the else block runs to the
   * merge label and control then falls through into whatever follows, so the fact stays valid for
   * the remainder of the block. That over-approximation can only lose a suppression (regaining a
   * false positive), never invent a missed vulnerability.
   */
  private void onLabel(TacInstruction ins) {
    final String name = ins.label;
    if (name == null || name.isEmpty()) return;
    // entering a loop body invalidates every fact proved before it.
    //
    // The false-edge table is keyed by label and consulted BY NAME, so without this it lives for
    // the rest of the function. Inside a loop that silently suppressed real findings on every later
    // round:
    //
    //     while (cur != null) {
    //       StringBuilder x = peek(cur);     // nullable
    //       if (x == null) { break; }        // records "x != null" for the rest of the function
    //       x = peek(cur);
    //       x.length();                      // round 2: DROPPED
    //     }
    //
    // On the next iteration `x` holds a value produced INSIDE the body, which nothing established
    // outside the loop can constrain. Dropping the facts is the conservative direction: it can only
    // regain a false positive, never hide one.
    //
    // Only the BODY label clears. `L_WHILE_COND_0` is the condition, evaluated before any body fact
    // exists, so clearing there would discard the loop's own guard for no reason.
    if (isLoopBodyLabel(name)) {
      activeFalseEdgeGuards.clear();
      guardsPendingFalseEdge.clear();
    }
    // entering a loop's EXIT label retires the guards the loop CONDITION pushed.
    //
    // `while (a != null) { ... } a.length();` is a real NPE -- the loop may have exited precisely
    // because `a` was null -- but the condition's guard survives the loop:
    //
    //     t_t0 = a NE null
    //     if t_t0 goto L_WHILE_BODY_1 else goto L_WHILE_END_2   // pushes `a != null`
    //     L_WHILE_BODY_1: ...
    //       goto L_WHILE_COND_0        // back edge: isBlockTerminatingJump says false, no pop
    //     L_WHILE_END_2:               // the exit edge FALLS THROUGH -- there is no JUMP here
    //       a.length()                 // still "guarded" -> suppressed
    //
    // The exit edge carries no JUMP, so no pop can ever fire for it. The only place the join is
    // visible is the label itself, so that is where the condition's guards have to go.
    //
    // This is the conservative direction: dropping a guard can only regain a false positive, never
    // hide one. It is scoped to loop-exit labels so an `if`'s merge point, which legitimately
    // inherits its branch's facts, is untouched.
    if (isLoopExitLabel(name)) {
      retireGuardsIntroducedByLoopCondition();
    }
    java.util.List<Guard> pending = guardsPendingFalseEdge.get(name);
    if (pending == null || pending.isEmpty()) return;
    activeFalseEdgeGuards.computeIfAbsent(name, k -> new java.util.ArrayList<>()).addAll(pending);
  }

  /**
   * drop every guard that constrains {@code v}, because {@code v} is being rebound.
   *
   * <p>Covers all three places a guard can live: the active stack, the pending false-edge queue,
   * and the label-keyed false-edge table. Missing the last one is what made the loop case look
   * unaffected by the earlier attempts, because {@code isProvenNonNull} falls back to {@link
   * #isRefutedBy}, which reads that table and nowhere else.
   */
  private void retireGuardsFor(TacOperand.TacVar v) {
    if (v == null) return;
    activeGuards.removeIf(g -> g.boundedVar().equals(v));
    guardedVars.remove(v);
    propagatableSources.remove(v);
    lastCompare.remove(v);
    comparisonContext.remove(v);
    java.util.Iterator<java.util.Map.Entry<String, java.util.List<Guard>>> it =
        activeFalseEdgeGuards.entrySet().iterator();
    while (it.hasNext()) {
      java.util.Map.Entry<String, java.util.List<Guard>> e = it.next();
      e.getValue().removeIf(g -> g.boundedVar().equals(v));
      if (e.getValue().isEmpty()) it.remove();
    }
    java.util.Iterator<java.util.Map.Entry<String, java.util.List<Guard>>> pit =
        guardsPendingFalseEdge.entrySet().iterator();
    while (pit.hasNext()) {
      java.util.Map.Entry<String, java.util.List<Guard>> e = pit.next();
      e.getValue().removeIf(g -> g.boundedVar().equals(v));
      if (e.getValue().isEmpty()) pit.remove();
    }
  }

  /**
   * is this the BODY label of a loop?
   *
   * <p>The translator emits {@code L_WHILE_BODY_n} / {@code L_FOR_BODY_n} for the body and {@code
   * L_WHILE_COND_n} / {@code L_WHILE_END_n} for the condition and the exit. Only the body is the
   * region where pre-loop facts stop applying.
   */
  private static boolean isLoopBodyLabel(String label) {
    if (label == null || label.isEmpty()) return false;
    final String upper = label.toUpperCase(java.util.Locale.ROOT);
    return upper.contains("_BODY_");
  }

  /**
   * is this the EXIT label of a loop, i.e. the point control reaches when the loop condition
   * finally fails?
   *
   * <p>The translator emits {@code L_WHILE_END_n} / {@code L_FOR_END_n} / {@code L_DO_END_n}. A
   * {@code break} also targets an {@code _END_} label, but reaching that label is the same join
   * either way: past it, no fact established inside the loop still holds.
   */
  private static boolean isLoopExitLabel(String label) {
    if (label == null || label.isEmpty()) return false;
    final String upper = label.toUpperCase(java.util.Locale.ROOT);
    return upper.startsWith("L_WHILE_END")
        || upper.startsWith("L_FOR_END")
        || upper.startsWith("L_DO_END");
  }

  /**
   * retire every guard still active when control reaches a loop's exit join.
   *
   * <p>Clearing wholesale rather than popping to a frame marker is deliberate. Any guard whose
   * {@code if}-block already ended has been popped by that block's own JUMP, so what remains on the
   * stack at the loop join belongs to the loop condition. Clearing more can only regain a false
   * positive, never hide a finding.
   */
  private void retireGuardsIntroducedByLoopCondition() {
    if (activeGuards.isEmpty()) return;
    activeGuards.clear();
    frameMarkers.clear();
    guardedVars.clear();
    propagatableSources.clear();
  }

  /**
   * is this JUMP the one that closes an if-block, rather than loop control?
   *
   * <p>True for the jump to a merge label, false for the jump a {@code break} / {@code continue}
   * lowers to. Those target the loop's own labels ({@code L_WHILE_BODY_1}, {@code L_WHILE_END_2},
   * {@code L_FOR_*}...), which belong to the enclosing loop rather than to the guarded block.
   *
   * <p>An unrecognised target answers {@code true}, preserving the pre- behaviour. That direction
   * can only regain a false positive; misjudging a real block-terminating jump the other way would
   * hide a finding.
   */
  private static boolean isBlockTerminatingJump(String target) {
    if (target == null || target.isEmpty()) return true;
    final String upper = target.toUpperCase(java.util.Locale.ROOT);
    return !(upper.startsWith("L_WHILE")
        || upper.startsWith("L_FOR")
        || upper.startsWith("L_DO")
        || upper.contains("CONTINUE")
        || upper.contains("BREAK"));
  }

  private void onJump(String target) {
    if (activeGuards.isEmpty()) return;
    // only the JUMP that ENDS a branch block may pop.
    //
    // `break` and `continue` also lower to an unconditional JUMP, and popping on those
    // desynchronises the stack: two pops for one push, so an outer scope inherits guards it never
    // had. A loop like
    //
    //     while (cur != null) {
    //       StringBuilder x = peek(cur);
    //       if (x == null) { break; }   // JUMP to the loop's end label
    //       x = peek(cur);
    //       x.length();                  // real NPE, suppressed by a leaked guard
    //     }
    //
    // reported nothing, while the identical loop without the `break` reported correctly.
    //
    // The only signal the linear IR carries is the target label. Loop-control targets belong to the
    // enclosing loop, not to the if-block whose guard is on the stack.
    if (!isBlockTerminatingJump(target)) {
      return;
    }
    // Pop to the recorded frame
    // size. The frameMarkers stack records
    // the stack size BEFORE the BRANCH push;
    // pop until the current size matches
    // the top frame marker. This handles
    // multi-guard BRANCH push correctly
    // (without this, only 1 guard pops and
    // the rest leak into the outer scope).
    int targetSize;
    if (frameMarkers.isEmpty()) {
      targetSize = activeGuards.size() - 1;
    } else {
      targetSize = frameMarkers.pop();
    }
    while (activeGuards.size() > targetSize) {
      Guard popped = activeGuards.pop();
      // Only remove the var from guardedVars
      // if no other active guard still names
      // it (handles nested ifs).
      boolean stillGuarded = false;
      for (Guard g : activeGuards) {
        if (g.boundedVar().equals(popped.boundedVar())) {
          stillGuarded = true;
          break;
        }
      }
      if (!stillGuarded) {
        guardedVars.remove(popped.boundedVar());
      }
    }
  }

  /**
   * has {@code var} been proven not to equal {@code literal} on this path?
   *
   * <p>Answers the "early-return guard" idiom:
   *
   * <pre>
   *   if (data == 0) { return 0; }
   *   return a / data;          // isRefutedBy(data, "0") == true
   * </pre>
   *
   * <p>Only false-edge negations count. A guard on the active stack is an if-true condition and
   * says nothing about the value once the block is left.
   */
  public boolean isRefutedBy(TacOperand.TacVar var, String literal) {
    if (var == null || literal == null) return false;
    final String lit = literal.trim();
    for (java.util.List<Guard> gs : activeFalseEdgeGuards.values()) {
      for (Guard g : gs) {
        if (g.boundedVar().equals(var) && g.literalDescription().trim().equals(lit)) {
          return true;
        }
      }
    }
    return false;
  }

  /**
   * name-based variant of {@link #isRefutedBy}, for callers that only have the variable name parsed
   * out of a sink predicate string.
   */
  public boolean isRefutedBy(String varName, String literal) {
    if (varName == null || literal == null) return false;
    final String lit = literal.trim();
    for (java.util.List<Guard> gs : activeFalseEdgeGuards.values()) {
      for (Guard g : gs) {
        if (g.boundedVar().name().equals(varName) && g.literalDescription().trim().equals(lit)) {
          return true;
        }
      }
    }
    return false;
  }

  /**
   * has {@code var} been proven non-zero on this path?
   *
   * <p>Unifies the two shapes that establish the fact, so {@code DivByZeroChecker} (taint family)
   * and {@code BoundaryConstraintChecker} (boundary family) agree instead of one of them reporting
   * a false positive the other already suppressed:
   *
   * <ul>
   *   <li>active NE guard — {@code if (data != 0) { a / data; }}
   *   <li>false-edge EQ guard — {@code if (data == 0) { return 0; } a / data;}
   * </ul>
   *
   * <p>Only the literal {@code 0} is special-cased, because that is the only value whose absence
   * makes an integer divisor unsafe. Callers that need a general "excludes literal L" query use
   * {@link #isRefutedBy(TacOperand.TacVar, String)} directly.
   */
  public boolean isProvenNonZero(TacOperand.TacVar var) {
    if (var == null) return false;
    // The active NE guard may be against a literal other than 0 (`data != -1`), which says
    // nothing about zero. Match the recorded literal, not the operator alone.
    for (Guard g : activeGuards) {
      if (g.boundedVar().equals(var)
          && g.op() == BinaryOperator.NE
          && isZeroLiteral(g.literalDescription())) {
        return true;
      }
    }
    return isRefutedBy(var, "0");
  }

  /** Does this literal description denote the integer zero? Tolerates FIELDLOAD-style text. */
  private static boolean isZeroLiteral(String literalDescription) {
    if (literalDescription == null) return false;
    String t = literalDescription.trim();
    return t.equals("0") || t.equals("+0") || t.equals("-0");
  }

  // ── null-ness guards ──────────────────────────────────────────────────

  /**
   * is {@code var} provably non-null on this path?
   *
   * <p>Two source constructs establish the fact, and both are needed because they appear in
   * opposite halves of the same idiom:
   *
   * <pre>
   *   if (v != null) { v.use(); }   // active guard: NE against the null literal
   *   if (v == null) return;        // false edge: the EQ guard's negation
   *   v.use();                      // safe in both shapes
   * </pre>
   *
   * <p>The second shape is the early-return guard, and it is carried by {@link
   * #activeFalseEdgeGuards} rather than {@link #activeGuards}: the JUMP that ends the then-block
   * pops the guard before the code after the {@code if} is reached, so at the use site the active
   * stack is empty and the fact only exists on the false edge. Reading it from the active stack
   * alone would make the two spellings disagree, which is the same defect fixed for the
   * divide-by-zero case.
   *
   * <p>Only {@code null} is special-cased. {@code v != someOtherValue} says nothing about
   * null-ness, so the literal is matched, not just the operator — the same discipline {@link
   * #isProvenNonZero} applies to zero.
   */
  public boolean isProvenNonNull(TacOperand.TacVar var) {
    if (var == null) return false;
    for (Guard g : activeGuards) {
      if (g.boundedVar().equals(var)
          && g.op() == BinaryOperator.NE
          && isNullLiteral(g.literalDescription())) {
        return true;
      }
    }
    // The early-return shape: `if (v == null) return;` establishes `v != null` on the false edge.
    return isRefutedBy(var, "null");
  }

  /**
   * is {@code var} provably <em>null</em> on this path?
   *
   * <p>Only a true-edge {@code EQ} guard establishes this. A false-edge {@code NE} guard ({@code if
   * (v != null) return;}) leaves {@code v} either null or unreachable, which is not the same as "is
   * null", so it is deliberately not consulted: answering true there would make the NullDeref
   * checker fire on the safe tail of a guard that already returned.
   */
  public boolean isProvenNull(TacOperand.TacVar var) {
    if (var == null) return false;
    for (Guard g : activeGuards) {
      if (g.boundedVar().equals(var)
          && g.op() == BinaryOperator.EQ
          && isNullLiteral(g.literalDescription())) {
        return true;
      }
    }
    return false;
  }

  /**
   * Every variable currently proven non-null by an active or false-edge guard.
   *
   * <p>Exists so an alias-aware consumer does not have to re-implement the two-source rule: it can
   * ask for the proven set once and test membership. Snapshot semantics — the caller gets the set
   * as of this instruction, and a later BRANCH/JUMP will not retroactively change it.
   */
  public java.util.Set<TacOperand.TacVar> provenNonNullVars() {
    java.util.Set<TacOperand.TacVar> out = new java.util.HashSet<>();
    for (Guard g : activeGuards) {
      if (g.op() == BinaryOperator.NE && isNullLiteral(g.literalDescription())) {
        out.add(g.boundedVar());
      }
    }
    for (java.util.List<Guard> gs : activeFalseEdgeGuards.values()) {
      for (Guard g : gs) {
        if (g.op() == BinaryOperator.EQ && isNullLiteral(g.literalDescription())) {
          out.add(g.boundedVar());
        }
      }
    }
    return out;
  }

  /** Does this literal description denote the {@code null} literal? */
  private static boolean isNullLiteral(String literalDescription) {
    if (literalDescription == null) return false;
    return literalDescription.trim().equalsIgnoreCase("null");
  }

  /** Visible for testing. Snapshot of false-edge guards currently in force. */
  public java.util.Map<String, java.util.List<Guard>> activeFalseEdgeGuards() {
    return new java.util.HashMap<>(activeFalseEdgeGuards);
  }

  /**
   * Returns true if {@code var} is currently bounded by an active guard (same as {@link
   * #isGuardedBy}) OR if {@code var} has a derived guard from a prior {@code BINOP} or {@code MOVE}
   * that propagated a guard from a guarded source. Used by checkers like {@code ArrayIndexChecker}
   * that need to recognise "guarded base" patterns (e.g. {@code pos - 3} when {@code pos >= 3} is
   * active).
   */
  public boolean isGuardedByIncludingDerived(TacOperand.TacVar var, BinaryOperator op) {
    return isGuardedByIncludingDerived(activeGuards(), var, op);
  }

  /**
   * Is {@code var} guarded by {@code op}, given the guards that are in force at a point?
   *
   * <p>The same question as {@link #isGuardedByIncludingDerived(TacOperand.TacVar,
   * BinaryOperator)}, asked about a SET of guards instead of the tracker's live state. A checker
   * that reads the engine's position-indexed snapshot passes the guards in force at the sink, and
   * gets an answer about the path that reaches the sink.
   *
   * @param guardsInForce the guards in force at the point
   * @param var the variable
   * @param op the comparison the guard has to state
   * @return true when the variable is guarded by that comparison there
   */
  public boolean isGuardedByIncludingDerived(
      java.util.List<Guard> guardsInForce, TacOperand.TacVar var, BinaryOperator op) {
    if (guardsInForce == null || var == null || op == null) return false;
    for (Guard g : guardsInForce) {
      if (g == null) continue;
      if (!g.boundedVar().equals(var)) continue;
      if (!g.isNumeric()) continue;
      if (g.op() == op) return true;
    }
    java.util.List<Guard> dgs = derivedGuards.get(var);
    if (dgs == null) return false;
    for (Guard g : dgs) {
      if (g.isNumeric() && g.op() == op) return true;
    }
    return false;
  }

  /** Visible for testing. Snapshot of derived-guards map. */
  public java.util.Map<TacOperand.TacVar, java.util.List<Guard>> derivedGuards() {
    return new java.util.HashMap<>(derivedGuards);
  }

  /**
   * Is {@code index} proven to be a valid position in {@code array} on this path?
   *
   * <p>A valid position needs <i>both</i> bounds:
   *
   * <pre>
   *   0 &lt;= index &lt; array.length
   * </pre>
   *
   * <p>Requiring only the lower bound would suppress real findings -- {@code if (data >= 0) {
   * use(array[data]); }} leaves a genuine out-of-bounds access open whenever {@code data} is larger
   * than the array. Requiring only the upper bound would suppress the negative-index case. So the
   * checker asks for both, and the upper bound must be against <i>this</i> array: a bound measured
   * against {@code other.length} says nothing about {@code array}.
   *
   * <p>The lower bound may be a literal bound ({@code data >= 0}) or a derived one ({@code idx =
   * pos - 3} when {@code pos >= 3}), because both prove the index is not negative. The upper bound
   * must be an array-length bound, because no literal upper bound proves the index is inside the
   * array.
   */
  public boolean isIndexProvenInRange(TacOperand.TacVar index, TacOperand.TacVar array) {
    return isIndexProvenInRange(activeGuards(), falseEdgeBoundsFor(index), index, array);
  }

  /**
   * Is the index proven to be a valid position in the array, given the guards in force at a point?
   *
   * <p>The same question as {@link #isIndexProvenInRange(TacOperand.TacVar, TacOperand.TacVar)},
   * asked about the guards that are in force at a POINT instead of the tracker's live state. The
   * two bounds a valid position needs are read from the given sets: the guards in force and the
   * false-edge facts in force.
   *
   * @param guardsInForce the guards in force at the point
   * @param falseEdgeInForce the false-edge facts in force at the point
   * @param index the index the program uses
   * @param array the array the index goes into
   * @return true when the index is proven to be inside the array there
   */
  public boolean isIndexProvenInRange(
      java.util.List<Guard> guardsInForce,
      java.util.List<Guard> falseEdgeInForce,
      TacOperand.TacVar index,
      TacOperand.TacVar array) {
    if (index == null) return false;
    if (!hasLowerBound(guardsInForce, falseEdgeInForce, index)) return false;
    return hasUpperBoundAgainst(guardsInForce, falseEdgeInForce, index, array);
  }

  /**
   * Is {@code var} proven to be non-negative on this path?
   *
   * <p>Both {@code var >= 0} and {@code var > -1} prove it; the strict form is the same fact
   * expressed with a different operator.
   */
  public boolean hasLowerBound(TacOperand.TacVar var) {
    return hasLowerBound(activeGuards(), falseEdgeBoundsFor(var), var);
  }

  /**
   * Is {@code var} proven to be non-negative, given the guards in force at a point?
   *
   * <p>The same question as {@link #hasLowerBound(TacOperand.TacVar)}, asked about a SET of guards
   * instead of the tracker's live state.
   *
   * @param guardsInForce the guards in force at the point
   * @param falseEdgeInForce the false-edge facts in force at the point
   * @param var the variable
   * @return true when the variable is proven to be non-negative there
   */
  private boolean hasLowerBound(
      java.util.List<Guard> guardsInForce,
      java.util.List<Guard> falseEdgeInForce,
      TacOperand.TacVar var) {
    if (var == null) return false;
    for (Guard g : guardsInForce) {
      if (!g.boundedVar().equals(var)) continue;
      if (isNonNegativeBound(g)) return true;
    }
    for (Guard g : falseEdgeInForce) {
      if (!g.boundedVar().equals(var)) continue;
      if (isNonNegativeBound(g)) return true;
    }
    // A derived guard carries the bound through arithmetic (e.g. `idx = pos - 3` under `pos >= 3`).
    java.util.List<Guard> dgs = derivedGuards.get(var);
    if (dgs == null) return false;
    for (Guard g : dgs) {
      if (isNonNegativeBound(g)) return true;
    }
    return false;
  }

  /** Does the guard say that its variable cannot be negative? */
  private static boolean isNonNegativeBound(Guard g) {
    if (g == null || !g.isNumeric()) return false;
    if (g.op() == BinaryOperator.GE && isNonNegativeLiteral(g.literalDescription())) return true;
    if (g.op() == BinaryOperator.GT && isAtLeastMinusOneLiteral(g.literalDescription()))
      return true;
    return false;
  }

  /**
   * The largest value {@code var} can have on this path, or {@code null} when nothing says.
   *
   * <p>A bound is only useful for a question like "can this multiplication overflow?" if the
   * checker can see <b>how big</b> the bound is. {@link #isGuardedBy} answers only "is there a
   * bound of this kind", and that is not enough: {@code data < Integer.MAX_VALUE} does <b>not</b>
   * stop {@code data * 2} from overflowing, while {@code data < (Integer.MAX_VALUE / 2)} does. One
   * of them is a real fix and the other is not, and only the bound's VALUE tells them apart.
   *
   * <p>The strictness is resolved here: {@code var < K} means {@code var <= K - 1} and {@code var
   * <= K} means {@code var <= K}. When several upper bounds are in force, the TIGHTEST one wins.
   *
   * @param var the variable
   * @return the largest value it can take, or {@code null} when no numeric upper bound holds
   */
  public Long upperBoundOf(TacOperand.TacVar var) {
    if (var == null) return null;
    Long best = null;
    for (Guard g : activeGuards) {
      if (!g.isNumeric()) continue;
      if (!g.boundedVar().equals(var)) continue;
      Long bound = parseBoundLiteral(g);
      if (bound == null) continue;
      long effective;
      if (g.op() == BinaryOperator.LT) {
        effective = bound - 1;
      } else if (g.op() == BinaryOperator.LE) {
        effective = bound;
      } else {
        continue;
      }
      if (best == null || effective < best) best = effective;
    }
    return best;
  }

  /**
   * The smallest value {@code var} can have on this path, or {@code null} when nothing says.
   *
   * <p>The mirror of {@link #upperBoundOf}: {@code var > K} means {@code var >= K + 1} and {@code
   * var >= K} means {@code var >= K}. When several lower bounds are in force, the LARGEST one wins.
   *
   * @param var the variable
   * @return the smallest value it can take, or {@code null} when no numeric lower bound holds
   */
  public Long lowerBoundOf(TacOperand.TacVar var) {
    if (var == null) return null;
    Long best = null;
    for (Guard g : activeGuards) {
      if (!g.isNumeric()) continue;
      if (!g.boundedVar().equals(var)) continue;
      Long bound = parseBoundLiteral(g);
      if (bound == null) continue;
      long effective;
      if (g.op() == BinaryOperator.GT) {
        effective = bound + 1;
      } else if (g.op() == BinaryOperator.GE) {
        effective = bound;
      } else {
        continue;
      }
      if (best == null || effective > best) best = effective;
    }
    return best;
  }

  /**
   * Is {@code var} proven to be smaller than {@code array}'s length on this path?
   *
   * <p>When {@code array} is {@code null} there is no array to compare against, so only a bound
   * against a <i>known</i> array length can hold -- and it must not be silently applied to an
   * unknown array.
   */
  public boolean hasUpperBoundAgainst(TacOperand.TacVar var, TacOperand.TacVar array) {
    return hasUpperBoundAgainst(activeGuards(), falseEdgeBoundsFor(var), var, array);
  }

  /**
   * Is {@code var} bounded above by the length of {@code array}, given the guards in force at a
   * point?
   *
   * <p>The same question as {@link #hasUpperBoundAgainst(TacOperand.TacVar, TacOperand.TacVar)},
   * asked about a SET of guards instead of the tracker's live state.
   *
   * @param guardsInForce the guards in force at the point
   * @param falseEdgeInForce the false-edge facts in force at the point
   * @param var the variable
   * @param array the array whose length bounds it
   * @return true when the variable is bounded by that array's length there
   */
  private boolean hasUpperBoundAgainst(
      java.util.List<Guard> guardsInForce,
      java.util.List<Guard> falseEdgeInForce,
      TacOperand.TacVar var,
      TacOperand.TacVar array) {
    if (var == null) return false;
    // The array must be known, and it must be the array the bound was measured against. A bound
    // against an unidentified array cannot be transferred to the array being indexed.
    if (array == null) return false;
    // A bound proved on a branch's FALSE edge counts here as well -- see hasLowerBound.
    for (Guard g : falseEdgeInForce) {
      if (!g.boundedVar().equals(var)) continue;
      if (!g.isArrayLengthBound()) continue;
      if (!array.equals(g.boundArray())) continue;
      if (g.op() == BinaryOperator.LT || g.op() == BinaryOperator.LE) return true;
    }
    for (Guard g : guardsInForce) {
      if (!g.boundedVar().equals(var)) continue;
      if (!g.isArrayLengthBound()) continue;
      if (!array.equals(g.boundArray())) continue;
      // `var < arr.length` and `var <= arr.length` both hold. The second form is a weaker bound
      // that the source spelled out; the boundary checker resolves the strictness.
      if (g.op() == BinaryOperator.LT || g.op() == BinaryOperator.LE) return true;
    }
    // A NUMERIC upper bound can be transferred to an array of KNOWN length.
    //
    // `index <= 2` against an array of length 3 means `index < arr.length`, because 2 < 3. The
    // transfer needs a constant length -- an array of unknown length keeps the old behaviour,
    // where a literal bound proves nothing about it -- and it keeps the array's identity, because
    // `index <= 2` against a length-3 array says nothing about a length-2 one.
    Long length = knownArrayLengths.get(array);
    if (length == null) return false;
    for (Guard g : falseEdgeInForce) {
      if (!g.isNumeric()) continue;
      if (!g.boundedVar().equals(var)) continue;
      Long bound = parseLiteral(g.literalDescription());
      if (bound == null) continue;
      // `var < L` means `var <= L - 1`, and `var <= L` means `var <= L`. Both hold below the
      // array's length when the bound itself is below it.
      long effective;
      if (g.op() == BinaryOperator.LT) {
        effective = bound - 1;
      } else if (g.op() == BinaryOperator.LE) {
        effective = bound;
      } else {
        continue;
      }
      if (effective < length) return true;
    }
    for (Guard g : guardsInForce) {
      if (!g.isNumeric()) continue;
      if (!g.boundedVar().equals(var)) continue;
      Long bound = parseLiteral(g.literalDescription());
      if (bound == null) continue;
      long effective;
      if (g.op() == BinaryOperator.LT) {
        effective = bound - 1;
      } else if (g.op() == BinaryOperator.LE) {
        effective = bound;
      } else {
        continue;
      }
      if (effective < length) return true;
    }
    return false;
  }

  /**
   * The bounds proved for {@code var} on a branch's FALSE edge, for callers outside this class.
   *
   * <p>The range queries inside this class read the table directly. A checker that keeps its OWN
   * range lattice -- the boundary family does -- has to ask for them, because its lattice is not
   * the tracker's.
   *
   * @param var the variable
   * @return the false-edge bounds on it; empty when there are none
   */
  public java.util.List<Guard> falseEdgeBounds(TacOperand.TacVar var) {
    return falseEdgeBoundsFor(var);
  }

  /**
   * The bounds proved for {@code var} on a branch's FALSE edge.
   *
   * <p>These are the facts that hold on the path the code actually takes past a branch, as opposed
   * to the facts on the active stack, which are the branch's TRUE condition. A disjunct's false
   * edge is where a range is proved:
   *
   * <pre>
   *   if (index &lt; 0 || index > 2) { return null; }
   *   return arr[index];              // index is in [0,2] here
   * </pre>
   *
   * @param var the variable
   * @return the false-edge bounds on it; empty when there are none
   */
  private java.util.List<Guard> falseEdgeBoundsFor(TacOperand.TacVar var) {
    java.util.List<Guard> out = new java.util.ArrayList<>();
    if (var == null) return out;
    for (java.util.List<Guard> gs : activeFalseEdgeGuards.values()) {
      for (Guard g : gs) {
        if (g.boundedVar().equals(var)) out.add(g);
      }
    }
    return out;
  }

  /** Does this literal description denote a non-negative integer? */
  private static boolean isNonNegativeLiteral(String literalDescription) {
    if (literalDescription == null) return false;
    Long v = parseLiteral(literalDescription);
    return v != null && v >= 0;
  }

  /** Does this literal description denote -1 (the strict form of "at least zero")? */
  private static boolean isAtLeastMinusOneLiteral(String literalDescription) {
    if (literalDescription == null) return false;
    Long v = parseLiteral(literalDescription);
    return v != null && v == -1L;
  }

  /** Parse a literal description as a long, or {@code null} if it is not numeric. */
  private static Long parseLiteral(String literalDescription) {
    if (literalDescription == null) return null;
    try {
      return Long.parseLong(literalDescription.trim());
    } catch (NumberFormatException nfe) {
      return null;
    }
  }

  /**
   * Propagate guards through arithmetic {@code BINOP}. When {@code dest = var ± literal} and {@code
   * var} is active-guarded, add {@code dest} to {@link #derivedGuards} with the same operator and
   * an adjusted literal. For {@code GE}/{@code GT} (lower-bound) we only propagate when the
   * resulting bound is non-negative (otherwise the index could be negative).
   */
  private void recordArithIfApplicable(TacInstruction ins) {
    BinaryOperator op = ins.binop;
    if (op != BinaryOperator.ADD && op != BinaryOperator.SUB) return;
    if (!(ins.dest instanceof TacOperand.TacVar dest)) return;
    if (ins.lhs1 == null || ins.lhs2 == null) return;

    // Find which side is the "var" (TacVar) and which is the "literal" (Const).
    TacOperand.TacVar varOp = null;
    Long literal = null;
    if (ins.lhs1 instanceof TacOperand.TacVar v && ins.lhs2 instanceof TacOperand.Const c) {
      varOp = v;
      literal = parseLongConst(c);
    } else if (ins.lhs2 instanceof TacOperand.TacVar v && ins.lhs1 instanceof TacOperand.Const c) {
      varOp = v;
      literal = parseLongConst(c);
    }
    if (varOp == null || literal == null) return;

    // Fast-path: if varOp is not
    // in the propagatable source set, no
    // propagation can happen. Skip the more
    // expensive lookups. This is the common
    // case (most BINOPs in a function have
    // no relation to a guarded var).
    if (!propagatableSources.contains(varOp)) return;

    // Compute the offset: ADD adds, SUB subtracts.
    // (The TAC BINOP convention is lhs1 OP lhs2 = result.)
    long offset = (op == BinaryOperator.ADD) ? literal : -literal;

    // Use allGuardsSeen (cumulative, per-function)
    // rather than activeGuards (current stack) to find
    // candidate guards. The DFA worklist processes
    // instructions in BB-RPO order, which can visit a
    // BINOP after the matching JUMP has popped the
    // active guard. allGuardsSeen records every guard
    // that was ever pushed during this function and is
    // not popped, so it's robust to any worklist
    // order. The propagation itself is conservative:
    // once added, a derived guard is not removed.
    java.util.List<Guard> varGuards = new java.util.ArrayList<>();
    for (Guard g : allGuardsSeen) {
      if (g.boundedVar().equals(varOp)) {
        varGuards.add(g);
      }
    }
    // Also check derivedGuards for chain propagation
    // (e.g. y = x - 1 where x = pos - 3, propagated).
    java.util.List<Guard> xDerived = derivedGuards.get(varOp);
    if (xDerived != null) {
      for (Guard g : xDerived) {
        if (g.boundedVar().equals(varOp)) varGuards.add(g);
      }
    }
    if (varGuards.isEmpty()) return;

    // For each guard, compute the propagated guard and add to derived.
    java.util.List<Guard> newDerived = new java.util.ArrayList<>();
    for (Guard g : varGuards) {
      Long bound = parseBoundLiteral(g);
      if (bound == null) continue;
      long newBound = bound + offset;
      // For GE (lower bound, inclusive): only useful
      // if newBound >= 0.
      if (g.op() == BinaryOperator.GE && newBound < 0) {
        continue;
      }
      // For GT (lower bound, strict): `t > newBound`
      // is equivalent to `t >= newBound+1` for
      // integer arithmetic. Allow newBound >= -1
      // (which means t >= 0).
      if (g.op() == BinaryOperator.GT && newBound < -1) {
        continue;
      }
      String newLiteral = String.valueOf(newBound);
      newDerived.add(new Guard(dest, g.op(), newLiteral));
    }
    if (newDerived.isEmpty()) return;
    derivedGuards.merge(
        dest,
        newDerived,
        (old, add) -> {
          // Bound the merged list. Without this,
          // the merge lambdas accumulate without DERIVED_GUARD_CAP, and a
          // 3682-file Juliet dir OOMs in the recordMove path
          // even with the early-return guard. DERIVED_GUARD_CAP at DERIVED_GUARD_CAP.
          java.util.List<Guard> combined = new java.util.ArrayList<>(old);
          for (Guard g : add) {
            if (combined.size() >= DERIVED_GUARD_CAP) break;
            combined.add(g);
          }
          return combined;
        });
    derivedGuardedVars.add(dest);
    // Mirror onto the fast-path
    // propagation source index so chain
    // propagation (e.g. y = x - 1 where
    // x = pos - 3) works without an extra
    // hash lookup.
    propagatableSources.add(dest);
  }

  /**
   * Propagate guards through {@code MOVE}. When {@code dest = var} and {@code var} is
   * active-guarded, propagate the same guards to {@code dest}. Used for the {@code MOVE t_alias =
   * var} pattern where the alias gets the same bounds.
   */
  private void recordMoveIfApplicable(TacInstruction ins) {
    if (!(ins.dest instanceof TacOperand.TacVar dest)) return;
    if (!(ins.lhs1 instanceof TacOperand.TacVar src)) return;
    // Fast-path: see recordArithIfApplicable
    // for the same gate.
    if (!propagatableSources.contains(src)) return;
    // -bound the per-dest and per-src derived-guards
    // lists. Without this, Juliet variant 22 / 51 / 81 cross-
    // file scans blow up the list unbounded: every MOVE on a
    // propagated var adds a new entry, and merge() then
    // doubles on subsequent MOVEs. The OOM shows up at line
    // 791 (the per-src loop) because src's own derivedGuards
    // list grew without bound as callers chained 22a --22b --        // ... --sink across thousands
    // of files. DERIVED_GUARD_CAP both sides at
    // 64 entries --well above the realistic per-var guard
    // count (single digits in practice for Juliet-style
    // inputs), so the FP / FN surface is unchanged.
    final int DERIVED_GUARD_CAP = 64;
    java.util.List<Guard> existing = derivedGuards.get(dest);
    if (existing != null && existing.size() >= DERIVED_GUARD_CAP) {
      derivedGuardedVars.add(dest);
      propagatableSources.add(dest);
      return;
    }
    // Same as recordArithIfApplicable, use
    // allGuardsSeen for worklist-order robustness.
    // -- bound srcGuards. allGuardsSeen grows
    // unbounded as Juliet variant 22 / 51 chains accumulate
    // guards across 1000+ files; iterating the full set
    // and copying entries that match src turns srcGuards
    // into another unbounded list. DERIVED_GUARD_CAP at DERIVED_GUARD_CAP.
    java.util.List<Guard> srcGuards = new java.util.ArrayList<>();
    if (allGuardsSeen.size() <= DERIVED_GUARD_CAP) {
      for (Guard g : allGuardsSeen) {
        if (g.boundedVar().equals(src)) srcGuards.add(g);
      }
    } else {
      // allGuardsSeen already at scale -- treat as
      // "everything is bounded". Conservatively
      // bound the dest to any literal we've seen.
      srcGuards.add(
          new Guard(
              src,
              io.github.maijunsec.plumb.tac.ir.BinaryOperator.LT,
              "<guard-DERIVED_GUARD_CAP>"));
    }
    java.util.List<Guard> xDerived = derivedGuards.get(src);
    if (xDerived != null) {
      // DERIVED_GUARD_CAP the src contribution to the per-call
      // accumulation. The full src list is preserved in
      // derivedGuards for the next MOVE; we just don't
      // blow up the call-time srcGuards array.
      int limit = Math.min(xDerived.size(), DERIVED_GUARD_CAP);
      for (int i = 0; i < limit; i++) {
        Guard g = xDerived.get(i);
        if (g.boundedVar().equals(src)) srcGuards.add(g);
      }
    }
    if (srcGuards.isEmpty()) return;
    // For MOVE, copy guards verbatim (no offset adjustment).
    java.util.List<Guard> newDerived = new java.util.ArrayList<>();
    for (Guard g : srcGuards) {
      newDerived.add(new Guard(dest, g.op(), g.literalDescription()));
    }
    derivedGuards.merge(
        dest,
        newDerived,
        (old, add) -> {
          // Bound the merged list. Without this,
          // the merge lambdas accumulate without DERIVED_GUARD_CAP, and a
          // 3682-file Juliet dir OOMs in the recordMove path
          // even with the early-return guard. DERIVED_GUARD_CAP at DERIVED_GUARD_CAP.
          java.util.List<Guard> combined = new java.util.ArrayList<>(old);
          for (Guard g : add) {
            if (combined.size() >= DERIVED_GUARD_CAP) break;
            combined.add(g);
          }
          return combined;
        });
    derivedGuardedVars.add(dest);
    propagatableSources.add(dest);
  }

  /**
   * Parse a {@link TacOperand.Const} as a {@code long}, or {@code null} if it is not a numeric
   * literal. Used to compute arithmetic offsets for derived guard propagation.
   */
  private static Long parseLongConst(TacOperand.Const c) {
    if (c == null) return null;
    Object v = c.value();
    if (v instanceof Long l) return l;
    if (v instanceof Integer i) return (long) i;
    if (v instanceof Short s) return (long) s;
    if (v instanceof Byte b) return (long) b;
    if (v instanceof Character ch) return (long) (int) ch;
    if (v instanceof Number n) return n.longValue();
    return null;
  }

  /**
   * Parse a guard's literal description as a {@code long} bound. Returns {@code null} if the
   * literal is not numeric (e.g. {@code "<array-length>"} or {@code "Byte.MAX_VALUE"}).
   */
  private static Long parseBoundLiteral(Guard g) {
    String desc = g.literalDescription();
    if (desc == null) return null;
    try {
      return Long.parseLong(desc.trim());
    } catch (NumberFormatException nfe) {
      return null;
    }
  }
}
