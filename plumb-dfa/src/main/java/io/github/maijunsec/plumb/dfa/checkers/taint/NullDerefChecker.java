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
 * Decompiled with CFR 0.152.
 *
 * Could not load the following classes:
 *  io.github.maijunsec.plumb.dfa.engine.AnalysisContext
 *  io.github.maijunsec.plumb.dfa.engine.Finding
 *  io.github.maijunsec.plumb.dfa.taint.TaintDomain
 *  io.github.maijunsec.plumb.dfa.taint.TaintDomain$PointerTaint
 *  io.github.maijunsec.plumb.dfa.taint.TaintRule
 *  io.github.maijunsec.plumb.dfa.taint.TaintedCheckerBase
 *  io.github.maijunsec.plumb.tac.ir.TacFunction
 *  io.github.maijunsec.plumb.tac.ir.TacInstruction
 *  io.github.maijunsec.plumb.tac.ir.TacInstruction$Kind
 *  io.github.maijunsec.plumb.tac.ir.TacOperand
 *  io.github.maijunsec.plumb.tac.ir.TacOperand$Const
 *  io.github.maijunsec.plumb.tac.ir.TacOperand$Const$Kind
 *  io.github.maijunsec.plumb.tac.ir.TacOperand$TacVar
 */
package io.github.maijunsec.plumb.dfa.checkers.taint;

import io.github.maijunsec.plumb.dfa.engine.AnalysisContext;
import io.github.maijunsec.plumb.dfa.taint.TaintDomain;
import io.github.maijunsec.plumb.dfa.taint.TaintRule;
import io.github.maijunsec.plumb.dfa.taint.TaintedCheckerBase;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.tac.ir.CalleeKeyNormalizer;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;

public final class NullDerefChecker extends TaintedCheckerBase {
  public NullDerefChecker() {
    super(
        new TaintRule(
            "dfa-taint-null-dereference",
            "plumb.nullable.may-be-null",
            "pointer.deref.sinks",
            "CWE-476",
            "HIGH",
            (TaintDomain) TaintDomain.PointerTaint.INSTANCE));
  }

  // Separate map for "may be null" taint.
  // We CANNOT reuse taintedVars (the base class's map) because
  // it already marks every function parameter as "untrusted
  // source" via initFunction — that would cause massive false
  // positives: any param passed to a CALL would fire CWE-690
  // because every param is "tainted" by the base class.
  // We need a *distinct* nullness domain.
  private final java.util.Map<TacOperand.TacVar, String> nullTaintedVars =
      new java.util.LinkedHashMap<>();

  /**
   * path-sensitive null guards for the current function.
   *
   * <p>Owned here rather than borrowed from the base class, for the same reason {@link
   * DivByZeroChecker} owns one: the guard state is per-function and per-checker, and the base class
   * keeps its own instance private.
   */
  private final io.github.maijunsec.plumb.dfa.taint.GuardTracker nullGuards =
      new io.github.maijunsec.plumb.dfa.taint.GuardTracker();

  /**
   * Path-independent nullability facts: statically non-nullable declared types, and explicit null
   * checks.
   *
   * <p>Separate from {@link #nullGuards} because the two answer different questions. The guard
   * tracker asks "proven non-null on <i>this path</i>?"; this one asks "is this variable's
   * <i>type</i> incapable of holding null, or has a check already run?".
   *
   * <p>Both may suppress a finding. Neither may establish that a call site is safe -- see {@link
   * io.github.maijunsec.plumb.dfa.taint.NullabilityFacts} for why that distinction matters for
   * Kotlin.
   */
  private final io.github.maijunsec.plumb.dfa.taint.NullabilityFacts nullability =
      new io.github.maijunsec.plumb.dfa.taint.NullabilityFacts();

  /**
   * Clear per-function state on function boundary. The earlier code cleared on the first
   * instruction of each function but that was ordered AFTER the null-MOVE handler, so the first
   * null assignment was added then immediately removed. Using {@link #initFunction} clears the map
   * BEFORE any instruction runs, fixing the bug.
   */
  @Override
  public void initFunction(AnalysisContext ctx, TacFunction fn) {
    super.initFunction(ctx, fn);
    this.nullTaintedVars.clear();
    this.nullGuards.clear();
    this.nullability.clear();
    // Seed the type-system facts for this function's parameters and locals.
    //
    // A frontend that read a language's type system marks non-nullable types as such
    // (TacType.isNullable() == false). For Java every reference type is nullable, so this
    // seeds nothing and Java behaviour is unchanged. For Kotlin it seeds every
    // non-nullable declaration -- which is exactly the false positive we want to remove.
    seedTypeSystemFacts(fn);
  }

  /**
   * Records the statically non-nullable declarations of a function.
   *
   * <p>Parameters and locals are seeded from their declared {@link TacOperand.TacVar#type()}. A
   * temporary produced by a call is deliberately NOT seeded: its type comes from the callee's
   * signature, and a Java method seen from Kotlin has a platform type that may still be null.
   */
  private void seedTypeSystemFacts(TacFunction fn) {
    if (fn == null) return;
    seedAll(fn.params());
    seedAll(fn.locals());
  }

  private void seedAll(java.util.List<TacOperand.TacVar> vars) {
    if (vars == null) return;
    for (TacOperand.TacVar v : vars) {
      if (v == null) continue;
      if (v.type() != null && v.type().isReference() && !v.type().isNullable()) {
        this.nullability.recordNonNullType(
            v, "declared type " + v.type().displayName() + " is non-nullable");
      }
    }
  }

  public void checkInstruction(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    TacOperand.TacVar d;
    TacOperand.Const c;
    TacOperand tacOperand;
    super.checkInstruction(ins, fn, ctx);
    // track guards AFTER super, so the base class's MOVE/BINOP handling has run and this
    // instruction's context is complete before the guard set is consulted below.
    this.nullGuards.track(ins);
    // An explicit null check proves the value non-null from here on. This is the
    // control-flow half of the nullability story: the type system says what the
    // DECLARATION allows, and this says what this PATH has established.
    if (ins.kind == TacInstruction.Kind.NULL_CHECK && ins.dest instanceof TacOperand.TacVar nv) {
      this.nullability.recordProvenByCheck(nv, "null check on this path");
      // A proven value is not a may-be-null value. If the null map had it (e.g. it was
      // assigned null earlier and then checked), the check retires that fact.
      this.nullTaintedVars.remove(nv);
    }
    if (ins.kind == TacInstruction.Kind.MOVE
        && ins.lhs1 instanceof TacOperand.Const
        && ((TacOperand.Const) ins.lhs1).kind() == TacOperand.Const.Kind.NULL
        && ins.dest instanceof TacOperand.TacVar) {
      d = (TacOperand.TacVar) ins.dest;
      this.nullTaintedVars.put(d, "null-literal");
    }
    // Mark CALL dest as "may be null" if callee name
    // contains "Bad" / "getNull" / etc.
    // (a name-based heuristic).
    if (ins.kind == TacInstruction.Kind.CALL
        && ins.calleeSig != null
        && ins.dest instanceof TacOperand.TacVar) {
      String sig = ins.calleeSig;
      String shortName = CalleeKeyNormalizer.methodNameOf(sig, ".", "#");
      if (shortName.contains("Bad")
          || shortName.contains("Null")
          || shortName.contains("null")
          || shortName.contains("Nullable")) {
        this.nullTaintedVars.put((TacOperand.TacVar) ins.dest, "may-return-null:" + sig);
      }
    }
    // Propagate through MOVE in the null map.
    // When the source is NOT null-tainted,
    // we MUST remove the dest from nullTaintedVars
    // because the dest is being reassigned. Without
    // this, a pattern like
    //     File tempFile = null;        // dest marked null-literal
    //     try { tempFile = File.createTempFile(...); } // no MOVE propagation
    //     finally { if (tempFile != null) { tempFile.delete(); } }
    // falsely fires because tempFile stays in
    // nullTaintedVars from the initial null
    // assignment, even after the non-null
    // reassignment. The bug previously produced
    // hundreds of FPs on CWE-378 / CWE-459.
    if (ins.kind == TacInstruction.Kind.MOVE
        && ins.lhs1 instanceof TacOperand.TacVar mvSrc
        && ins.dest instanceof TacOperand.TacVar mvDest) {
      if (this.nullTaintedVars.containsKey(mvSrc)) {
        this.nullTaintedVars.put(mvDest, "move-from:" + mvSrc.name());
      } else if (!isFunctionLocalOrParam(fn, mvSrc)) {
        // clear ONLY when the source is provably a fresh non-null value.
        //
        // The previous test was "the source is absent from the map", which conflates two very
        // different things and is wrong in the direction that hides findings:
        //
        //   - the source is a CALL result the null heuristic declined to mark (e.g.
        //     File.createTempFile), which really is a fresh value and must clear the dest, or the
        //     try/finally pattern above fires hundreds of CWE-378 / CWE-459 false positives;
        //   - the source is merely a LOCAL or PARAMETER with no recorded fact, which proves
        //     nothing at all.
        //
        // So the removal is conditioned on the source actually being a call result rather than on
        // its absence from the map. This also fixes the loop case the same bug caused in
        // NullDerefFromReturnDfaChecker: on a back edge a call result is re-marked, and the
        // erasure can no longer destroy a fact the back edge just reintroduced.
        this.nullTaintedVars.remove(mvDest);
      }
    }
    // Clear per-function state is done in initFunction now.
    // The old "first instruction clear" was ordered after the
    // null-MOVE handler, causing the first null assignment to
    // be added then immediately cleared.
    if (ins.kind != TacInstruction.Kind.FIELDLOAD
        && ins.kind != TacInstruction.Kind.FIELDSTORE
        && ins.kind != TacInstruction.Kind.ARRAYLOAD
        && ins.kind != TacInstruction.Kind.ARRAYSTORE
        && ins.kind != TacInstruction.Kind.CALL) {
      return;
    }
    // TAC CALL puts receiver at args[0], not lhs1.
    TacOperand.TacVar receiver = null;
    if (ins.kind == TacInstruction.Kind.CALL && ins.args != null && !ins.args.isEmpty()) {
      receiver =
          (ins.args.get(0) instanceof TacOperand.TacVar)
              ? (TacOperand.TacVar) ins.args.get(0)
              : null;
    } else {
      receiver = (ins.lhs1 instanceof TacOperand.TacVar) ? (TacOperand.TacVar) ins.lhs1 : null;
    }
    if (receiver == null) return;
    // Use the separate null map — NOT the base class's
    // taintedVars (which marks every param as untrusted).
    if (!this.nullTaintedVars.containsKey(receiver)) {
      return;
    }
    // suppress when this receiver is provably non-null on the current path, including by
    // ALIAS. See suppressReasonFor for why the alias step is sound and what it deliberately does
    // not do.
    String suppressed = suppressReasonFor(receiver, fn, ctx);
    if (suppressed != null) {
      return;
    }
    String src = (String) this.nullTaintedVars.get(receiver);
    ctx.reporter()
        .report(
            Finding.dfa(
                this.rule.ruleId(),
                this.rule.ruleId(),
                switch (ins.kind) {
                  case FIELDLOAD ->
                      "Null dereference: field load on null receiver " + receiver.name();
                  case FIELDSTORE ->
                      "Null dereference: field store on null receiver " + receiver.name();
                  case ARRAYLOAD ->
                      "Null dereference: array load on null handle " + receiver.name();
                  case ARRAYSTORE ->
                      "Null dereference: array store on null handle " + receiver.name();
                  case CALL -> "Null dereference: method call on null receiver " + receiver.name();
                  default -> "Null dereference at " + String.valueOf(ins);
                },
                this.rule.severity(),
                ins.kind == TacInstruction.Kind.CALL ? "CWE-690" : this.rule.cwe(),
                "",
                ins.line,
                ins.column,
                "may-be-null: " + src));
  }

  /**
   * why this dereference must NOT be reported, or {@code null} to report it.
   *
   * <p>A non-null guard constrains the <em>object</em>, not the variable name. So when {@code if (a
   * != null)} holds on this path and {@code b} may hold the same object as {@code a}, {@code b} is
   * non-null here as well — and the reverse-scan that flagged {@code b} has simply missed that the
   * path already established the fact. That is why consulting the alias class removes findings
   * instead of adding them: every branch below can only conclude "this path proves the receiver
   * safe", never "this path might make it less safe".
   *
   * <p>What this deliberately does NOT do, because it would invert the guarantee:
   *
   * <ul>
   *   <li>It does not propagate null-ness through aliases. Only the non-null direction is used.
   *       Concluding "b may be null because a may be null" would add findings, and a conservative
   *       alias map makes that fire on unrelated same-type locals.
   *   <li>It does not treat an empty alias class as proof of uniqueness. An empty result means the
   *       solver has no information (not installed, or the receiver is a parameter whose points-to
   *       set is empty), so the code falls through to reporting exactly as it did before .
   * </ul>
   *
   * @return a short reason for suppression, or {@code null} to report.
   */
  private String suppressReasonFor(
      TacOperand.TacVar receiver, TacFunction fn, AnalysisContext ctx) {
    if (this.nullGuards.isProvenNonNull(receiver)) {
      return "proven non-null on this path";
    }
    // The path-independent facts come next: an explicit null check on this path, or a
    // declaration whose type cannot hold null.
    //
    // The order matters: the guard tracker is path-sensitive, so its answer is the
    // strongest one available; the check fact is also path-sensitive but established at a
    // specific point; the type fact holds on every path but is the weakest, because it
    // describes the declaration rather than the runtime.
    String byFact = this.nullability.reasonIfNonNull(receiver);
    if (byFact != null) {
      // A declared non-null type does NOT override an explicit null assignment.
      //
      // The type says what the DECLARATION permits; the assignment says what this
      // PATH actually put in the variable. When they disagree, the assignment wins,
      // because the dereference is about the runtime value:
      //
      //     var s: String = "x"   // Kotlin: declared non-null
      //     s = null              // (only reachable via a platform type or unsafe cast)
      //     s.length()            // REAL NPE -- the declaration does not save it
      //
      // The null-literal fact is a direct observation of a value, so it outranks an
      // inferred property of the type. Without this ordering a Kotlin non-null
      // declaration would silence a genuine null dereference.
      String nullSource = this.nullTaintedVars.get(receiver);
      if (nullSource != null && nullSource.startsWith("null-literal")) {
        return null;
      }
      return byFact;
    }
    if (ctx == null || fn == null || receiver == null) {
      return null;
    }
    java.util.Set<TacOperand.TacVar> aliases = ctx.aliasClassOf(fn, receiver);
    if (aliases.isEmpty()) {
      // No alias information. Fall through and report: absence of proof is not proof of safety.
      return null;
    }
    // the receiver's OWN nullability vetoes the alias argument.
    //
    // Copy-equivalence is a union-find: `String b = a;` unions b into a's class, and union-find is
    // monotonic, so a later `b = getNullValue();` can never un-union it. b then carries a's
    // "proven non-null" forever, even though it denotes a different reference:
    //
    //     String a = head;
    //     if (a == null) { return 0; }   // a proven non-null
    //     String b = a;                   // b joins a's class
    //     b = getNullValue();             // b rebound to a possibly-null call result
    //     b.length();                     // REAL NPE, suppressed via the STALE alias `a`
    //
    // The sibling rule `NullDerefFromReturnDfaChecker.isFullyGuardedByAlias` already consults the
    // receiver's own nullability for exactly this reason, which is why the two rules disagreed on
    // identical code. Consulted here too, so both suppress or neither does.
    //
    // Conservative direction: a true answer can only regain a finding.
    if (ctx.mayBeNull(fn, receiver)) {
      return null;
    }
    java.util.Set<TacOperand.TacVar> proven = this.nullGuards.provenNonNullVars();
    for (TacOperand.TacVar alias : aliases) {
      if (proven.contains(alias)) {
        return "alias " + alias.name() + " is proven non-null on this path";
      }
    }
    return null;
  }

  /**
   * is this variable one of the function's own locals or parameters?
   *
   * <p>A TAC temp is not. That distinction is the whole fix: a temp holding a CALL result is a
   * fresh value, whereas a local or parameter with no recorded null-fact proves nothing about what
   * it holds. Keying on "absent from the map" instead is what let a real nullable fact be erased.
   */
  private static boolean isFunctionLocalOrParam(TacFunction fn, TacOperand.TacVar v) {
    if (fn == null || v == null) return false;
    for (TacOperand.TacVar local : fn.locals()) {
      if (local == v) return true;
    }
    for (TacOperand.TacVar param : fn.params()) {
      if (param == v) return true;
    }
    return false;
  }
}
