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
package io.github.maijunsec.plumb.dfa.checkers.taint;

import io.github.maijunsec.plumb.dfa.engine.AnalysisContext;
import io.github.maijunsec.plumb.dfa.points.AbstractObject;
import io.github.maijunsec.plumb.dfa.taint.GuardTracker;
import io.github.maijunsec.plumb.dfa.taint.TaintDomain;
import io.github.maijunsec.plumb.dfa.taint.TaintRule;
import io.github.maijunsec.plumb.dfa.taint.TaintedCheckerBase;
import io.github.maijunsec.plumb.dfa.taint.TruthinessGuards;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.tac.ir.CalleeKeyNormalizer;
import io.github.maijunsec.plumb.tac.ir.CalleeKeyParts;
import io.github.maijunsec.plumb.tac.ir.SourceLanguage;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import io.github.maijunsec.plumb.tac.ir.TacProgram;
import io.github.maijunsec.plumb.tac.ir.TacType;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * null-dereference of a value that came from a call, decided with alias knowledge.
 *
 * <h2>Relation to the AST rule</h2>
 *
 * <p>This is the dataflow counterpart of {@code
 * io.github.maijunsec.plumb.style.security.NullDerefFromReturnAstCheck}. Both express the same rule
 * name ({@code NULL_DEREF_FROM_RETURN}) and are registered under different ids — the AST one as
 * {@code ast-security-null-deref-from-return-ast}, this one as {@code
 * dfa-taint-null-deref-from-return} — deliberately, so both run. Neither is a migration of the
 * other:
 *
 * <ul>
 *   <li>the AST rule also fires when the TAC translation failed, and it needs no dataflow engine;
 *   <li>this rule can see through containers, fields and cross-method returns, which a syntactic
 *       name walk cannot.
 * </ul>
 *
 * <h2>What the dataflow side adds</h2>
 *
 * <p>Three things, in increasing order of how much they matter:
 *
 * <ol>
 *   <li><b>Every call result is nullable, not just ones with suggestive names.</b> The AST rule and
 *       {@link NullDerefChecker} both restrict "might be null" to a {@code null} literal or a
 *       method whose name contains {@code Bad}/{@code Null}/{@code Nullable} — a name-based
 *       heuristic. This rule treats <em>any</em> value arriving from a call as possibly null, which
 *       is what a caller of an unknown method actually has to assume.
 *   <li><b>A call the engine could not see inside is asked, not assumed.</b> A resolved call's
 *       result may be null on the strength of the callee being unknown. A black-box call is a
 *       weaker premise — the engine knows nothing about the callee at all — and for a language
 *       whose third-party calls are all black boxes that premise is true of every call in the
 *       program. So the catalogue's {@code nullable-return.calls} family names the calls whose
 *       result really may be absent, and only those are treated as nullable, and only in the
 *       languages the catalogue declares: in a language it does not cover the premise has no
 *       source.
 *   <li><b>A guard transfers across aliases, but only where it covers the whole reference.</b>
 *       {@code if (a == null) return;} constrains the object {@code a} denotes, so it covers every
 *       name whose points-to set is <em>contained</em> in {@code a}'s. It does not cover a name
 *       that may also hold some other, unguarded object; see {@link #isFullyGuardedByAlias} for why
 *       the weaker "some alias is guarded" test manufactures false negatives.
 *   <li><b>A fresh allocation is never null.</b> {@code new X()} followed by a dereference is not
 *       reported, because the points-to set proves an object is there.
 * </ol>
 *
 * <h2>What it deliberately does not claim</h2>
 *
 * <p>Only the non-null direction of a guard is used. Concluding "this reference may be null because
 * another one is" would <em>add</em> findings, and the alias map is conservative — it answers
 * "maybe the same object", so such a rule would fire on unrelated same-typed locals and trade a
 * precision fix for a false-positive generator.
 *
 * <p>An empty alias class means "no alias information", not "provably unshared", so it falls back
 * to reporting. Absence of proof is never treated as proof of safety.
 */
public final class NullDerefFromReturnDfaChecker extends TaintedCheckerBase {

  /**
   * References that may currently be null, with a short reason for the finding text.
   *
   * <p>Separate from the base class's {@code taintedVars} on purpose. That map marks every method
   * parameter as an untrusted <em>source</em> at the entry boundary, which is right for taint and
   * catastrophically wrong for null-ness: every parameter would be "maybe null" and every use of
   * one would be reported. {@link NullDerefChecker} hit exactly this and carries its own map for
   * the same reason.
   */
  private final Map<TacOperand.TacVar, String> nullableVars = new LinkedHashMap<>();

  /**
   * The program whose class names are cached here, and the names themselves.
   *
   * <p>The cache is keyed by the program, because a checker instance lives across the functions of
   * a run and the program is not rebuilt in the middle of one. The names are the SHORT names: the
   * class of a Python function is named by its module and its class path, and it is the last
   * segment that the source spells.
   */
  private TacProgram classNamesProgram;

  private final Set<String> programClassNames = new java.util.HashSet<>();

  /**
   * The program whose bound names are cached here, and the names themselves.
   *
   * <p>A name the program BINDS is a name the program holds a value for: a local, a parameter, a
   * value the module binds. The cache is keyed by the program for the same reason the class-name
   * cache is: a checker instance lives across the functions of a run.
   */
  private TacProgram boundNamesProgram;

  private final Set<String> programBoundNames = new java.util.HashSet<>();

  /**
   * References that may currently be ABSENT, when the absence is false rather than null.
   *
   * <p>PHP has two ways of saying "there is nothing here": a lookup that finds nothing returns
   * null, and a database row read that finds no row returns false. The two are not interchangeable
   * -- a program that checks {@code $row === false} has checked for the absence, and a program that
   * checks {@code $row === null} has not -- so the values whose absence is false are tracked
   * separately from the ones whose absence is null, and only the matching guard silences them.
   *
   * <p>Separate from {@link #nullableVars} on purpose, and separate from the base class's {@code
   * taintedVars} for the same reason that map is separate: the base class marks every method
   * parameter as an untrusted source, and that is the wrong question here.
   */
  private final Map<TacOperand.TacVar, String> falseableVars = new LinkedHashMap<>();

  /**
   * path-sensitive null guards for the current function.
   *
   * <p>Owned per checker, matching {@link DivByZeroChecker} and {@link NullDerefChecker}: the guard
   * state is per-function, and the base class keeps its own instance private.
   */
  private final GuardTracker nullGuards = new GuardTracker();

  /**
   * The presence a truthiness guard establishes: {@code if (!x) { ... }}.
   *
   * <p>A separate mechanism from {@link #nullGuards} because the spelling is different: a
   * comparison guard is a comparison, and {@code !x} is a unary negation followed by a branch on
   * its result. See {@link TruthinessGuards} for what the branch proves and how the graph decides
   * whether it covers the use.
   */
  private final TruthinessGuards truthinessGuards = new TruthinessGuards();

  public NullDerefFromReturnDfaChecker() {
    super(
        new TaintRule(
            "dfa-taint-null-deref-from-return",
            "plumb.nullable.may-be-null",
            "nullable.call-result.sinks",
            "CWE-476",
            "MEDIUM",
            (TaintDomain) TaintDomain.PointerTaint.INSTANCE));
  }

  @Override
  public void initFunction(AnalysisContext ctx, TacFunction fn) {
    super.initFunction(ctx, fn);
    this.nullableVars.clear();
    this.falseableVars.clear();
    this.nullGuards.clear();
    this.truthinessGuards.clear();
    resetAllocatedHere();
  }

  @Override
  public void checkInstruction(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    super.checkInstruction(ins, fn, ctx);
    // AFTER super, so the base class's own handling of this instruction has already run and the
    // guard set reflects the current position before anything below consults it.
    this.nullGuards.track(ins);
    // The truthiness guard is collected the same way, and for the same reason: the branch that
    // tests a negated value is what establishes the presence, and it has to be in scope before the
    // dereference that consults it.
    this.truthinessGuards.track(ins, fn, ctx);

    switch (ins.kind) {
      case MOVE -> {
        TacOperand.TacVar dest = asVar(ins.dest);
        if (dest == null) return;
        if (ins.lhs1 instanceof TacOperand.Const c && c.kind() == TacOperand.Const.Kind.NULL) {
          this.nullableVars.put(dest, "assigned null literal");
          return;
        }
        if (ins.lhs1 instanceof TacOperand.TacVar src) {
          // a rebinding replaces the variable's current value, so it also retires the
          // fresh-allocation claim the previous binding earned. Without this, `h = new String(..)`
          // followed by `h = b.v` would still let a later `x = h` erase x's nullable fact.
          // decide BEFORE recording this binding. Whether this MOVE is a copy or a rebinding
          // is
          // exactly what `reboundAwayFromAlias` hinges on.
          final boolean destAlreadyBound = this.everBound.contains(dest);
          if (dest != src) {
            this.allocatedHere.remove(dest);
            this.lastBindingWasCall.remove(dest);
            this.reboundAwayFromAlias.remove(dest);
          }
          if (dest != null) this.everBound.add(dest);
          // copy propagation is ADDITIVE and never subtracts.
          //
          // The previous code cleared the destination whenever the source was absent from the map.
          // That reads absence as "known non-null", which inverts a may-fact into a must-claim --
          // the exact error every other part of this engine is careful about (see the empty-set
          // contract on PointsToSolver.pointsTo, on aliasClassOf, and in the coverage check below).
          //
          // Two defects fell out of it, both silent:
          //
          //   direct:   x = peek();  y = clean();  x.length()
          //             -- `clean` has no recorded fact, so the mark on `x` was erased and the
          //             dereference was never even considered.
          //
          //   in a loop: the state is one map walked in linear order, with no fixpoint and no
          //             predecessor merge. On a later round the erasure destroys a fact the back
          //             edge just re-introduced, so a correctly-guarded `while (cur != null)`
          // looked
          //             safe on round 1 and the real round-2 NPE disappeared.
          //
          // Why additivity is also the PRECISE answer here, not just the safe one: a may-analysis
          // cannot retract facts, so once `x` may be null anywhere, a later assignment cannot make
          // it not-null for the paths already traversed. The `File f = null; f = open();` case the
          // old comment worried about is handled correctly anyway -- `open()` is a CALL, and the
          // CALL handler marks the result nullable on its own.
          if (this.nullableVars.containsKey(src)) {
            this.nullableVars.put(dest, "copy of " + src.name());
            // the copy inherits WHERE the value came from. `b = sink.get()` lowers to a
            // CALL into a temp followed by `b = t_t1`, so the flag recorded on the temp has to
            // travel with the MOVE -- otherwise the receiver looks like an ordinary copy and an
            // alias guard covers it.
            //
            // Rebinding, not copying, is what breaks the alias equivalence: a plain copy of a call
            // result still denotes ONE reference, so `StringBuilder b = a;` must stay
            // suppressible. Assigning a call result into a variable that already held a value is
            // what makes the monotonic union-find stop describing the truth.
            if (this.lastBindingWasCall.contains(src)) {
              this.lastBindingWasCall.add(dest);
              if (destAlreadyBound) {
                // Rebinding: `b` already held a reference, and a monotonic union-find still lists
                // the old aliases. That is what makes the old guard stop applying to `b`.
                this.reboundAwayFromAlias.add(dest);
              }
            } else {
              this.lastBindingWasCall.remove(dest);
              reboundAwayFromAlias.remove(dest);
            }
          } else if (this.falseableVars.containsKey(src)) {
            // The same propagation for a value whose absence is false rather than null. It is a
            // separate map because the guard that silences it is a different guard, and a copy
            // keeps the kind of absence its source had.
            this.falseableVars.put(dest, "copy of " + src.name());
            if (this.lastBindingWasCall.contains(src)) {
              this.lastBindingWasCall.add(dest);
              if (destAlreadyBound) {
                this.reboundAwayFromAlias.add(dest);
              }
            } else {
              this.lastBindingWasCall.remove(dest);
              reboundAwayFromAlias.remove(dest);
            }
          } else if (isFreshAllocation(fn, src, ctx)) {
            // the ONE case where a MOVE may subtract.
            //
            // Copy propagation cannot retract, because a may-fact about a name is not a fact about
            // the value a later assignment brings. A fresh allocation is different in kind: `new
            // X()`
            // is an object by construction, so `x = new StringBuilder(..)` genuinely makes every
            // later read of `x` non-null. Without this branch, making MOVE additive turns the
            // Juliet `File temp = null; ... temp = new File(..); temp.close();` shape into a
            // false positive.
            //
            // The test is deliberately narrow -- a pointer to an object the solver actually knows
            // -- rather than "the source has no facts", which is the inversion this round removed.
            this.nullableVars.remove(dest);
            this.falseableVars.remove(dest);
          }
        }
        return;
      }
      case CALL -> {
        // Any value arriving from a call may be null: the callee is unknown, and a caller cannot
        // assume otherwise. This is the rule's namesake behaviour.
        //
        // The ONE call whose result is not in doubt is the iterator factory. An iterator is
        // MADE by the call, not looked up: `items.iterator()` hands back an iterator, and a
        // method that returned nothing would not be an iterator at all. The engine already
        // knows the protocol's names -- see TaintedCheckerBase.isIteratorFactory, which reads
        // each language's own spelling -- so the premise comes from the protocol rather than
        // from a guess.
        //
        // Without this, every iteration in every language carried a finding on the ITERATOR
        // rather than on the program: the iterator was the one value in the loop that could
        // not be null, and it was the one the rule doubted.
        if (isIteratorFactory(ins.calleeSig)) {
          TacOperand.TacVar iterator = asVar(ins.dest);
          if (iterator != null) {
            this.nullableVars.remove(iterator);
            this.falseableVars.remove(iterator);
          }
        } else if (!constructsAnObject(ins)
            && !cannotBeAbsent(ins, fn)
            && !methodOfAValueType(ins, fn, ctx)) {
          // A call that CONSTRUCTS an object: the front end named the class it
          // built, and an object is MADE -- so it is not the absent value this
          // rule doubts. A call that built nothing keeps the doubt.
          //
          // A call whose result CANNOT be absent keeps the doubt off as well,
          // and the front end's own answer is what says so: see
          // cannotBeAbsent and methodOfAValueType.
          markCallResult(asVar(ins.dest), ins.calleeSig);
        }
        // The receiver of a call is dereferenced by the call itself, so check it before falling
        // through to the generic dereference dispatch below.
        checkDereference(ins, fn, ctx);
        return;
      }
      case UNINTERPRETED -> {
        // A call the engine cannot see inside. Its result is unknown -- and
        // "unknown" is NOT the same as "null", and the difference is what
        // keeps this rule usable.
        //
        // The engine sees inside a resolved call, so a resolved call's result
        // may be null on the strength of the callee being unknown. A black-box
        // call is a weaker premise: the engine knows nothing about the callee
        // AT ALL, and for a language whose third-party calls are all black
        // boxes -- PHP, where the side car emits UNINTERPRETED for every
        // library call -- "the result may be null" is true of every call in
        // the program. Measured against a PHP corpus, that premise fired on
        // 60% of the files: `explode()` returns an array and
        // `Validator::make()` returns a validator, and neither is ever null.
        //
        // So the premise comes from API knowledge instead of from a guess:
        // the catalogue's `nullable-return.calls` family names the calls
        // whose result really may be absent, and a black-box result is
        // absent only when the catalogue names it.
        //
        // Which kind of absence it is matters too: PHP says "nothing here"
        // with null in some APIs and with false in others, and only the
        // matching check silences the report. The two families carry that
        // distinction.
        //
        // The consequence is that the chain still works, because the chain's
        // LINKS are different calls: `DB::table(..)->where(..)->first()`
        // makes only the last link's result absent, so the report lands on
        // the row the program reads and not on the builder it passed through.
        //
        // A language the catalogue does not cover is left exactly as it was before this case
        // existed: the instruction is ignored. Both alternatives to that were measured, and
        // both are worse:
        //
        //   * "any black-box result may be null" -- measured against a Python corpus, it
        //     produced 101 findings on `str(x)` and 45 on `json.loads(x)`, neither of which
        //     can return null. A premise that cannot be falsified is unfalsifiable noise.
        //   * "the catalogue's silence means nothing is absent" -- measured against a
        //     TypeScript corpus, it dropped the null-dereference category from ten true
        //     positives to one.
        //
        // The catalogue is the only source of the premise, and it answers for the languages
        // it declares.
        //
        // There is ONE premise that does not come from the catalogue, because it is not a
        // fact about the LANGUAGE but a fact about the PROGRAM: a call of a name the
        // program binds is a call of the program's OWN value, and the program may return
        // None from it. The front end names such a call after the program's own value
        // and not after the built-in it took the name of, so the catalogue cannot name
        // it -- and the program itself can.
        TacOperand.TacVar dest = asVar(ins.dest);
        if (programBindsTheName(ins, fn, ctx)) {
          markCallResult(dest, ins.calleeSig);
        } else if (!catalogueSpeaksFor(fn, ctx)) {
          // The RESULT's premise needs the catalogue: a black-box call's result may be
          // absent only when the catalogue names the call. The RECEIVER's question is a
          // different one, and the analysis answers it: the receiver is a variable the
          // analysis already knows may be null, and a member call on it dereferences it.
          //
          // The receiver slot holds the OWNER's NAME for a call that has no receiver, so
          // a call that dereferences nothing is not reported: the receiver has to be a
          // variable for there to be anything to dereference.
          checkDereference(ins, fn, ctx);
          return;
        } else if (catalogueNames(ins.calleeSig, NULLABLE_RETURN_FAMILY, fn, ctx)) {
          markCallResult(dest, ins.calleeSig);
        } else if (catalogueNames(ins.calleeSig, FALSEABLE_RETURN_FAMILY, fn, ctx)) {
          markFalseableResult(dest, ins.calleeSig);
        }
        // The receiver of a black-box call is a dereference the engine cannot
        // see: the call may be a static factory with no receiver at all, or a
        // method the callee never touches. So it is reported only when the
        // catalogue says the receiver may be null -- which is the same
        // question the result's own nullability is answered by.
        checkDereference(ins, fn, ctx);
        return;
      }
      case NEW, NEWARRAY -> {
        // A fresh allocation is an object by construction. Clearing here (rather than only
        // removing on MOVE) keeps a later reassignment of the same name honest too.
        TacOperand.TacVar dest = asVar(ins.dest);
        if (dest != null) {
          this.nullableVars.remove(dest);
          this.falseableVars.remove(dest);
          // record that this variable's CURRENT binding is the allocation, which is what
          // licenses the single subtraction MOVE. Noted on the binding, not on the name.
          this.allocatedHere.add(dest);
          this.lastBindingWasCall.remove(dest);
        }
        return;
      }
      case FIELDLOAD, ARRAYLOAD -> {
        // a load of a slot that the solver knows may hold null makes the DESTINATION
        // nullable. This is the path that was missing: `right.node = null` followed by
        // `right.node.payload.length()` used to produce no finding at all, because the checker only
        // ever learned nullness from a CALL result or a direct `x = null` MOVE.
        //
        // Consulted AFTER the dereference check on purpose -- the receiver's own nullness is the
        // question here, and the freshly-loaded temp is what the NEXT instruction will touch.
        checkDereference(ins, fn, ctx);
        TacOperand.TacVar dest = asVar(ins.dest);
        if (dest != null && fn != null && ctx.mayBeNull(fn, dest)) {
          this.nullableVars.put(dest, "load of a field that may hold null");
        }
        return;
      }
      case FIELDSTORE, ARRAYSTORE -> {
        checkDereference(ins, fn, ctx);
        return;
      }
      default -> {
        return;
      }
    }
  }

  /**
   * Whether the catalogue speaks for this language at all.
   *
   * <p>The {@code nullable-return} families declare the languages they have entries for. A language
   * they do not declare is not analysed through the black-box path at all: the premise a black-box
   * result would need has no source there, and both candidate substitutes were measured to be worse
   * than leaving the instruction alone. See the {@code UNINTERPRETED} case for the numbers.
   *
   * @param fn the function being analysed
   * @param ctx the analysis context
   * @return true when the catalogue has entries for this language
   */
  private static boolean catalogueSpeaksFor(TacFunction fn, AnalysisContext ctx) {
    if (fn == null || ctx == null) return false;
    SourceLanguage language = fn.sourceLanguage();
    return familyAppliesTo(NULLABLE_RETURN_FAMILY, language, ctx)
        || familyAppliesTo(FALSEABLE_RETURN_FAMILY, language, ctx);
  }

  /**
   * Whether the named family applies to the given language.
   *
   * @param familyName the family's name
   * @param language the language of the code being analysed
   * @param ctx the analysis context
   * @return true when the family declares the language
   */
  private static boolean familyAppliesTo(
      String familyName, SourceLanguage language, AnalysisContext ctx) {
    return ctx.config()
        .sinkFamilies()
        .byName(familyName)
        .map(family -> family.appliesTo(language))
        .orElse(false);
  }

  /**
   * Whether the catalogue names this call in the given family.
   *
   * @param calleeSig the call's signature
   * @param familyName the catalogue family's name
   * @param fn the function being analysed
   * @param ctx the analysis context
   * @return true when the family names the callee in this language
   */
  private static boolean catalogueNames(
      String calleeSig, String familyName, TacFunction fn, AnalysisContext ctx) {
    if (calleeSig == null || ctx == null || fn == null) return false;
    return ctx.config()
        .sinkFamilies()
        .byName(familyName)
        .map(family -> family.matches(calleeSig, fn.sourceLanguage()))
        .orElse(false);
  }

  /** The catalogue family that names the calls whose result may be absent as null. */
  private static final String NULLABLE_RETURN_FAMILY = "nullable-return.calls";

  /** The catalogue family that names the calls whose result may be absent as false. */
  private static final String FALSEABLE_RETURN_FAMILY = "nullable-return.false-calls";

  /**
   * Whether the call MADE an object.
   *
   * <p>A call to a built-in TYPE makes an object: {@code dict()} makes a dictionary. The front end
   * says so by naming the class the call built, and the instruction carries that class as its
   * {@code ctorType}. An object that is made is not the absent value this rule doubts.
   *
   * <p>The class is read by its KIND, and not by the field being there: the wire has no {@code
   * null} for a type it did not carry, so an instruction that says nothing about a class carries
   * the UNKNOWN type instead -- and UNKNOWN is not a class.
   *
   * @param ins the instruction
   * @return true when the call built an object
   */
  private static boolean constructsAnObject(TacInstruction ins) {
    return ins.ctorType != null && ins.ctorType.kind() == TacType.Kind.CLASS;
  }

  /**
   * Whether the call is a METHOD of a Python value type, and so returns a value.
   *
   * <p>No method of Python's {@code str}, {@code bytes}, {@code int}, {@code bool} or {@code float}
   * returns None: those types are VALUES, {@code None} is a value of its own type, and a method of
   * a value type hands back a value. So {@code text.strip()} gives back a str, {@code
   * cleaned.upper()} dereferences a str, and there is nothing absent about it.
   *
   * <p><b>Why the receiver has to be a variable.</b> The receiver slot tells a METHOD call from a
   * FREE one: a free call passes the module it calls in that slot, and that is a CONSTANT, while a
   * method call passes the RECEIVER, and that is a VARIABLE. A free call may return None -- the
   * program's own function does exactly that -- so the free call keeps the doubt.
   *
   * <p><b>Why the receiver's kind is checked as well.</b> The kind says what the front end made of
   * the value the method was called on, and a value type's kind is a value kind.
   *
   * <p><b>Why the program may VETO the owner.</b> A program may take a built-in type's name for its
   * own ({@code class str:}), and then the name means the PROGRAM's class and not the built-in
   * type. The owner alone cannot tell the two apart, so the engine asks the program itself: a class
   * the program declares is the class the program's own functions are declared in, and that is what
   * says the owner is the program's own. The doubt then stays, because the program's method may
   * return None.
   *
   * <p><b>Why a PROTOCOL method is not one of these.</b> Python's own {@code __init__} returns
   * None, and the protocol methods are the ones that may: {@code text.__init__()} hands back None.
   * So a method whose name begins with two underscores keeps the doubt.
   *
   * @param ins the instruction
   * @param fn the function it belongs to
   * @param ctx the analysis context
   * @return true when the call is a method of a value type
   */
  private boolean methodOfAValueType(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    if (ins == null || fn == null) return false;
    if (fn.sourceLanguage() != SourceLanguage.PYTHON3) return false;
    if (ins.args == null || ins.args.isEmpty()) return false;
    if (!(ins.args.get(0) instanceof TacOperand.TacVar receiver)) return false;
    TacType type = receiver.type();
    if (type == null) return false;
    boolean aValueKind =
        switch (type.kind()) {
          case STRING, INT, BOOLEAN, DOUBLE -> true;
          default -> false;
        };
    if (!aValueKind) return false;
    CalleeKeyParts parts = CalleeKeyNormalizer.splitCalleeKey(ins.calleeSig);
    if (parts == null || !parts.hasOwner()) return false;
    String owner = parts.owner();
    boolean aValueType =
        switch (owner) {
          case "str", "bytes", "int", "bool", "float" -> true;
          default -> false;
        };
    if (!aValueType) return false;
    String method = parts.method();
    if (method != null && method.startsWith("__")) return false;
    return !programDeclaresClassNamed(ctx, owner);
  }

  /**
   * Whether the program declares a class of the given name.
   *
   * <p>A program may take a built-in type's name for its own: {@code class str:} declares a class
   * called {@code str}, and every use of that name in the module then means the program's class.
   * The front end spells the owner the way the source spells it, so the owner alone cannot say
   * which of the two it is; but the PROGRAM can, because a class the program declares is the class
   * its own functions are declared in.
   *
   * @param ctx the analysis context
   * @param name the class name to look for
   * @return true when the program declares a class of that name
   */
  private boolean programDeclaresClassNamed(AnalysisContext ctx, String name) {
    if (ctx == null || name == null) return false;
    TacProgram program = ctx.program();
    if (program == null) return false;
    if (program != this.classNamesProgram) {
      this.classNamesProgram = program;
      this.programClassNames.clear();
      for (TacFunction other : program.functions()) {
        if (other == null || other.sourceLanguage() != SourceLanguage.PYTHON3) continue;
        String enclosing = other.enclosingClass();
        if (enclosing == null || enclosing.isEmpty()) continue;
        int dot = enclosing.lastIndexOf('.');
        this.programClassNames.add(dot < 0 ? enclosing : enclosing.substring(dot + 1));
      }
    }
    return this.programClassNames.contains(name);
  }

  /**
   * Whether the call is of a name the PROGRAM binds.
   *
   * <p><b>Why this is a question about the program and not about the language.</b> The catalogue
   * says which of the LANGUAGE's calls may hand back nothing: {@code json_decode} may return null,
   * and the table names it. A call of a name the program binds is not one of the language's calls
   * at all -- it is the program's own value -- and the language's table says nothing about it. The
   * program does: it may return None from its own value, so the result may be absent.
   *
   * <p><b>Why the call has to be a FREE one.</b> The receiver slot tells the two apart: a free call
   * passes the module it calls in that slot, and that is a CONSTANT, while a member call passes the
   * RECEIVER, and that is a VARIABLE. A member call is a call of the RECEIVER's method, so a name
   * the program binds says nothing about it -- {@code data.strip()} is a method of the receiver,
   * and the receiver's method is not the program's own value.
   *
   * <p><b>Why the program is asked, and not the front end.</b> The front end knows the scopes; the
   * program knows the bindings, and a binding is a name the program holds a value for. The names
   * are read from the program itself: every name a variable of the program carries.
   *
   * @param ins the instruction
   * @param fn the function it belongs to
   * @param ctx the analysis context
   * @return true when the program binds the name the call is of
   */
  private boolean programBindsTheName(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    if (ins == null || fn == null || ctx == null) return false;
    if (fn.sourceLanguage() != SourceLanguage.PYTHON3) return false;
    if (ins.args == null || ins.args.isEmpty()) return false;
    // The receiver slot holds a CONSTANT for a free call and a VARIABLE for a member call.
    if (ins.args.get(0) instanceof TacOperand.TacVar) return false;
    CalleeKeyParts parts = CalleeKeyNormalizer.splitCalleeKey(ins.calleeSig);
    if (parts == null) return false;
    String name = parts.method();
    if (name == null || name.isEmpty()) return false;
    return boundNames(ctx).contains(name);
  }

  /**
   * The names the program binds, by the program's own variables.
   *
   * <p>Every name a variable of the program carries is a name the program binds: a local, a
   * parameter, a value the module binds. The set is cached by the program, because a checker
   * instance lives across the functions of a run and the program is not rebuilt in the middle of
   * one.
   *
   * @param ctx the analysis context
   * @return the names the program binds
   */
  private Set<String> boundNames(AnalysisContext ctx) {
    TacProgram program = ctx == null ? null : ctx.program();
    if (program == null) return java.util.Collections.emptySet();
    if (program != this.boundNamesProgram) {
      this.boundNamesProgram = program;
      this.programBoundNames.clear();
      for (TacFunction function : program.functions()) {
        if (function == null) continue;
        for (TacInstruction instruction : function.instructions()) {
          if (instruction == null) continue;
          addBoundName(instruction.dest);
          addBoundName(instruction.lhs1);
          addBoundName(instruction.lhs2);
        }
      }
    }
    return this.programBoundNames;
  }

  /**
   * Record the name of a variable the program binds.
   *
   * @param operand the operand to read
   */
  private void addBoundName(TacOperand operand) {
    if (operand instanceof TacOperand.TacVar variable) {
      String name = variable.name();
      if (name != null && !name.isEmpty()) {
        this.programBoundNames.add(name);
      }
    }
  }

  /**
   * Whether the call's result cannot be absent.
   *
   * <p>The premise this rule doubts a call's result on is "the callee is unknown". A call to one of
   * the LANGUAGE's own built-ins is not unknown: the front end resolved it, and it stated the kind
   * of the value the call produced. In Python that kind says the value cannot be absent, because
   * Python's {@code str}, {@code bytes}, {@code int}, {@code bool}, {@code float}, {@code list} and
   * {@code tuple} are VALUES -- {@code None} is a value of its own type, so a value of one of these
   * kinds cannot be it.
   *
   * <p>So {@code text = input()} hands back a str, {@code text.strip()} dereferences a str, and
   * there is nothing absent about it. The finding the rule reported there was a false positive: a
   * method call on a value that cannot be None.
   *
   * <p><b>Why the call has to be a built-in.</b> The type of a call of the PROGRAM's own function
   * comes from an annotation, and Python does not enforce its annotations -- a function declared
   * {@code -> str} may return None all the same. The built-ins are the ones the language itself
   * states, so only they answer for their result. A call of the program's own function is named
   * after the module it is declared in, so the owner tells the two apart.
   *
   * <p><b>What this does not claim.</b> The front end's kind is trusted, so this gate is only as
   * good as the front end's answer. The side car states a built-in's kind for a built-in and not
   * for a name the program binds -- a function of the module's own of that name, a local, a
   * parameter or an import that shadows it -- and it names such a call after the program's own
   * value, so a call the program takes the name of never reaches this gate. What is left is the
   * front end's own inference, which trusts annotations; that is recorded as a known limit rather
   * than papered over.
   *
   * @param ins the instruction
   * @param fn the function it belongs to
   * @return true when the call's result cannot be absent
   */
  private static boolean cannotBeAbsent(TacInstruction ins, TacFunction fn) {
    if (ins == null || fn == null) return false;
    if (fn.sourceLanguage() != SourceLanguage.PYTHON3) return false;
    CalleeKeyParts parts = CalleeKeyNormalizer.splitCalleeKey(ins.calleeSig);
    if (parts == null || !parts.hasOwner() || !"builtins".equals(parts.owner())) return false;
    if (!(ins.dest instanceof TacOperand.TacVar dest) || dest.type() == null) return false;
    return switch (dest.type().kind()) {
      case STRING, INT, BOOLEAN, DOUBLE, ARRAY -> true;
      default -> false;
    };
  }

  /**
   * Mark the result of a call as possibly null.
   *
   * <p>Any value arriving from a call may be null: the callee is unknown, and a caller cannot
   * assume otherwise. This holds for a call the engine resolved and for one it could not, because
   * "unknown callee" is a stronger reason to doubt the result than "callee whose body the engine
   * read".
   *
   * <p>The call result is also a value that arrived from outside, so no guard already in scope can
   * constrain it: a later alias guard must not suppress on its behalf.
   *
   * @param dest the variable the call wrote into, or null when the call produced no value
   * @param calleeSig the call's signature, which names what the value came from
   */
  private void markCallResult(TacOperand.TacVar dest, String calleeSig) {
    if (dest == null || calleeSig == null || calleeSig.isEmpty()) return;
    this.nullableVars.put(dest, "result of " + calleeSig);
    this.lastBindingWasCall.add(dest);
    this.allocatedHere.remove(dest);
    this.everBound.add(dest);
  }

  /**
   * Mark the result of a call as possibly absent, with false as the absent value.
   *
   * @param dest the variable the call wrote into, or null when the call produced no value
   * @param calleeSig the call's signature, which names what the value came from
   */
  private void markFalseableResult(TacOperand.TacVar dest, String calleeSig) {
    if (dest == null || calleeSig == null || calleeSig.isEmpty()) return;
    this.falseableVars.put(dest, "result of " + calleeSig);
    this.lastBindingWasCall.add(dest);
    this.allocatedHere.remove(dest);
    this.everBound.add(dest);
  }

  /**
   * Emit a finding when the receiver of this instruction may be absent and nothing on this path has
   * proven it safe.
   *
   * <p>The suppression order matters and is deliberately conservative:
   *
   * <ol>
   *   <li>the receiver must be a known-maybe-absent reference — an untouched name is silent, which
   *       is what keeps the rule from reporting every method call in a file;
   *   <li>a check on this path covering the receiver silences it — the check has to be against the
   *       kind of absence the value has, because a null check does not say anything about a value
   *       that is absent as false, and the other way round;
   *   <li>a null check covering <em>any alias</em> silences a null-absence value, because the check
   *       constrains the object rather than the name;
   *   <li>an alias class that the analysis could not compute at all falls through to reporting.
   * </ol>
   */
  private void checkDereference(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    TacOperand.TacVar receiver = receiverOf(ins);
    if (receiver == null) return;
    String nullReason = this.nullableVars.get(receiver);
    String falseReason = this.falseableVars.get(receiver);
    if (nullReason == null && falseReason == null) return;
    boolean absentAsFalse = nullReason == null;
    String reason = absentAsFalse ? falseReason : nullReason;
    if (absentAsFalse) {
      // The value is absent as false, so the check that silences it is a check against false. A
      // null check says nothing about it: the API that returns false when there is no row never
      // returns null.
      if (this.nullGuards.isRefutedBy(receiver, "false")) {
        return;
      }
    } else {
      if (this.nullGuards.isProvenNonNull(receiver)) {
        return;
      }
      // A truthiness guard proves the value is present on the branch's false edge, which is the
      // only half of `!x` that says anything about presence.
      if (this.truthinessGuards.isProvenNonNull(receiver, fn, ctx)) {
        return;
      }
      if (fn != null && ctx != null && isFullyGuardedByAlias(receiver, fn, ctx)) {
        return;
      }
    }
    String what =
        switch (ins.kind) {
          case FIELDLOAD -> "field load";
          case FIELDSTORE -> "field store";
          case ARRAYLOAD -> "array load";
          case ARRAYSTORE -> "array store";
          case CALL -> "method call";
          case UNINTERPRETED -> "method call";
          default -> "dereference";
        };
    String message =
        absentAsFalse
            ? "Dereference of an absent value: "
                + what
                + " on a receiver that may be false `"
                + receiver.name()
                + "` ("
                + reason
                + ")"
            : "Null dereference: "
                + what
                + " on possibly-null receiver `"
                + receiver.name()
                + "` ("
                + reason
                + ")";
    ctx.reporter()
        .report(
            Finding.dfa(
                this.rule.ruleId(),
                this.rule.ruleId(),
                message,
                this.rule.severity(),
                this.rule.cwe(),
                "",
                ins.line,
                ins.column,
                receiver.name()));
  }

  /**
   * is every object this receiver may hold covered by a guard?
   *
   * <p><b>This method is the reason the rule does not under-report.</b> The tempting version is
   * "some alias of the receiver is proven non-null, therefore the receiver is safe". It is wrong,
   * and wrong in the direction that hides real bugs.
   *
   * <p>The alias map is a <em>may</em>-relation: membership means "these two names could be the
   * same object", never "they are". Confusing the two reads as proof is how a guard on one
   * reference silences a dereference of an unrelated one:
   *
   * <pre>
   *   items.add(first); items.add(second);
   *   StringBuilder other = items.get(1);   // points-to = {first's object, second's object}
   *   if (first == null) return;
   *   other.length();                       // `second` was never guarded
   * </pre>
   *
   * <p>{@code other} aliases {@code first} only because {@code List.add} cannot know the index it
   * will occupy, so both elements share one {@code ANY_KEY} cell. The conservative imprecision is
   * correct; acting on it as if it were precision is not. Suppressing here would be a false
   * negative manufactured by imprecision rather than by a real alias -- the one failure mode a
   * guard-transfer rule may never have.
   *
   * <p>So the guard must cover the receiver's <em>whole</em> points-to set, not one member of it:
   *
   * <ul>
   *   <li>no points-to information at all (empty set) means the analysis cannot say -- fall through
   *       to reporting, since absence of proof is never proof of safety;
   *   <li>otherwise every object the receiver may hold must be reachable from a proven-non-null
   *       name, or the finding stands.
   * </ul>
   *
   * <p>The consequence is deliberate asymmetry: the rule still suppresses the cheap copy case
   * ({@code b = a;} guarded {@code a}), because there both names denote the same set of objects. It
   * stops suppressing the imprecision case, which is where the coverage is incomplete.
   */
  /**
   * does this variable provably point at a fresh object?
   *
   * <p>The single subtraction MOVE is allowed to perform. {@code x = new StringBuilder(..)} binds a
   * value that is an object by construction, so any earlier may-null fact about the previous
   * binding is genuinely irrelevant to later reads.
   *
   * <p>the test can no longer be "the points-to set is non-empty". Points-to is a MAY-analysis that
   * never retracts, so a variable that once received an allocation keeps that allocation in its set
   * for the rest of the function even after being rebound:
   *
   * <pre>
   *   String h = new String("x");   // pointsTo(h) = { that allocation }
   *   h = b.v;                       // h rebound to a possibly-null field; set NOT updated
   *   String x = peek();             // x nullable (call result)
   *   x = h;                         // isFreshAllocation(h) would answer TRUE -> x's fact erased
   *   x.length();                    // REAL NPE
   * </pre>
   *
   * <p>The right question is whether this variable's CURRENT binding IS the allocation, which the
   * checker can answer from its own instruction stream: a {@code NEW} writes into its destination,
   * and any subsequent {@code MOVE} into that destination replaces the binding. A variable holding
   * an allocation is therefore exactly one that was assigned by a {@code NEW} and never rebound
   * since -- a may-analysis cannot say that, but the linear walk can.
   *
   * <p>Conservative direction: answering false can only regain a finding.
   */
  private boolean isFreshAllocation(TacFunction fn, TacOperand.TacVar v, AnalysisContext ctx) {
    if (fn == null || ctx == null || v == null) return false;
    return this.allocatedHere.contains(v);
  }

  /**
   * variables whose CURRENT binding is a {@code NEW} result.
   *
   * <p>Populated by the {@code NEW} handler and cleared whenever the variable is rebound, so a
   * stale allocation cannot survive the binding that displaced it. Per-function, like the rest of
   * the checker's state.
   */
  private final java.util.Set<TacOperand.TacVar> allocatedHere = new java.util.LinkedHashSet<>();

  /**
   * variables whose most recent binding came from a CALL result.
   *
   * <p>Feeds the copy-inheritance in the MOVE handler: {@code b = sink.get()} lowers to a CALL into
   * a temp plus {@code b = t_t1}, so the fact recorded on the temp has to travel with the MOVE.
   */
  private final java.util.Set<TacOperand.TacVar> lastBindingWasCall =
      new java.util.LinkedHashSet<>();

  /**
   * variables that were REBOUND to a call result after previously aliasing something else.
   *
   * <p>Not "holds a call result" -- a plain copy of a call result must stay suppressible, because
   * the two names denote one reference. Set only when a MOVE assigns a call result's temp into a
   * variable that already held a value, i.e. exactly when copy-equivalence's monotonic union stops
   * describing the truth. Cleared whenever the variable is bound again from something that is not a
   * call result.
   */
  private final java.util.Set<TacOperand.TacVar> reboundAwayFromAlias =
      new java.util.LinkedHashSet<>();

  /**
   * variables that have ever received a value, so a later MOVE can tell a FIRST binding (a copy)
   * from a REBINDING.
   */
  private final java.util.Set<TacOperand.TacVar> everBound = new java.util.LinkedHashSet<>();

  /** reset the per-function binding-origin state alongside the other checker state. */
  private void resetAllocatedHere() {
    allocatedHere.clear();
    lastBindingWasCall.clear();
    reboundAwayFromAlias.clear();
    everBound.clear();
  }

  private boolean isFullyGuardedByAlias(
      TacOperand.TacVar receiver, TacFunction fn, AnalysisContext ctx) {
    Set<TacOperand.TacVar> aliases = ctx.aliasClassOf(fn, receiver);
    if (aliases.isEmpty()) {
      // No alias information at all. Not the same as "no aliases", so it cannot silence anything.
      return false;
    }
    Set<TacOperand.TacVar> proven =
        new java.util.LinkedHashSet<>(this.nullGuards.provenNonNullVars());
    // A value a truthiness guard proved present covers its aliases for the same reason a
    // comparison guard does: the guard constrains the object, not the name.
    proven.addAll(this.truthinessGuards.provenNonNullVars(fn, ctx));

    Set<AbstractObject.Obj> held = ctx.pointsTo(fn, receiver);
    boolean mayBeNull = ctx.mayBeNull(fn, receiver);
    // a receiver REBOUND to a fresh call result is not covered by a guard on a
    // variable that is merely still in its (monotonic) copy-equivalence class.
    //
    // The finding below is driven by `nullableVars`, which marks EVERY call result nullable. The
    // suppression, before this, consulted only `ctx.mayBeNull` -> `PointsToSolver`, which is
    // populated just for a resolved `return null`, an explicit `x = null`, or a load from a slot in
    // `nullFields` / `nullArrayCells`. Two sources of truth inside one method:
    //
    //     String a = head;
    //     if (a == null) { return 0; }   // a proven non-null
    //     String b = a;                   // copy -> b joins a's class (union-find never un-unions)
    //     b = sink.get();                 // CHECKER knows b may be null;
    //                                     // SOLVER could not resolve `sink` -> no null fact
    //     b.length();                     // reads mayBeNull == false as proof -> suppressed
    //
    // The discriminator is not "is this variable's value a call result" -- a plain copy of a call
    // result is exactly the shape require to stay silent:
    //
    //     StringBuilder a = make(input);  // call result
    //     StringBuilder b = a;            // ONE reference, two names
    //     if (a == null) { return; }
    //     b.length();                     // guard on `a` legitimately covers `b`
    //
    // What breaks the equivalence is a REBINDING. After `b = sink.get()`, `b` denotes a different
    // reference than `a`, and only a monotonic union-find still lists `a` among its aliases. So the
    // test is whether a call result was assigned into a variable that already held the guarded
    // reference -- that is precisely the case where the old guard stops applying.
    //
    // Conservative direction: a positive here can only regain a finding.
    if (this.reboundAwayFromAlias.contains(receiver)) {
      return false;
    }

    if (held.isEmpty()) {
      // The alias class exists but the heap facts do not: the relationship is syntactic (a copy),
      // so covering the guarded name is the strongest claim available -- PROVIDED the reference is
      // not also known to be null.
      //
      // this branch is exactly where a null fact changes the answer. `held` empty used to
      // mean "no objects", but it now also covers "the only thing known about this reference is
      // that it is null". A guarded name in the alias class proves that NAME non-null, and for a
      // syntactic copy the two names denote the same reference -- but the solver still holds a
      // null fact for the receiver, which means it saw a path where the name was null. When those
      // two disagree, the guard is the newer information and the finding stands.
      if (mayBeNull) return false;
      for (TacOperand.TacVar alias : aliases) {
        if (proven.contains(alias)) {
          return true;
        }
      }
      return false;
    }

    // Every object the receiver may hold must be covered by some proven-non-null name. One
    // uncovered object means there is a real path where this dereference sees a null reference.
    Set<AbstractObject.Obj> covered = new java.util.LinkedHashSet<>();
    boolean anyProven = false;
    for (TacOperand.TacVar alias : aliases) {
      if (!proven.contains(alias)) continue;
      anyProven = true;
      covered.addAll(ctx.pointsTo(fn, alias));
    }
    if (!anyProven) return false;
    // Nullness was handled above, in the `held.isEmpty()` branch and here. Reaching this point
    // means the receiver may hold at least one real object; a guard naming any alias covers that
    // object, and `mayBeNull` has already been resolved against the same guard set.
    if (covered.containsAll(held)) return true;

    // containment can fail for a reason that carries no risk at all. `store.put(key, v)`
    // followed by `w = store.get(key)` with the SAME unknown `key` lands in one ANY_KEY cell, so
    // the write and the read are symmetric: every object the read can return is an object the
    // write put there. The set of possibilities is wider than reality, but its ENDPOINTS are the
    // guarded object.
    //
    // This does NOT generalise to a cell with more than one writer. `items.add(first)` and
    // `items.add(second)` share one ANY_KEY cell too, but a `get` on it may return `second`, which
    // no guard has ever covered -- cell identity alone is not evidence, so the additional
    // "the guarded name is the only writer" requirement below is load-bearing, not decoration.
    return isExclusiveContainerRoundTrip(receiver, aliases, proven, fn, ctx);
  }

  /**
   * Did the guarded name put the object into the exact cell the receiver reads back, as the cell's
   * <em>only</em> writer?
   *
   * <p>{@link io.github.maijunsec.plumb.dfa.points.PointsToSolver#linkedViaContainer} answers "do
   * these two touch a common cell", which is necessary but not sufficient: a cell with two writers
   * satisfies it just as well. The additional test here is that the guarded name's facts account
   * for the receiver's entire possibility set <em>plus</em> whatever else reached that cell. When
   * another writer contributed, the guard says nothing about the object that writer added and the
   * finding stands.
   */
  private boolean isExclusiveContainerRoundTrip(
      TacOperand.TacVar receiver,
      Set<TacOperand.TacVar> aliases,
      Set<TacOperand.TacVar> proven,
      TacFunction fn,
      AnalysisContext ctx) {
    io.github.maijunsec.plumb.dfa.points.PointsToSolver solver = ctx.pointsToSolver();
    if (solver == null) return false;

    Set<AbstractObject.Obj> held = ctx.pointsTo(fn, receiver);
    for (TacOperand.TacVar alias : aliases) {
      if (!proven.contains(alias)) continue;
      if (!solver.linkedViaContainer(
          io.github.maijunsec.plumb.dfa.points.PointsToSolver.identityOf(fn),
          alias,
          receiver,
          AbstractObject.Context.empty())) {
        continue;
      }
      // Objects written into the shared cells by names OTHER than the guarded one. If this is
      // non-empty the guarded object is only one of several possible results of the read.
      Set<AbstractObject.Obj> mine = ctx.pointsTo(fn, alias);
      Set<AbstractObject.Obj> foreign = new java.util.LinkedHashSet<>(held);
      foreign.removeAll(mine);
      if (foreign.isEmpty()) {
        return true;
      }
      // The read may still return only the guarded object if every other contributor to the cell
      // is itself covered by some proven-non-null name.
      Set<AbstractObject.Obj> coveredByOthers = new java.util.LinkedHashSet<>();
      for (TacOperand.TacVar other : aliases) {
        if (proven.contains(other)) {
          coveredByOthers.addAll(ctx.pointsTo(fn, other));
        }
      }
      if (coveredByOthers.containsAll(held)) {
        return true;
      }
    }
    return false;
  }

  /**
   * The reference this instruction dereferences.
   *
   * <p>For a CALL the TAC keeps the receiver at {@code args[0]}, which is the same convention
   * {@link NullDerefChecker} documents. For the field and array forms the receiver is {@code lhs1}.
   *
   * <p>A black-box call keeps it there too. The side cars put the receiver first for a member call
   * and the class name there for a static one, so a static call resolves to no receiver at all --
   * which is right, because a static call has nothing to dereference. The black-box path is reached
   * only for the languages the catalogue covers; elsewhere the instruction is not consulted at all.
   *
   * <p>Returns {@code null} rather than guessing when the slot holds a constant, which happens for
   * a static call: {@code Arrays.asList(..)} has no receiver, and treating its first argument as
   * one would report a dereference that does not exist.
   */
  private static TacOperand.TacVar receiverOf(TacInstruction ins) {
    if (ins.kind == TacInstruction.Kind.CALL || ins.kind == TacInstruction.Kind.UNINTERPRETED) {
      if (ins.args == null || ins.args.isEmpty()) return null;
      return asVar(ins.args.get(0));
    }
    return asVar(ins.lhs1);
  }

  private static TacOperand.TacVar asVar(Object operand) {
    return operand instanceof TacOperand.TacVar v ? v : null;
  }
}
