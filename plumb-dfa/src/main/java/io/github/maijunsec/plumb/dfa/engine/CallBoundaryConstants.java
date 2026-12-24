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
package io.github.maijunsec.plumb.dfa.engine;

import io.github.maijunsec.plumb.tac.ir.BinaryOperator;
import io.github.maijunsec.plumb.tac.ir.MergedProgram;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import io.github.maijunsec.plumb.tac.ir.TacProgram;
import io.github.maijunsec.plumb.tac.ir.UnaryOperator;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The constants a program hands to itself across its own call boundaries.
 *
 * <h2>Why this is a separate pass</h2>
 *
 * <p>Functions are analysed in reverse post-order, so a callee is analysed BEFORE any of its
 * callers. A callee that receives a constant therefore never learns it: when the callee's body is
 * walked, the caller's assignment has not happened yet, as far as the analysis is concerned. That
 * is not a detail of the schedule -- it is the direction the analysis runs in, and no amount of
 * work inside the callee can undo it.
 *
 * <p>The consequence is visible in the boundary rules. {@code void check(int n) { int r = n + 1; }}
 * called as {@code check(2)} is safe, and the analysis reports it anyway, because inside {@code
 * check} the parameter {@code n} is an entry boundary: unknown, and therefore possibly {@code
 * Integer.MAX_VALUE}.
 *
 * <p>This pass is the whole-program pre-pass that closes the gap. It answers three questions:
 *
 * <ol>
 *   <li>what constant does every call site pass to parameter {@code i} of a function?
 *   <li>what constant does a function return at every return site?
 *   <li>what constant does a specific call produce?
 * </ol>
 *
 * <h2>What "every call site" has to mean</h2>
 *
 * <p>A parameter is only given a constant when EVERY call site that can be resolved passes the SAME
 * constant. A call site that passes something else, a call site whose argument is not (yet) known,
 * and a call site that cannot be resolved at all all leave the parameter unknown. The third case is
 * the important one: a corpus of many files that each declare a method of the same name makes the
 * bare signature ambiguous, and a call that cannot pick WHICH method it calls may hand its argument
 * to any of them.
 *
 * <p>The consequence is a closed-world assumption: the analysis believes the call sites it can see
 * are all the call sites there are. A method that is also called from outside the analysed program
 * is not modelled, exactly as the parameter-origin pass does not model it either. The difference is
 * that a wrong origin only mislabels a finding, while a wrong constant can hide one, so the rule
 * here is the strict one: nothing is narrowed unless the evidence is complete.
 *
 * <h2>Why the facts are keyed by the MERGED key</h2>
 *
 * <p>The key is the enclosing class plus the signature. A bare signature is not unique in a merged
 * corpus -- thousands of classes declare {@code sink/1} -- so a bare key would pool their
 * parameters and turn the agreement rule into nonsense: two unrelated methods would have to agree
 * on a constant, and neither would get one.
 */
public final class CallBoundaryConstants {

  /**
   * The facts the pre-pass computed.
   *
   * <p>Immutable, so the analysis workers can read it without synchronising.
   */
  public static final class Facts {

    private final Map<String, Long> paramConstants;
    private final Map<String, Long> returnConstants;
    private final Map<String, Long> callResults;

    Facts(
        Map<String, Long> paramConstants,
        Map<String, Long> returnConstants,
        Map<String, Long> callResults) {
      this.paramConstants = Map.copyOf(paramConstants);
      this.returnConstants = Map.copyOf(returnConstants);
      this.callResults = Map.copyOf(callResults);
    }

    /** The empty facts: nothing is known about any call boundary. */
    public static Facts empty() {
      return new Facts(Map.of(), Map.of(), Map.of());
    }

    /**
     * The constant every call site passes to parameter {@code paramIndex} of {@code fnKey}.
     *
     * @param fnKey the merged key of the callee
     * @param paramIndex the index of the parameter
     * @return the constant, or null when the call sites do not agree on one
     */
    public Long paramConstant(String fnKey, int paramIndex) {
      if (fnKey == null) return null;
      return paramConstants.get(fnKey + "#" + paramIndex);
    }

    /**
     * The constant {@code fnKey} returns at every one of its return sites.
     *
     * @param fnKey the merged key of the function
     * @return the constant, or null when the return sites do not agree on one
     */
    public Long returnConstant(String fnKey) {
      if (fnKey == null) return null;
      return returnConstants.get(fnKey);
    }

    /**
     * The constant the call at {@code instructionIndex} of {@code callerKey} produces.
     *
     * @param callerKey the merged key of the calling function
     * @param instructionIndex the index of the CALL instruction inside that function
     * @return the constant, or null when the callee's return value is not known
     */
    public Long callResultConstant(String callerKey, int instructionIndex) {
      if (callerKey == null) return null;
      return callResults.get(callerKey + "#" + instructionIndex);
    }

    /** Whether the pass found nothing at all. */
    public boolean isEmpty() {
      return paramConstants.isEmpty() && returnConstants.isEmpty() && callResults.isEmpty();
    }

    /** How many parameters got a constant. */
    public int paramConstantCount() {
      return paramConstants.size();
    }

    /** How many functions got a constant return value. */
    public int returnConstantCount() {
      return returnConstants.size();
    }
  }

  private CallBoundaryConstants() {}

  /**
   * Compute the constants the program hands to itself.
   *
   * @param program the program being analysed
   * @param functions the functions of that program
   * @return the facts; never null
   */
  public static Facts compute(TacProgram program, Collection<TacFunction> functions) {
    if (program == null || functions == null || functions.isEmpty()) return Facts.empty();
    return new Solver(program, functions).run();
  }

  // ─────────── the fixpoint ───────────

  /**
   * The pre-pass itself.
   *
   * <p>The facts only ever GROW: a parameter that has a constant keeps it, because the evidence
   * that decided it cannot become weaker. That is what makes the iteration terminate, and it is why
   * the round bound is a safety net rather than the mechanism.
   */
  private static final class Solver {

    /** How many times the LOCAL fixpoint inside one function may iterate. */
    private static final int MAX_LOCAL_ROUNDS = 16;

    private final TacProgram program;
    private final List<TacFunction> functions;

    /**
     * The functions by "name/arity", by "name/arity :: class", and by "name/arity :: simple class".
     */
    private final Map<String, List<TacFunction>> byBare = new HashMap<>();

    private final Map<String, List<TacFunction>> byBareAndClass = new HashMap<>();
    private final Map<String, List<TacFunction>> byBareAndSimpleClass = new HashMap<>();

    /** The facts as they stand. */
    private final Map<String, Long> paramConstants = new LinkedHashMap<>();

    private final Map<String, Long> returnConstants = new LinkedHashMap<>();
    private final Map<String, Long> callResults = new LinkedHashMap<>();

    /**
     * The parameter slots that can never be decided.
     *
     * <p>A call site that cannot be resolved to ONE callee may hand its argument to any of the
     * candidates, so every one of their parameter slots stays unknown for good.
     */
    private final Set<String> dirtyParams = new HashSet<>();

    Solver(TacProgram program, Collection<TacFunction> functions) {
      this.program = program;
      this.functions = new ArrayList<>(functions);
    }

    Facts run() {
      index();
      int maxRounds = Math.max(4, functions.size() + 2);
      for (int round = 0; round < maxRounds; round++) {
        if (!step()) break;
      }
      return new Facts(paramConstants, returnConstants, callResults);
    }

    /** Index the functions by the three spellings a call site may use. */
    private void index() {
      for (TacFunction fn : functions) {
        String bare = DfaEngine.nameArity(fn.signature());
        byBare.computeIfAbsent(bare, k -> new ArrayList<>()).add(fn);
        String enc = fn.enclosingClass();
        if (enc == null || enc.isEmpty()) continue;
        byBareAndClass.computeIfAbsent(bare + " :: " + enc, k -> new ArrayList<>()).add(fn);
        String simple = DfaEngine.simpleClassName(enc);
        if (simple != null) {
          byBareAndSimpleClass
              .computeIfAbsent(bare + " :: " + simple, k -> new ArrayList<>())
              .add(fn);
        }
      }
    }

    /**
     * One round of the fixpoint.
     *
     * @return whether anything changed
     */
    private boolean step() {
      boolean changed = false;
      // The contributions of this round: what each call site hands to each parameter, and
      // whether it could not say.
      Map<String, Slot> contributions = new HashMap<>();
      Map<String, Long> newReturns = new LinkedHashMap<>();
      Map<String, Long> newCallResults = new LinkedHashMap<>();

      for (TacFunction fn : functions) {
        String fnKey = MergedProgram.mergedKey(fn);
        Map<String, Long> locals = localValues(fn, fnKey);

        // The return value: every return site has to agree.
        List<Source> returns = new ArrayList<>();
        for (TacInstruction ins : fn.instructions()) {
          if (ins.kind != TacInstruction.Kind.RETURN) continue;
          returns.add(sourceOf(ins.lhs1));
        }
        if (!returns.isEmpty()) {
          Long ret = combine(returns, locals, fnKey);
          if (ret != null) {
            newReturns.put(fnKey, ret);
            Long known = returnConstants.get(fnKey);
            if (known == null || !known.equals(ret)) changed = true;
          }
        }

        // The call sites of this function.
        int instructionIndex = 0;
        for (TacInstruction ins : fn.instructions()) {
          int thisIndex = instructionIndex++;
          if (ins.kind != TacInstruction.Kind.CALL) continue;
          TacFunction callee = resolveCallee(ins.calleeSig, fn.enclosingClass());
          if (callee == null) {
            // The call names a method the program HAS, but the call site could not pick WHICH
            // one. Any of the candidates may receive this argument, so none of them may claim
            // "every call site passes the same constant".
            for (TacFunction candidate :
                byBare.getOrDefault(DfaEngine.nameArityOfCall(ins.calleeSig), List.of())) {
              for (int j = 0; j < candidate.params().size(); j++) {
                dirtyParams.add(MergedProgram.mergedKey(candidate) + "#" + j);
              }
            }
            continue;
          }
          String calleeKey = MergedProgram.mergedKey(callee);

          // The value the call produces.
          Long ret = returnConstants.get(calleeKey);
          if (ret != null) {
            newCallResults.put(fnKey + "#" + thisIndex, ret);
            Long known = callResults.get(fnKey + "#" + thisIndex);
            if (known == null || !known.equals(ret)) changed = true;
          }

          // The arguments.
          int firstArg = firstArgumentIndex(ins, callee);
          if (firstArg < 0) {
            for (int j = 0; j < callee.params().size(); j++) {
              dirtyParams.add(calleeKey + "#" + j);
            }
            continue;
          }
          for (int j = 0; j < callee.params().size(); j++) {
            int argIndex = j + firstArg;
            String slot = calleeKey + "#" + j;
            if (argIndex >= ins.args.size()) {
              dirtyParams.add(slot);
              continue;
            }
            Long c = constantOf(ins.args.get(argIndex), locals);
            contributions.computeIfAbsent(slot, k -> new Slot()).add(c);
          }
        }
      }

      // Merge the contributions: a slot is decided when every call site that reaches it passed
      // the SAME constant, and no call site that could not be resolved may reach it.
      for (var entry : contributions.entrySet()) {
        String slot = entry.getKey();
        if (dirtyParams.contains(slot)) continue;
        Slot slotFacts = entry.getValue();
        if (slotFacts.unknown > 0 || slotFacts.values.size() != 1) continue;
        Long value = slotFacts.values.iterator().next();
        Long known = paramConstants.get(slot);
        if (known == null || !known.equals(value)) {
          paramConstants.put(slot, value);
          changed = true;
        }
      }
      for (var entry : newReturns.entrySet()) {
        returnConstants.putIfAbsent(entry.getKey(), entry.getValue());
      }
      for (var entry : newCallResults.entrySet()) {
        callResults.putIfAbsent(entry.getKey(), entry.getValue());
      }
      return changed;
    }

    /**
     * The values the variables of one function hold, to the extent the analysis knows them.
     *
     * <p>A variable's value is a constant only when EVERY definition of it yields the same
     * constant. That is the may-analysis the boundary rules need: a variable with two possible
     * values has no single value, and narrowing it to either of them would be a guess.
     */
    private Map<String, Long> localValues(TacFunction fn, String fnKey) {
      Map<String, List<Source>> defs = new LinkedHashMap<>();
      // The parameters: their value comes from the call sites, which the previous rounds settled.
      for (int i = 0; i < fn.params().size(); i++) {
        defs.computeIfAbsent(fn.params().get(i).name(), k -> new ArrayList<>())
            .add(Source.parameter(i));
      }
      for (TacInstruction ins : fn.instructions()) {
        Source source = sourceOfDefinition(ins, fn);
        if (source == null) continue;
        if (!(ins.dest instanceof TacOperand.TacVar dest)) continue;
        defs.computeIfAbsent(dest.name(), k -> new ArrayList<>()).add(source);
      }
      Map<String, Long> locals = new HashMap<>();
      for (int round = 0; round < MAX_LOCAL_ROUNDS; round++) {
        boolean changed = false;
        for (var entry : defs.entrySet()) {
          Long value = combine(entry.getValue(), locals, fnKey);
          if (value == null) continue;
          Long known = locals.get(entry.getKey());
          if (known == null || !known.equals(value)) {
            locals.put(entry.getKey(), value);
            changed = true;
          }
        }
        if (!changed) break;
      }
      return locals;
    }

    /**
     * The definition an instruction makes, or null when the instruction defines nothing.
     *
     * <p>Only the shapes whose value the analysis can actually reconstruct are handled; everything
     * else is {@link Source#unknown()}, which is the honest answer.
     */
    private Source sourceOfDefinition(TacInstruction ins, TacFunction fn) {
      switch (ins.kind) {
        case MOVE -> {
          return sourceOf(ins.lhs1);
        }
        case UNARYOP -> {
          if (ins.unop == UnaryOperator.NEG) {
            if (ins.lhs1 instanceof TacOperand.Const c) {
              Long v = integralValue(c);
              if (v != null) return Source.literal(-v);
            }
            if (ins.lhs1 instanceof TacOperand.TacVar v) return Source.negation(v.name());
          }
          return Source.unknown();
        }
        case BINOP -> {
          if (ins.binop == null) return Source.unknown();
          return Source.binary(ins.binop, sourceOf(ins.lhs1), sourceOf(ins.lhs2));
        }
        case CALL -> {
          TacFunction callee = resolveCallee(ins.calleeSig, fn.enclosingClass());
          if (callee == null) return Source.unknown();
          return Source.call(MergedProgram.mergedKey(callee));
        }
        default -> {
          return Source.unknown();
        }
      }
    }

    /** The source of a value that is read, not defined. */
    private Source sourceOf(TacOperand operand) {
      if (operand instanceof TacOperand.Const c) {
        Long v = integralValue(c);
        if (v != null) return Source.literal(v);
        return Source.unknown();
      }
      if (operand instanceof TacOperand.TacVar v) return Source.variable(v.name());
      return Source.unknown();
    }

    /** The constant an operand holds, when it holds one. */
    private Long constantOf(TacOperand operand, Map<String, Long> locals) {
      if (operand instanceof TacOperand.Const c) return integralValue(c);
      if (operand instanceof TacOperand.TacVar v) return locals.get(v.name());
      return null;
    }

    /**
     * The constant the sources agree on, or null when they do not agree.
     *
     * <p>One source that is not known is enough to make the answer unknown, and two sources that
     * disagree are enough to make it unknown: a variable with two possible values has no single
     * value.
     */
    private Long combine(List<Source> sources, Map<String, Long> locals, String fnKey) {
      Long result = null;
      for (Source source : sources) {
        Long value = source.evaluate(locals, fnKey, this);
        if (value == null) return null;
        if (result == null) {
          result = value;
        } else if (!result.equals(value)) {
          return null;
        }
      }
      return result;
    }

    /**
     * The index of the first USER argument of a call.
     *
     * <p>A call that carries a receiver -- an instance call, or a call that names the class it
     * calls -- holds that receiver in the first operand, so the first user argument is one slot
     * further in. The operand COUNT decides, because the IR records the callee's declared parameter
     * count.
     *
     * @return the index, or -1 when the operands do not add up and the arguments cannot be mapped
     */
    private int firstArgumentIndex(TacInstruction ins, TacFunction callee) {
      int args = ins.args == null ? 0 : ins.args.size();
      int params = callee.params().size();
      if (args == params + 1) return 1;
      if (args == params && DfaEngine.qualifierOf(ins.calleeSig) == null) return 0;
      return -1;
    }

    /**
     * The one function a call site calls, or null when the call site cannot say.
     *
     * <p>The resolution is CLASS-AWARE on purpose. A merged corpus holds thousands of methods that
     * share a name and an arity, so the bare signature addresses all of them at once. A lookup that
     * stopped there would attribute one call's argument to a method the call does not reach, and
     * the parameter it narrows would be the wrong one.
     *
     * <p>A call that names no class names a method of the CALLER's own class -- that is what an
     * unqualified call means -- so the caller's class is the class the lookup asks under.
     */
    private TacFunction resolveCallee(String calleeSig, String callerEnclosingClass) {
      if (calleeSig == null || calleeSig.isEmpty()) return null;
      String bare = DfaEngine.nameArityOfCall(calleeSig);
      List<TacFunction> candidates = byBare.get(bare);
      if (candidates == null || candidates.isEmpty()) return null;
      String qualifier = DfaEngine.qualifierOf(calleeSig);
      String className;
      if (qualifier != null && !qualifier.isEmpty()) {
        className = qualifier;
      } else {
        className = callerEnclosingClass;
      }
      if (className == null || className.isEmpty()) return null;
      List<TacFunction> inClass = byBareAndClass.get(bare + " :: " + className);
      if (inClass == null || inClass.isEmpty()) {
        String simple = DfaEngine.simpleClassName(className);
        if (simple != null) {
          inClass = byBareAndSimpleClass.get(bare + " :: " + simple);
        }
      }
      if (inClass == null || inClass.size() != 1) return null;
      return inClass.get(0);
    }

    /**
     * The integral value of a literal, or null when the literal is not one.
     *
     * <p>A floating-point literal is not an integral value: {@code 2.5} is not {@code 2}, and
     * rounding it would put a number in the analysis that the program never holds.
     */
    private static Long integralValue(TacOperand.Const c) {
      Object value = c.value();
      if (value instanceof Integer i) return i.longValue();
      if (value instanceof Long l) return l;
      if (value instanceof Short s) return s.longValue();
      if (value instanceof Byte b) return b.longValue();
      return null;
    }
  }

  // ─────────── what a value is made of ───────────

  /** Where a value comes from, and how to read it once the sources are known. */
  private abstract static class Source {

    /** A literal number. */
    static Source literal(long value) {
      return new Literal(value);
    }

    /** A variable of the function being read. */
    static Source variable(String name) {
      return new Variable(name);
    }

    /** A parameter of the function being read. */
    static Source parameter(int index) {
      return new Parameter(index);
    }

    /** The result of a call. */
    static Source call(String calleeKey) {
      return new CallResult(calleeKey);
    }

    /** The negation of a value. */
    static Source negation(String name) {
      return new Negation(name);
    }

    /** An arithmetic operation on two values. */
    static Source binary(BinaryOperator op, Source left, Source right) {
      return new Binary(op, left, right);
    }

    /** A value the analysis cannot reconstruct. */
    static Source unknown() {
      return Unknown.INSTANCE;
    }

    /**
     * The value this source holds, or null when it is not known.
     *
     * @param locals the values of the function's variables
     * @param fnKey the merged key of the function being read
     * @param solver the pass, for the facts it holds
     */
    abstract Long evaluate(Map<String, Long> locals, String fnKey, Solver solver);

    private static final class Literal extends Source {
      private final long value;

      Literal(long value) {
        this.value = value;
      }

      @Override
      Long evaluate(Map<String, Long> locals, String fnKey, Solver solver) {
        return value;
      }
    }

    private static final class Variable extends Source {
      private final String name;

      Variable(String name) {
        this.name = name;
      }

      @Override
      Long evaluate(Map<String, Long> locals, String fnKey, Solver solver) {
        return locals.get(name);
      }
    }

    private static final class Parameter extends Source {
      private final int index;

      Parameter(int index) {
        this.index = index;
      }

      @Override
      Long evaluate(Map<String, Long> locals, String fnKey, Solver solver) {
        return solver.paramConstants.get(fnKey + "#" + index);
      }
    }

    private static final class CallResult extends Source {
      private final String calleeKey;

      CallResult(String calleeKey) {
        this.calleeKey = calleeKey;
      }

      @Override
      Long evaluate(Map<String, Long> locals, String fnKey, Solver solver) {
        return solver.returnConstants.get(calleeKey);
      }
    }

    private static final class Negation extends Source {
      private final String name;

      Negation(String name) {
        this.name = name;
      }

      @Override
      Long evaluate(Map<String, Long> locals, String fnKey, Solver solver) {
        Long value = locals.get(name);
        if (value == null) return null;
        if (value == Long.MIN_VALUE) return null;
        return -value;
      }
    }

    private static final class Binary extends Source {
      private final BinaryOperator op;
      private final Source left;
      private final Source right;

      Binary(BinaryOperator op, Source left, Source right) {
        this.op = op;
        this.left = left;
        this.right = right;
      }

      @Override
      Long evaluate(Map<String, Long> locals, String fnKey, Solver solver) {
        Long a = left.evaluate(locals, fnKey, solver);
        if (a == null) return null;
        Long b = right.evaluate(locals, fnKey, solver);
        if (b == null) return null;
        try {
          return switch (op) {
            case ADD -> Math.addExact(a, b);
            case SUB -> Math.subtractExact(a, b);
            case MUL -> Math.multiplyExact(a, b);
            case DIV -> {
              if (b == 0) yield null;
              if (a == Long.MIN_VALUE && b == -1) yield null;
              yield a / b;
            }
            case MOD -> {
              if (b == 0) yield null;
              if (a == Long.MIN_VALUE && b == -1) yield null;
              yield a % b;
            }
            default -> null;
          };
        } catch (ArithmeticException overflow) {
          return null;
        }
      }
    }

    private static final class Unknown extends Source {
      static final Unknown INSTANCE = new Unknown();

      @Override
      Long evaluate(Map<String, Long> locals, String fnKey, Solver solver) {
        return null;
      }
    }
  }

  /** What the call sites of one parameter slot said about it. */
  private static final class Slot {
    /** The distinct constants the call sites passed. */
    final Set<Long> values = new HashSet<>();

    /** How many call sites could not say. */
    int unknown;

    void add(Long value) {
      if (value == null) {
        unknown++;
        return;
      }
      values.add(value);
    }
  }
}
