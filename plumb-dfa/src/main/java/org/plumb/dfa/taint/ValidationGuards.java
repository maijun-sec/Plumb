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
package org.plumb.dfa.taint;

import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.plumb.tac.ir.BinaryOperator;
import org.plumb.tac.ir.TacBasicBlock;
import org.plumb.tac.ir.TacCfg;
import org.plumb.tac.ir.TacCfgBuilder;
import org.plumb.tac.ir.TacFunction;
import org.plumb.tac.ir.TacInstruction;
import org.plumb.tac.ir.TacNamedArg;
import org.plumb.tac.ir.TacOperand;
import org.plumb.tac.ir.UnaryOperator;

/**
 * The guards a program writes as a VALUE CHECK rather than as a regular expression.
 *
 * <h2>What this recognises</h2>
 *
 * <p>The engine already reads the regular-expression guard (see {@link RegexGuardTracker}): a
 * matcher call, a branch, and the two of them together say "this value may not hold anything but
 * these characters". Two more shapes say the same thing, and neither of them is a matcher:
 *
 * <ul>
 *   <li>the SET ALLOWLIST -- {@code if data not in {'config.json', 'index.html'}: return ...} --
 *       which says the value is one of the PROGRAM'S OWN words;
 *   <li>the SCHEMA VALIDATION -- {@code jsonschema.validate(value, schema)} and pydantic's {@code
 *       Field(pattern=...)} -- which says the value matches a pattern the schema declares.
 * </ul>
 *
 * <p>Both are read here, and both produce a {@link CharsetRestriction}: a bound on the characters
 * the tainted part may contain. The set allowlist names the WHOLE values, so its bound is
 * <em>enumerated</em> and the caller has no say in the value at all. The schema validation names a
 * pattern, so its bound is a character bound and the family still has to be asked whether its
 * attack survives it.
 *
 * <h2>Why the membership test is read as a membership test</h2>
 *
 * <p><b>The front end cannot represent a membership operator.</b> Python's {@code x in items} and
 * {@code x not in items} are not operators the TAC has: the IR's comparison operators are the ones
 * every language shares, and a membership test is not one of them. The Python front end therefore
 * lowers a membership test to an EQUALITY test against the collection, which is what the engine
 * sees: {@code x in items} becomes {@code x == items} and {@code x not in items} becomes {@code x
 * != items}.
 *
 * <p>So the engine reads an {@code EQ} or an {@code NE} against a collection the program built out
 * of constants as a membership test. That reading is not always right, and the case where it is not
 * right is harmless: a program that compares a value to a collection LITERAL with {@code ==} or
 * {@code !=} is not distinguishable from one that tests membership. Such a comparison does not
 * guard anything in practice -- a value compared for equality with a set of literals is either one
 * of them (and then the comparison says nothing about the future) or not (and then the program has
 * to do something about it) -- so the engine's reading of it costs nothing.
 *
 * <h2>Why the bound belongs to the tested value and not to the collection</h2>
 *
 * <p>The bound is about the value the program checked. The collection is the PROGRAM'S OWN list, so
 * a bound on it would say nothing at all; the bound on the tested value says that the value is one
 * of the program's own words, which is what makes the finding go away.
 *
 * <h2>Why the schema validation needs the try region</h2>
 *
 * <p>A validation that FAILS proves nothing about the value: the value that reaches the sink may be
 * exactly the one the validation rejected. So the bound holds only when the failure cannot reach
 * the sink:
 *
 * <ul>
 *   <li>the validation is NOT inside a try region: the exception propagates out of the function, so
 *       the sink -- which is later in the same function -- is not reached on that path;
 *   <li>the validation IS inside a try region: the exception leads to the catch handler, and the
 *       bound holds only when that handler LEAVES the function (a handler that returns or throws
 *       cannot reach the sink).
 * </ul>
 *
 * <p>When in doubt the engine claims no bound. A bound may only ever REMOVE a finding, never add
 * one, and a bound that is wrong in the direction of removing a finding is a false negative.
 *
 * <h2>Why the tracker builds the graph itself</h2>
 *
 * <p>The tracker needs the function's control-flow graph to tell a branch's rejecting edge from its
 * continuing one, and to tell whether a catch handler leaves the function. The engine publishes a
 * graph through the analysis context -- and the context is shared by the workers of a parallel
 * scan, so what a checker reads there is whatever another thread wrote last. A proof that depends
 * on that is a proof that appears and disappears with the schedule. So the tracker builds the graph
 * itself, once per function, from the function itself.
 */
public final class ValidationGuards {

  /**
   * The proof a guard establishes: the value the bound is about, the bound, and the block the
   * REJECTING edge leads to.
   *
   * @param variable the value whose characters the bound is about
   * @param restriction the bound
   * @param rejectBlock the block the rejecting path leads to
   */
  public record GuardProof(
      TacOperand.TacVar variable, CharsetRestriction restriction, int rejectBlock) {}

  /**
   * A collection the program built out of constants.
   *
   * <p>A list or a set is lowered to an array whose stores are keyed by an INDEX, and a map is
   * lowered to an array whose stores are keyed by the KEY. The two are kept apart because they mean
   * different things: the elements of a list are what a membership test ranges over, while the
   * entries of a map are what a schema lookup reads.
   */
  private static final class ConstantCollection {

    /** The elements of a list or a set, by their index. */
    private final Map<Integer, TacOperand> elements = new LinkedHashMap<>();

    /** The entries of a map, by their key. */
    private final Map<String, TacOperand> entries = new LinkedHashMap<>();
  }

  /**
   * A membership test the program made, and what it was about.
   *
   * @param subject the value that was tested
   * @param elements the collection's elements, as the program wrote them
   * @param negated whether the comparison was a {@code !=} (a "not in")
   */
  private record Membership(TacOperand.TacVar subject, List<String> elements, boolean negated) {}

  /** The regular-expression guard, which this tracker reads on the program's behalf. */
  private final RegexGuardTracker regexGuards = new RegexGuardTracker();

  /** The collections the program built, keyed by the variable that holds them. */
  private final Map<String, ConstantCollection> collections = new LinkedHashMap<>();

  /** The membership tests, keyed by the temporary that holds the comparison's result. */
  private final Map<String, Membership> membershipByResult = new LinkedHashMap<>();

  /**
   * The pattern each pydantic field declares, keyed by the destination of the {@code Field} call.
   */
  private final Map<String, String> fieldPatternByDest = new LinkedHashMap<>();

  /** The pattern each field of each pydantic model declares, keyed by the model's name. */
  private final Map<String, Map<String, String>> modelPatterns = new LinkedHashMap<>();

  /** The value a string RENDERING was taken of, keyed by the temporary the rendering produced. */
  private final Map<String, TacOperand.TacVar> renderedSource = new LinkedHashMap<>();

  /**
   * The blocks a guard's REJECTING path leads to.
   *
   * <p>The bound holds on the path the guard let through, and not on the path it rejected -- which
   * is the very path where the value is still whatever the client sent. A sink in a rejecting block
   * is therefore the one place the bound must not be applied, and the block is recorded so that the
   * sink check can tell.
   */
  private final Set<Integer> rejectBlocks = new LinkedHashSet<>();

  /** The function the graph below was built for. */
  private TacFunction graphFunction;

  /** The successors of every block, keyed by block id. */
  private Map<Integer, List<Integer>> successors;

  /** The block each label starts, keyed by the label. */
  private Map<String, Integer> labelToBlock;

  /** The index of every instruction, keyed by the instruction itself. */
  private Map<TacInstruction, Integer> instructionIndex;

  /**
   * Reset for a new function. The tracker is per-function, like the guard tracker beside it.
   *
   * @param signature the function's signature
   */
  public void reset(String signature) {
    regexGuards.reset(signature);
    collections.clear();
    membershipByResult.clear();
    fieldPatternByDest.clear();
    modelPatterns.clear();
    renderedSource.clear();
    rejectBlocks.clear();
    graphFunction = null;
    successors = null;
    labelToBlock = null;
    instructionIndex = null;
  }

  /**
   * Whether a block is one a guard's rejecting path leads to.
   *
   * @param blockId the block
   * @return true when the block is a rejecting block
   */
  public boolean isRejectBlock(int blockId) {
    if (blockId >= 0 && rejectBlocks.contains(blockId)) return true;
    return regexGuards.isRejectBlock(blockId);
  }

  /**
   * Observe one instruction.
   *
   * @param ins the instruction
   * @param fn the function being analysed
   * @return the proofs this instruction established; empty when it established none
   */
  public List<GuardProof> observe(TacInstruction ins, TacFunction fn) {
    if (ins == null) return List.of();
    List<GuardProof> proofs = new ArrayList<>();
    // The regular-expression guard is read here, so that the caller sees ONE stream of proofs and
    // does not have to know which recogniser produced which.
    for (RegexGuardTracker.GuardProof proof : regexGuards.observe(ins, fn)) {
      proofs.add(new GuardProof(proof.variable(), proof.restriction(), proof.rejectBlock()));
    }
    switch (ins.kind) {
      case CALL, UNINTERPRETED -> {
        recordStringRendering(ins);
        proofs.addAll(observeCall(ins, fn));
      }
      case NEWARRAY, NEW -> {
        // A MAP the program built: an array of constants, or -- in the script languages -- an
        // OBJECT literal, which the front ends lower as a construction the properties are then
        // written into. Both are the same thing to the engine: a set of named values the
        // program wrote down.
        if (ins.dest instanceof TacOperand.TacVar dest) {
          ConstantCollection collection = new ConstantCollection();
          // A SET built out of a list of constants holds those constants. The set is the thing
          // the program asks a question of -- `allowedFiles.has(value)` -- so the membership
          // test ranges over the list the set was built from.
          if (ins.kind == TacInstruction.Kind.NEW
              && isSetConstructor(ins.calleeSig)
              && ins.args != null
              && !ins.args.isEmpty()
              && ins.args.get(0) instanceof TacOperand.TacVar source) {
            ConstantCollection built = collections.get(source.name());
            if (built != null) collection.elements.putAll(built.elements);
          }
          collections.put(dest.name(), collection);
        }
      }
      case ARRAYSTORE -> recordArrayStore(ins);
      case MOVE -> {
        // A copy of a collection is the same collection: `allowed = {'a', 'b'}` puts the array the
        // program built under a name, and the membership test names that name.
        if (ins.dest instanceof TacOperand.TacVar dest
            && ins.lhs1 instanceof TacOperand.TacVar source) {
          ConstantCollection carried = collections.get(source.name());
          if (carried != null) collections.put(dest.name(), carried);
        }
      }
      case UNARYOP -> observeNegation(ins);
      case BINOP -> observeBinary(ins);
      case BRANCH -> proofs.addAll(observeBranch(ins, fn));
      default -> {
        // nothing to read here
      }
    }
    return proofs;
  }

  /**
   * Read a call: the schema validation it may be, and the membership it may not be.
   *
   * @param ins the instruction
   * @param fn the function being analysed
   * @return the proofs the call established
   */
  private List<GuardProof> observeCall(TacInstruction ins, TacFunction fn) {
    String sig = ins.calleeSig;
    if (sig == null) return List.of();
    if (sig.startsWith(JSONSCHEMA_VALIDATE)) {
      return jsonschemaProofs(ins, fn);
    }
    if (sig.startsWith(PYDANTIC_CREATE_MODEL)) {
      recordModelFactory(ins);
      return List.of();
    }
    if (sig.startsWith(PYDANTIC_FIELD)) {
      recordField(ins);
      return List.of();
    }
    if (sig.startsWith(PYDANTIC_MODEL)) {
      return pydanticProofs(ins, fn);
    }
    recordSetMembership(ins);
    return List.of();
  }

  /**
   * The membership test a SET performs.
   *
   * <p>The script languages ask a set whether it holds a value: {@code allowedFiles.has(data)}. The
   * question is a membership test, and the engine reads it as one -- the value is one of the
   * program's own words when the set holds it.
   *
   * <p>The set has to be one the program BUILT out of constants. A set of values the program
   * computed says nothing about the caller, and the engine claims no bound for it.
   *
   * @param ins the call
   */
  private void recordSetMembership(TacInstruction ins) {
    if (ins.calleeSig == null || !ins.calleeSig.contains("has")) return;
    if (!isSetMembershipCall(ins.calleeSig)) return;
    if (ins.args == null || ins.args.size() < 2) return;
    if (!(ins.args.get(0) instanceof TacOperand.TacVar receiver)) return;
    ConstantCollection collection = collections.get(receiver.name());
    if (collection == null) return;
    List<String> elements = literalElements(collection);
    if (elements.isEmpty()) return;
    if (!(ins.args.get(1) instanceof TacOperand.TacVar subject)) return;
    if (!(ins.dest instanceof TacOperand.TacVar result)) return;
    // The test is TRUE when the set HOLDS the value, so the condition says "is one of them"
    // when it is true.
    membershipByResult.put(result.name(), new Membership(subject, elements, false));
  }

  /**
   * Read a negation of a membership test.
   *
   * <p>{@code if (!allowedFiles.has(data))} puts the negation in its own instruction, so the
   * polarity the branch reads is the opposite of the test's own. Without this the engine would read
   * the condition as saying "the value is one of the program's own words" on the path the program
   * REJECTS it -- which is the opposite of what the program said.
   *
   * @param ins the instruction
   */
  private void observeNegation(TacInstruction ins) {
    if (ins.unop != UnaryOperator.NOT) return;
    if (!(ins.lhs1 instanceof TacOperand.TacVar from)) return;
    if (!(ins.dest instanceof TacOperand.TacVar dest)) return;
    Membership membership = membershipByResult.get(from.name());
    if (membership == null) return;
    membershipByResult.put(
        dest.name(),
        new Membership(membership.subject(), membership.elements(), !membership.negated()));
  }

  /**
   * Whether a call is a construction of a set.
   *
   * @param calleeSig the callee's signature; may be null
   * @return true when the call constructs a set
   */
  private static boolean isSetConstructor(String calleeSig) {
    if (calleeSig == null) return false;
    int slash = calleeSig.lastIndexOf('/');
    if (slash <= 0) return false;
    String qualified = calleeSig.substring(0, slash);
    String owner =
        qualified.endsWith(CONSTRUCTOR_SUFFIX)
            ? qualified.substring(0, qualified.length() - CONSTRUCTOR_SUFFIX.length())
            : qualified;
    int dot = owner.lastIndexOf('.');
    String simple = dot >= 0 ? owner.substring(dot + 1) : owner;
    return SET_OWNER.equals(simple);
  }

  /**
   * Whether a call asks a set whether it holds a value.
   *
   * @param calleeSig the callee's signature; may be null
   * @return true when the call is a membership test on a set
   */
  private static boolean isSetMembershipCall(String calleeSig) {
    if (calleeSig == null) return false;
    int slash = calleeSig.lastIndexOf('/');
    if (slash <= 0) return false;
    String qualified = calleeSig.substring(0, slash);
    int dot = qualified.lastIndexOf('.');
    if (dot <= 0) return false;
    String owner = qualified.substring(0, dot);
    String name = qualified.substring(dot + 1);
    int ownerDot = owner.lastIndexOf('.');
    String ownerSimple = ownerDot >= 0 ? owner.substring(ownerDot + 1) : owner;
    return SET_OWNER.equals(ownerSimple) && SET_MEMBERSHIP_METHOD.equals(name);
  }

  /** The set the script languages' own standard library provides. */
  private static final String SET_OWNER = "Set";

  /** The method that asks a set whether it holds a value. */
  private static final String SET_MEMBERSHIP_METHOD = "has";

  /** The suffix a constructor's name carries. */
  private static final String CONSTRUCTOR_SUFFIX = ".<init>";

  /** The schema validator: {@code jsonschema.validate(instance, schema)}. */
  private static final String JSONSCHEMA_VALIDATE = "jsonschema.validate/";

  /** The model factory: {@code pydantic.create_model(name, **fields)}. */
  private static final String PYDANTIC_CREATE_MODEL = "pydantic.create_model/";

  /** The field specification: {@code pydantic.Field(pattern=...)}. */
  private static final String PYDANTIC_FIELD = "pydantic.Field/";

  /** The model instantiation: {@code pydantic.<Model>(**values)}. */
  private static final String PYDANTIC_MODEL = "pydantic.";

  /** The entry of a schema that names the pattern the value must match. */
  private static final String SCHEMA_PATTERN_ENTRY = "pattern";

  /**
   * The proofs a schema validation establishes.
   *
   * <p>The schema is a MAP the program built out of constants, and the pattern is one of its
   * entries. The value the validation checks is often a RENDERING of the value the program really
   * has -- {@code jsonschema.validate(str(data), schema)} -- and the pattern is about the TEXT, so
   * the bound belongs to the value whose text it is. That is what makes the bound travel: {@code
   * processed = data} and every later copy of it carry it onwards.
   *
   * @param ins the validation call
   * @param fn the function being analysed
   * @return the proofs the call established
   */
  private List<GuardProof> jsonschemaProofs(TacInstruction ins, TacFunction fn) {
    if (ins.args == null || ins.args.size() < 3) return List.of();
    // The TAC keeps a slot at args[0] for the receiver -- a static call puts the module there --
    // so the instance is the first user argument and the schema the second.
    if (!(ins.args.get(1) instanceof TacOperand.TacVar instance)) return List.of();
    if (!(ins.args.get(2) instanceof TacOperand.TacVar schemaVar)) return List.of();
    ConstantCollection schema = collections.get(schemaVar.name());
    if (schema == null) return List.of();
    TacOperand patternOperand = schema.entries.get(SCHEMA_PATTERN_ENTRY);
    if (!(patternOperand instanceof TacOperand.Const patternConst)) return List.of();
    if (patternConst.kind() != TacOperand.Const.Kind.STRING) return List.of();
    if (!(patternConst.value() instanceof String pattern)) return List.of();
    CharsetRestriction restriction = RegexGuardTracker.restrictionOf(pattern);
    if (restriction == null) return List.of();
    return schemaProofs(instance, restriction, ins, fn);
  }

  /**
   * The proofs a model instantiation establishes.
   *
   * <p>The link is exact, and the engine reads it in three steps: the instantiation names the model
   * it builds ({@code pydantic._InputModel}), the factory named the model it built ({@code
   * pydantic.create_model('_InputModel', ...)}), and the field name ties the specification to the
   * value ({@code value=...}).
   *
   * @param ins the instantiation
   * @param fn the function being analysed
   * @return the proofs the call established
   */
  private List<GuardProof> pydanticProofs(TacInstruction ins, TacFunction fn) {
    if (ins.namedArgs == null || ins.namedArgs.isEmpty()) return List.of();
    String model = modelNameOf(ins.calleeSig);
    if (model == null) return List.of();
    Map<String, String> fields = modelPatterns.get(model);
    if (fields == null) return List.of();
    List<GuardProof> proofs = new ArrayList<>();
    for (TacNamedArg named : ins.namedArgs) {
      String pattern = fields.get(named.name());
      if (pattern == null) continue;
      if (!(named.value() instanceof TacOperand.TacVar value)) continue;
      CharsetRestriction restriction = RegexGuardTracker.restrictionOf(pattern);
      if (restriction == null) continue;
      proofs.addAll(schemaProofs(value, restriction, ins, fn));
    }
    return proofs;
  }

  /**
   * The proofs a validation establishes, once its pattern and its value are known.
   *
   * <p>The bound holds only when the validation's FAILURE cannot reach the sink, and the catch
   * handler is where the value is exactly the one the validation rejected -- so the handler is
   * recorded as a rejecting block, and the bound is not applied there.
   *
   * @param value the value the validation checked
   * @param restriction the bound the pattern gives
   * @param ins the validation call
   * @param fn the function being analysed
   * @return the proofs the call established
   */
  private List<GuardProof> schemaProofs(
      TacOperand.TacVar value, CharsetRestriction restriction, TacInstruction ins, TacFunction fn) {
    TryContext context = tryContextOf(ins, fn);
    // The failure may reach the sink, so nothing was proved.
    if (context.failureMayReachTheSink()) return List.of();
    // A handler that does not leave the function may reach the sink, so no bound is claimed.
    for (int handler : context.handlers()) {
      if (!exits(handler)) return List.of();
      rejectBlocks.add(handler);
    }
    TacOperand.TacVar subject = underlying(value);
    if (subject == null) return List.of();
    int rejectBlock = context.handlers().isEmpty() ? -1 : context.handlers().get(0);
    return List.of(new GuardProof(subject, restriction, rejectBlock));
  }

  /**
   * What the try region around a validation says about the failure.
   *
   * @param insideTryRegion whether the validation is inside a try region at all
   * @param handlers the catch handler blocks the failure leads to; empty when there is none
   * @param hasFinally whether the try region has a finally block
   */
  private record TryContext(boolean insideTryRegion, List<Integer> handlers, boolean hasFinally) {

    /**
     * Whether the validation's failure can reach the sink.
     *
     * <p>Outside a try region the exception leaves the function, so it cannot reach a sink that is
     * later in the same function. Inside one, the failure leads to the catch handler -- and the
     * handler decides: a handler that leaves the function cannot reach the sink either. A finally
     * block runs on every path out of the try, including the one that continues, so the engine
     * claims nothing when there is one.
     *
     * @return true when the failure may reach the sink
     */
    boolean failureMayReachTheSink() {
      if (!insideTryRegion) return false;
      if (hasFinally) return true;
      return false;
    }
  }

  /**
   * The try region the instruction is in.
   *
   * @param ins the instruction
   * @param fn the function being analysed
   * @return what the try region says about the failure
   */
  private TryContext tryContextOf(TacInstruction ins, TacFunction fn) {
    ensureGraph(fn);
    if (instructionIndex == null || fn == null) {
      return new TryContext(false, List.of(), false);
    }
    Integer index = instructionIndex.get(ins);
    if (index == null) {
      return new TryContext(false, List.of(), false);
    }
    for (TacFunction.TryRegion region : fn.tryRegions()) {
      if (index < region.tryStart || index > region.tryEnd) continue;
      List<Integer> handlers = new ArrayList<>();
      for (String label : region.catchLabels) {
        Integer block = labelToBlock == null ? null : labelToBlock.get(label);
        if (block == null) {
          // The handler cannot be found, so the engine cannot say where the failure goes.
          return new TryContext(true, List.of(), true);
        }
        handlers.add(block);
      }
      return new TryContext(true, handlers, region.hasFinally());
    }
    return new TryContext(false, List.of(), false);
  }

  /**
   * Record the model a factory built, and the pattern each of its fields declares.
   *
   * @param ins the factory call
   */
  private void recordModelFactory(TacInstruction ins) {
    if (ins.args == null || ins.args.size() < 2) return;
    // The module occupies the first slot, so the model's name is the first user argument.
    if (!(ins.args.get(1) instanceof TacOperand.Const nameConst)) return;
    if (nameConst.kind() != TacOperand.Const.Kind.STRING) return;
    if (!(nameConst.value() instanceof String model)) return;
    if (ins.namedArgs == null) return;
    Map<String, String> fields = new LinkedHashMap<>();
    for (TacNamedArg named : ins.namedArgs) {
      if (!(named.value() instanceof TacOperand.TacVar specVar)) continue;
      ConstantCollection spec = collections.get(specVar.name());
      if (spec == null) continue;
      // The specification is a tuple: the type first, the field specification after it. Which
      // position the field is in is not fixed, so every element is looked at.
      for (TacOperand element : spec.elements.values()) {
        if (!(element instanceof TacOperand.TacVar elementVar)) continue;
        String pattern = fieldPatternByDest.get(elementVar.name());
        if (pattern == null) continue;
        fields.put(named.name(), pattern);
        break;
      }
    }
    if (!fields.isEmpty()) modelPatterns.put(model, fields);
  }

  /**
   * Record the pattern a field specification declares.
   *
   * @param ins the field call
   */
  private void recordField(TacInstruction ins) {
    if (ins.dest == null || !(ins.dest instanceof TacOperand.TacVar dest)) return;
    if (ins.namedArgs == null) return;
    for (TacNamedArg named : ins.namedArgs) {
      if (!"pattern".equals(named.name())) continue;
      if (!(named.value() instanceof TacOperand.Const patternConst)) continue;
      if (patternConst.kind() != TacOperand.Const.Kind.STRING) continue;
      if (!(patternConst.value() instanceof String pattern)) continue;
      fieldPatternByDest.put(dest.name(), pattern);
      return;
    }
  }

  /**
   * Remember a value that was rendered as text.
   *
   * <p>{@code str(x)} is Python's way of saying "the text of x", and the validation idiom tests
   * exactly that: {@code jsonschema.validate(str(data), schema)}. The bound such a validation
   * establishes is about the TEXT, so it belongs to {@code x} -- the value whose text it is -- and
   * the sink that receives {@code str(x)} sees the same text.
   *
   * @param ins the instruction
   */
  private void recordStringRendering(TacInstruction ins) {
    if (ins.calleeSig == null || ins.args == null || ins.args.size() < 2) return;
    if (!(ins.dest instanceof TacOperand.TacVar dest)) return;
    if (!RegexGuardTracker.isStringRendering(ins.calleeSig)) return;
    if (!(ins.args.get(1) instanceof TacOperand.TacVar source)) return;
    renderedSource.put(dest.name(), source);
  }

  /**
   * Record an element written into a collection the program built.
   *
   * @param ins the store
   */
  private void recordArrayStore(TacInstruction ins) {
    if (!(ins.lhs1 instanceof TacOperand.TacVar array)) return;
    ConstantCollection collection = collections.get(array.name());
    if (collection == null) return;
    if (!(ins.lhs2 instanceof TacOperand.Const key)) return;
    if (key.kind() == TacOperand.Const.Kind.INT && key.value() instanceof Integer index) {
      collection.elements.put(index, ins.dest);
    } else if (key.kind() == TacOperand.Const.Kind.STRING && key.value() instanceof String name) {
      collection.entries.put(name, ins.dest);
    }
  }

  /**
   * Whether the call parses XML WITHOUT expanding the entities the document declares.
   *
   * <p><b>Why the parser's options answer this.</b> An XXE needs the parser to resolve the entity
   * the attacker declares: the entity names a resource, the parser fetches it, and the text that
   * comes back lands in the document. A parser that is told not to expand entities leaves the
   * entity as text, and nothing is fetched at all, so the document cannot make the parser read
   * anything.
   *
   * <p><b>Why the option names are named here.</b> They are the XML libraries' own names for the
   * same switch, and they mean the same thing in each of them: {@code noent} and {@code
   * replaceEntities} say whether the entity references are substituted. The value that turns the
   * switch OFF is the safe one, and the engine reads the value the program wrote rather than
   * assuming one.
   *
   * @param ins the call
   * @return true when the call carries an option that keeps the entities as text
   */
  public boolean parsesWithoutExpandingEntities(TacInstruction ins) {
    if (ins == null || ins.args == null) return false;
    for (TacOperand arg : ins.args) {
      if (!(arg instanceof TacOperand.TacVar options)) continue;
      ConstantCollection map = collections.get(options.name());
      if (map == null) continue;
      for (Map.Entry<String, TacOperand> entry : map.entries.entrySet()) {
        if (!ENTITY_EXPANSION_OPTIONS.contains(entry.getKey())) continue;
        if (isSwitchedOff(entry.getValue())) return true;
      }
    }
    return false;
  }

  /**
   * The options that say the parser does not expand the entities the document declares.
   *
   * <p>Both spellings name the same switch in the XML libraries: {@code noent} in the expat
   * bindings, {@code replaceEntities} in libxmljs.
   */
  private static final Set<String> ENTITY_EXPANSION_OPTIONS = Set.of("noent", "replaceEntities");

  /**
   * Whether a constant says the switch is off.
   *
   * @param operand the constant
   * @return true when the constant is the boolean false
   */
  private static boolean isSwitchedOff(TacOperand operand) {
    if (!(operand instanceof TacOperand.Const c)) return false;
    if (c.kind() != TacOperand.Const.Kind.BOOL) return false;
    Object value = c.value();
    if (value instanceof Boolean flag) return !flag;
    return value != null && "false".equalsIgnoreCase(String.valueOf(value));
  }

  /**
   * Read a comparison against a collection the program built.
   *
   * @param ins the comparison
   */
  private void observeBinary(TacInstruction ins) {
    if (ins.binop != BinaryOperator.EQ && ins.binop != BinaryOperator.NE) return;
    if (!(ins.lhs1 instanceof TacOperand.TacVar left)) return;
    if (!(ins.lhs2 instanceof TacOperand.TacVar right)) return;
    if (!(ins.dest instanceof TacOperand.TacVar result)) return;
    ConstantCollection collection = collections.get(left.name());
    TacOperand.TacVar subject = right;
    if (collection == null) {
      collection = collections.get(right.name());
      subject = left;
    }
    if (collection == null) return;
    List<String> elements = literalElements(collection);
    if (elements.isEmpty()) return;
    membershipByResult.put(
        result.name(), new Membership(subject, elements, ins.binop == BinaryOperator.NE));
  }

  /**
   * The proofs a branch establishes, when the branch tests a membership.
   *
   * <p>The polarity is read the way the regular-expression guard reads it: of the two edges, which
   * one does not leave the function, and what the condition says there. A comparison against a
   * collection says "the value is one of the collection's elements" when it is TRUE for an equality
   * test and when it is FALSE for an inequality test.
   *
   * @param ins the branch
   * @param fn the function being analysed
   * @return the proofs the branch established
   */
  private List<GuardProof> observeBranch(TacInstruction ins, TacFunction fn) {
    if (!(ins.lhs1 instanceof TacOperand.TacVar condition)) return List.of();
    Membership membership = membershipByResult.get(condition.name());
    if (membership == null) return List.of();
    ensureGraph(fn);
    if (successors == null || labelToBlock == null) return List.of();
    Integer trueBlock = ins.trueLabel == null ? null : labelToBlock.get(ins.trueLabel);
    Integer falseBlock = ins.falseLabel == null ? null : labelToBlock.get(ins.falseLabel);
    if (trueBlock == null || falseBlock == null) return List.of();
    boolean trueEdgeExits = exits(trueBlock);
    boolean falseEdgeExits = exits(falseBlock);
    // Both edges leave the function, so there is no path that reaches the sink at all; neither
    // edge leaves it, so the guard rejects nothing and the value may be the rejected one.
    if (trueEdgeExits == falseEdgeExits) return List.of();
    // The continuing edge is the one that does not leave the function.
    boolean conditionHoldsOnContinuingPath = !trueEdgeExits;
    boolean isOneOfThemOnContinuingPath =
        membership.negated() ? !conditionHoldsOnContinuingPath : conditionHoldsOnContinuingPath;
    if (!isOneOfThemOnContinuingPath) return List.of();
    int rejectBlock = conditionHoldsOnContinuingPath ? falseBlock : trueBlock;
    rejectBlocks.add(rejectBlock);
    return List.of(
        new GuardProof(membership.subject(), enumerationOf(membership.elements()), rejectBlock));
  }

  /**
   * The collection's elements, as the program wrote them.
   *
   * <p>A list or a set ranges over its ELEMENTS, and a map ranges over its KEYS -- which is what
   * {@code x in a_map} tests in Python.
   *
   * @param collection the collection
   * @return the elements, empty when they are not all string constants
   */
  private static List<String> literalElements(ConstantCollection collection) {
    List<String> elements = new ArrayList<>();
    if (!collection.entries.isEmpty()) {
      for (String key : collection.entries.keySet()) elements.add(key);
      return elements;
    }
    for (Map.Entry<Integer, TacOperand> entry : collection.elements.entrySet()) {
      if (!(entry.getValue() instanceof TacOperand.Const constant)) return List.of();
      if (constant.kind() != TacOperand.Const.Kind.STRING) return List.of();
      if (!(constant.value() instanceof String text)) return List.of();
      elements.add(text);
    }
    return elements;
  }

  /**
   * The bound an allowlist of whole values gives.
   *
   * <p>The values are the PROGRAM'S OWN words, so the caller does not choose them and there is no
   * payload in them: the bound names them, which is a stronger claim than naming the characters
   * they are made of, and it removes the finding whatever the sink is.
   *
   * @param elements the allowed values
   * @return the bound
   */
  private static CharsetRestriction enumerationOf(List<String> elements) {
    Set<Character> allowed = new LinkedHashSet<>();
    for (String element : elements) {
      for (char c : element.toCharArray()) allowed.add(c);
    }
    return CharsetRestriction.of(
        allowed, new LinkedHashSet<>(elements), "allowlist of " + elements.size() + " literals");
  }

  /**
   * The value a bound about a rendering is really about.
   *
   * @param value the value the validation checked
   * @return the value the bound belongs to
   */
  private TacOperand.TacVar underlying(TacOperand.TacVar value) {
    if (value == null) return null;
    TacOperand.TacVar current = value;
    // The chain is short in practice, but a cycle must not hang the analysis.
    for (int step = 0; step < 8; step++) {
      TacOperand.TacVar source = renderedSource.get(current.name());
      if (source == null) break;
      current = source;
    }
    return current;
  }

  /**
   * The model a call builds or instantiates, when the call names one.
   *
   * @param calleeSig the callee's signature
   * @return the model's name, or null when the call names none
   */
  private static String modelNameOf(String calleeSig) {
    if (calleeSig == null) return null;
    int slash = calleeSig.lastIndexOf('/');
    if (slash <= 0) return null;
    String qualified = calleeSig.substring(0, slash);
    int dot = qualified.lastIndexOf('.');
    if (dot < 0 || dot + 1 >= qualified.length()) return null;
    return qualified.substring(dot + 1);
  }

  /**
   * Build the function's control-flow graph, once.
   *
   * <p>The graph is the engine's own -- the same builder, over the same function -- so the block
   * ids are the ones the engine walks by. It is built here rather than read from the analysis
   * context because the context is shared by the workers of a parallel scan, and what a checker
   * reads there is whatever another thread wrote last.
   *
   * @param fn the function
   */
  private void ensureGraph(TacFunction fn) {
    if (fn == null || fn == graphFunction) return;
    graphFunction = fn;
    TacCfg cfg = TacCfgBuilder.build(fn);
    successors = cfg.successors();
    labelToBlock = new LinkedHashMap<>();
    for (TacBasicBlock block : cfg.blocks()) {
      TacInstruction first = fn.instructionAt(block.firstIndex());
      if (first == null || first.kind != TacInstruction.Kind.LABEL || first.label == null) {
        continue;
      }
      labelToBlock.put(first.label, block.id());
    }
    instructionIndex = new IdentityHashMap<>();
    List<TacInstruction> instructions = fn.instructions();
    for (int i = 0; i < instructions.size(); i++) {
      instructionIndex.put(instructions.get(i), i);
    }
  }

  /**
   * Whether a block leaves the function.
   *
   * <p>A block with no successors ends the function: it returns, throws, or falls off the end.
   *
   * @param blockId the block
   * @return true when the block leaves the function
   */
  private boolean exits(int blockId) {
    if (successors == null) return false;
    List<Integer> next = successors.get(blockId);
    return next == null || next.isEmpty();
  }
}
