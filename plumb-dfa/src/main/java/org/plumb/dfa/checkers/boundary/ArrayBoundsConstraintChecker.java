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
package org.plumb.dfa.checkers.boundary;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.plumb.dfa.engine.AnalysisContext;
import org.plumb.dfa.summary.CalleeSummaryKeys;
import org.plumb.dfa.summary.FunctionSummary;
import org.plumb.dfa.summary.Operation;
import org.plumb.dfa.taint.TaintDomain;
import org.plumb.dfa.taint.TaintRule;
import org.plumb.tac.ir.TacAccessPath;
import org.plumb.tac.ir.TacInstruction;
import org.plumb.tac.ir.TacOperand;
import org.plumb.tac.ir.TacType;

/**
 * CWE-129: improper validation of array index (out-of-bounds read/write/alloc).
 *
 * <p>Fires when the index to {@code arr[i]}, {@code arr[i] = ...}, or {@code new T[i]} could be
 * &lt; 0 (no underflow possible for length because Java throws NegativeArraySizeException at
 * allocation time, which is also a CWE-129 hazard).
 *
 * <p><b>And when it reaches past the array's length.</b> The negative side is a question about the
 * INDEX's range, and the range lattice answers it. The other side is a question about the ARRAY: an
 * index of 4 into a four-element array is out of bounds even though it is perfectly non-negative.
 * The length is not in the index's range -- it is a fact about the allocation -- so this rule
 * tracks it: {@code new int[4]} gives the variable it fills a length of 4, a copy carries the
 * length with it, and an index that can reach the length is reported.
 *
 * <p><b>And when the array arrives from another function.</b> The length is only known where the
 * allocation is, so an array that arrives as a parameter has no known length in the function that
 * receives it -- and that function cannot say whether an index is out of bounds. The two halves of
 * the question are on opposite sides of the call: the CALLEE knows which index it uses, and the
 * CALLER knows how long the array it passes is. So the callee publishes the index it uses on each
 * parameter's array, and the caller compares it with the length of the array it passes. The finding
 * is reported at the call, because that is where both halves are known. An array whose length the
 * caller does not know either still gets no finding: the rule cannot claim an index is out of
 * bounds when it does not know how long the array is.
 *
 * <p><b>A place holds the array, and the length travels with it.</b> An array that is put in a
 * place and read back out of it in the same function keeps its length: the write puts the length
 * into the place and the read takes it out again. A place written in ANOTHER function still has no
 * length here -- the tracker is per function, and the array that is in that place was allocated
 * somewhere this function has not seen.
 *
 * <p><b>A place has two spellings, one per front end.</b> Java's front end writes an attribute as a
 * FIELDSTORE and reads it as a FIELDLOAD. The side cars put an attribute in the receiver's
 * NAMESPACE and read and write it as an ARRAYSTORE / ARRAYLOAD whose index is the attribute's NAME.
 * The same program is therefore a field in one language and a keyed access in another, and a
 * tracker that knows only one of them is silent in the other.
 *
 * <p><b>A place is a PATH, not a receiver and a field.</b> A front end reads {@code outer.inner}
 * into a TEMPORARY, and it reads it into a DIFFERENT temporary each time -- so the write of {@code
 * outer.inner.data} and the read of it name two different variables. A place keyed by the
 * receiver's variable name therefore sees two places where the program has one, and the length does
 * not travel. A place keyed by the PATH -- {@code outer.inner.data} -- is one place, and the length
 * travels. The path is built from the reads that produced the receiver, so a chain of reads of any
 * depth ends at the same place.
 *
 * <p>The {@link Range} lattice tracks the index's interval; the inherited {@link
 * BoundaryConstraintChecker#sinkPredicate} builds the SMT predicate the {@link
 * org.plumb.dfa.solver.SolverZ3Bridge} evaluates against recorded guards.
 *
 * <p>For NEWARRAY specifically, the {@code mem-alloc.sinks} family (sink-families.yaml) only
 * matches CALL patterns (Lesson 918). fixed this for the strict taint checker; this checker handles
 * NEWARRAY independently via {@link #isBoundarySensitive}.
 */
public final class ArrayBoundsConstraintChecker extends BoundaryConstraintChecker {

  /**
   * The length of every array this function has allocated, by the variable that holds it.
   *
   * <p>An absent entry means "the length is not known here": the array arrived as a parameter, or
   * it was read out of a field, or its size was not a constant. The rule says nothing about such an
   * array -- the length is what turns the upper bound into a fact rather than a guess.
   */
  private final Map<TacOperand.TacVar, Long> arrayLengths = new LinkedHashMap<>();

  /**
   * The length of the array every PLACE holds, by the place it is in.
   *
   * <p>A place is a path from a root: {@code outer.inner.data}. The path says which object the
   * place belongs to and which member of it the place is, so two objects with two different lengths
   * in the same member do not share one, and one object reached through two different chains of
   * reads is still one place.
   *
   * <p>An absent entry means "the length is not known here": the place was written in another
   * function, or it holds something that is not an array, or the array's size was not a constant.
   */
  private final Map<TacAccessPath, Long> locationLengths = new LinkedHashMap<>();

  /**
   * The PLACE each variable names, by the variable that holds it.
   *
   * <p>A front end reads a member into a temporary, and it reads it into a different temporary each
   * time. The variable alone does not say which place the temporary holds -- {@code outer.inner}
   * read twice is two variables and one place. This map says it: the place a read produced, so the
   * next read of a member OF it extends the path instead of starting a new one.
   *
   * <p>An absent entry means "this variable names no place in particular": it is a root, and the
   * root's own name is the path.
   */
  private final Map<TacOperand.TacVar, TacAccessPath> placePaths = new LinkedHashMap<>();

  /**
   * The largest index this function uses on the array each PARAMETER holds, by the parameter's
   * position.
   *
   * <p>This is the half of the out-of-bounds question the callee can answer: the callee knows which
   * index it uses, and it cannot know how long the array is. The caller knows the length, and it
   * cannot know the index. The two halves meet at the call site, where the caller compares the
   * index the callee published with the length of the array it passes.
   *
   * <p>An absent entry means "this function does not index that parameter's array with an index it
   * knows": the parameter is not an array, or the index is one nobody can bound. The second case
   * says nothing about the upper bound -- an index that may be anything may be anything the array
   * is too short for, and that is the taint rule's business.
   */
  private final Map<Integer, Long> paramArrayIndexes = new LinkedHashMap<>();

  /**
   * The parameter each variable's array came from, by the variable that holds it.
   *
   * <p>A copy of a parameter's array is the same array: {@code int[] local = data;} indexes the
   * array the caller passed, and the caller's length is the length of the array {@code local}
   * holds. The variable that holds a copy therefore keeps the parameter it came from, and a
   * variable that is given something else loses it.
   */
  private final Map<TacOperand.TacVar, Integer> paramOrigins = new LinkedHashMap<>();

  public ArrayBoundsConstraintChecker() {
    super(
        new TaintRule(
            "dfa-boundary-array-out-of-bounds",
            "dfa-boundary-array-out-of-bounds",
            "array.sinks",
            "CWE-129",
            "HIGH",
            TaintDomain.NumericTaint.INSTANCE));
  }

  @Override
  protected String hazardKind() {
    return "out-of-bounds";
  }

  @Override
  protected boolean isBoundarySensitive(TacInstruction ins) {
    switch (ins.kind) {
      case ARRAYLOAD, ARRAYSTORE -> {
        // ARRAYLOAD/ARRAYSTORE has the
        // index in lhs2 (per TAC convention).
        if (!(ins.lhs2 instanceof TacOperand.TacVar idx)) return false;
        return isArithType(idx.type());
      }
      case NEWARRAY -> {
        // NEWARRAY has size in lhs1
        // (the array type is in dest's
        // arrayComponent).
        if (!(ins.lhs1 instanceof TacOperand.TacVar size)) return false;
        return isArithType(size.type());
      }
      default -> {
        return false;
      }
    }
  }

  @Override
  protected String sinkPredicate(TacInstruction ins, AnalysisContext ctx) {
    TacOperand.TacVar idx;
    if (ins.kind == TacInstruction.Kind.ARRAYLOAD || ins.kind == TacInstruction.Kind.ARRAYSTORE) {
      if (!(ins.lhs2 instanceof TacOperand.TacVar v)) return null;
      idx = v;
    } else if (ins.kind == TacInstruction.Kind.NEWARRAY) {
      if (!(ins.lhs1 instanceof TacOperand.TacVar v)) return null;
      idx = v;
    } else {
      return null;
    }
    // The bound question is "idx < 0" — for
    // NEWARRAY the only meaningful bound is
    // the lower bound (negative sizes throw).
    // The upper bound (>= array.length) is a
    // question about the ARRAY, not about the
    // index, so it does not fit here: it is
    // asked in checkOwnBound, where the
    // length the allocation gave is known.
    return "(" + idx.name() + " < 0)";
  }

  @Override
  public void initFunction(AnalysisContext ctx, org.plumb.tac.ir.TacFunction fn) {
    super.initFunction(ctx, fn);
    arrayLengths.clear();
    locationLengths.clear();
    placePaths.clear();
    paramArrayIndexes.clear();
    paramOrigins.clear();
    // Every parameter is the origin of its own array: the array the caller passes arrives here.
    List<TacOperand.TacVar> params = fn == null ? List.of() : fn.params();
    for (int i = 0; i < params.size(); i++) {
      paramOrigins.put(params.get(i), i);
    }
  }

  @Override
  protected void checkOwnBound(
      TacInstruction ins, org.plumb.tac.ir.TacFunction fn, AnalysisContext ctx) {
    rememberArrayLength(ins);
    if (ins.kind == TacInstruction.Kind.CALL) {
      checkArrayLengthAtCallSite(ins, fn, ctx);
      return;
    }
    if (ins.kind != TacInstruction.Kind.ARRAYLOAD && ins.kind != TacInstruction.Kind.ARRAYSTORE) {
      return;
    }
    if (!(ins.lhs1 instanceof TacOperand.TacVar array)) {
      return;
    }
    // The index this function uses on a PARAMETER's array. The caller is the one that knows
    // how long that array is, so the index is published for the caller to compare it with.
    rememberIndexUsedOnParameter(array, ins);
    Long length = arrayLengths.get(array);
    if (length == null || length < 0) {
      // The length is not known here, so the upper bound is not a fact to report on.
      return;
    }
    Long index = largestIndex(ins.lhs2);
    if (index == null || index < length) {
      return;
    }
    String subject = ins.lhs2 instanceof TacOperand.TacVar v ? v.name() : "index";
    reportFinding(ins, fn, ctx, "(" + subject + " >= " + length + ")");
  }

  /**
   * Remember how long the array is.
   *
   * <p>The allocation gives the length to the variable it fills, and a copy carries the length with
   * it. A variable that is given something else -- another array, a value that is not an array --
   * loses its length: the old length would be a fact about an array that is no longer there.
   */
  private void rememberArrayLength(TacInstruction ins) {
    if (ins == null) {
      return;
    }
    switch (ins.kind) {
      case NEWARRAY -> {
        if (ins.dest instanceof TacOperand.TacVar array) {
          Long length = allocationLength(ins.lhs1);
          if (length == null) {
            arrayLengths.remove(array);
          } else {
            arrayLengths.put(array, length);
          }
          // A fresh array is not the one the caller passed.
          paramOrigins.remove(array);
          // A fresh array is not a member of anything either.
          placePaths.remove(array);
        }
      }
      case MOVE -> {
        if (ins.dest instanceof TacOperand.TacVar dest) {
          Long length = ins.lhs1 instanceof TacOperand.TacVar src ? arrayLengths.get(src) : null;
          if (length == null) {
            arrayLengths.remove(dest);
          } else {
            // THE LENGTH SURVIVES ONLY WHILE EVERY ASSIGNMENT AGREES ON IT. A variable that
            // holds two arrays of two lengths does not have a length: the length is a fact
            // about ONE allocation, and the two arms of a conditional may hold either of
            // them. Keeping the one the walk saw last would claim an index is out of bounds
            // when the array may well be the long one.
            Long known = arrayLengths.get(dest);
            if (known != null && !known.equals(length)) {
              arrayLengths.remove(dest);
            } else {
              arrayLengths.put(dest, length);
            }
          }
          // A copy of a parameter's array IS that array: the caller's length is the length of
          // the copy too.
          Integer origin = ins.lhs1 instanceof TacOperand.TacVar src ? paramOrigins.get(src) : null;
          if (origin == null) {
            paramOrigins.remove(dest);
          } else {
            paramOrigins.put(dest, origin);
          }
          // The variable names another object now, so the places it used to hold are not
          // this object's places.
          clearPlacesOf(dest.name());
          // The variable holds a copy now, and a copy names no place in particular: the place
          // it was read from is the place of the OBJECT, and the copy is a second name for it.
          placePaths.remove(dest);
        }
      }
      case FIELDSTORE -> {
        // The place that was written holds another object now, so the places under it are
        // the new object's places and not the old one's.
        forgetPlacesUnder(ins);
        // The value that went into the field. Its length is the field's length now, and a
        // value whose length is not known makes the field's length unknown too.
        recordAtPlace(ins, ins.dest);
      }
      case FIELDLOAD -> {
        // The field's array, when this function is the one that put it there.
        takeFromPlace(ins, ins.dest);
        // The result names the place it was read from.
        rememberPlace(ins, ins.dest);
      }
      case ARRAYSTORE -> {
        if (locationKey(ins) != null) {
          // A keyed access, not an array access: the side cars' namespace.
          forgetPlacesUnder(ins);
          recordAtPlace(ins, ins.dest);
          return;
        }
        if (ins.dest instanceof TacOperand.TacVar dest) {
          // The destination holds something else now, and the old length is a fact about
          // an array that is no longer there.
          arrayLengths.remove(dest);
          paramOrigins.remove(dest);
          placePaths.remove(dest);
        }
      }
      case ARRAYLOAD -> {
        if (locationKey(ins) != null) {
          // A keyed access, not an array access: the side cars' namespace.
          takeFromPlace(ins, ins.dest);
          rememberPlace(ins, ins.dest);
          return;
        }
        if (ins.dest instanceof TacOperand.TacVar dest) {
          arrayLengths.remove(dest);
          paramOrigins.remove(dest);
          placePaths.remove(dest);
        }
      }
      case BINOP, UNARYOP, CALL -> {
        if (ins.dest instanceof TacOperand.TacVar dest) {
          // The destination holds something else now, and the old length is a fact about
          // an array that is no longer there.
          arrayLengths.remove(dest);
          paramOrigins.remove(dest);
          // A value that came from a call is a different object, so the places it used to
          // name are not its places either.
          if (ins.kind == TacInstruction.Kind.CALL) {
            clearPlacesOf(dest.name());
          }
          placePaths.remove(dest);
        }
      }
      default -> {
        /* only an allocation and a copy change what a variable holds */
        if (ins.dest instanceof TacOperand.TacVar dest) {
          // A new object is not a member of anything either.
          placePaths.remove(dest);
        }
      }
    }
  }

  /**
   * The PLACE an instruction reads or writes, or null when it reads or writes no place.
   *
   * <p><b>The Java spelling.</b> The receiver is the instruction's first operand, the way every
   * other reader of a field access in the engine reads it, and the place is the receiver's PATH
   * extended by the field's name.
   *
   * <p><b>The side car spelling.</b> An ARRAYLOAD or an ARRAYSTORE whose index is a STRING is a
   * keyed access and not an array access: the side cars keep an attribute in the receiver's
   * namespace and address it by name. The place is the receiver's PATH extended by that name.
   *
   * <p><b>The path of the receiver.</b> A receiver that is a plain variable is a root, and the
   * root's name is its path. A receiver that is the result of a read of a place is that place, so
   * the path of {@code outer.inner.data} is the path of {@code outer.inner} extended by {@code
   * data} -- which is what makes the write of it and the read of it the same place even though the
   * front end put them in two different temporaries.
   *
   * @param ins the instruction
   * @return the place, or null
   */
  private TacAccessPath locationKey(TacInstruction ins) {
    if (ins == null) {
      return null;
    }
    if (ins.kind == TacInstruction.Kind.FIELDSTORE || ins.kind == TacInstruction.Kind.FIELDLOAD) {
      String field = ins.fieldName;
      if (field == null || field.isEmpty()) {
        return null;
      }
      TacAccessPath receiver = receiverPath(ins.lhs1);
      if (receiver == null) {
        return null;
      }
      return receiver.withField(field);
    }
    if (ins.lhs2 instanceof TacOperand.Const key && key.kind() == TacOperand.Const.Kind.STRING) {
      TacAccessPath receiver = receiverPath(ins.lhs1);
      if (receiver == null) {
        return null;
      }
      Object value = key.value();
      if (!(value instanceof String text) || text.isEmpty()) {
        return null;
      }
      return receiver.withMapKey(text);
    }
    return null;
  }

  /**
   * The PATH a receiver names.
   *
   * <p>A receiver that is the result of a read of a place names that place. A receiver that is
   * anything else is a root, and the root's own name is its path.
   *
   * @param operand the receiver
   * @return the path, or null when the receiver names no path at all
   */
  private TacAccessPath receiverPath(TacOperand operand) {
    if (!(operand instanceof TacOperand.TacVar receiver)) {
      return null;
    }
    TacAccessPath place = placePaths.get(receiver);
    if (place != null) {
      return place;
    }
    String name = receiver.name();
    if (name == null || name.isEmpty()) {
      return null;
    }
    return TacAccessPath.root(name);
  }

  /**
   * Remember the place a read produced, so that a read of a member OF it extends the path.
   *
   * @param ins the instruction that read the place
   * @param destination the variable the read fills
   */
  private void rememberPlace(TacInstruction ins, TacOperand destination) {
    if (!(destination instanceof TacOperand.TacVar dest)) {
      return;
    }
    TacAccessPath place = locationKey(ins);
    if (place == null) {
      placePaths.remove(dest);
      return;
    }
    placePaths.put(dest, place);
  }

  /**
   * Forget the lengths of the places UNDER a place that was written.
   *
   * <p>A place that is written holds another object now, and the members of that object are the new
   * object's members. A length that belonged to the old object's member is a fact about an array
   * that is no longer there, so keeping it would claim an index is out of bounds on an array that
   * may well be the long one.
   *
   * <p>The place itself is NOT forgotten: it is written again right after, and a place that is
   * filled with two arrays of two lengths has no length of its own.
   *
   * @param ins the instruction that wrote the place
   */
  private void forgetPlacesUnder(TacInstruction ins) {
    TacAccessPath written = locationKey(ins);
    if (written == null) {
      return;
    }
    locationLengths
        .keySet()
        .removeIf(place -> written.isPrefixOf(place) && !written.sameLocation(place));
  }

  /**
   * Remember the largest index this function uses on a PARAMETER's array.
   *
   * <p>The parameter's array is the one the caller passes, and the caller is the one that knows how
   * long it is. So the index is kept here and published, and the comparison happens at the call
   * site.
   *
   * <p>An index nobody can bound is not kept: "the index may be anything" says nothing about how
   * long the array has to be, and a rule that claimed an index was out of bounds on that ground
   * would be guessing.
   *
   * @param array the array being indexed
   * @param ins the instruction that indexes it
   */
  private void rememberIndexUsedOnParameter(TacOperand.TacVar array, TacInstruction ins) {
    Integer origin = paramOrigins.get(array);
    if (origin == null) {
      return;
    }
    Long max = largestIndex(ins.lhs2);
    if (max == null) {
      return;
    }
    paramArrayIndexes.merge(origin, max, Math::max);
  }

  /**
   * The out-of-bounds question, asked at the call site.
   *
   * <p>The callee published the index it uses on the array in each parameter; the caller knows the
   * length of the array it passes. When the index reaches the length, the array is too short for
   * the callee's own code, and the caller is where both halves are known.
   *
   * <p>An array whose length the caller does not know gets no finding, for the same reason the rule
   * gives no finding inside the callee: a rule cannot claim an index is out of bounds when it does
   * not know how long the array is.
   *
   * @param ins the call
   * @param fn the function the call sits in
   * @param ctx the analysis context
   */
  private void checkArrayLengthAtCallSite(
      TacInstruction ins, org.plumb.tac.ir.TacFunction fn, AnalysisContext ctx) {
    String calleeSig = ins.calleeSig;
    if (calleeSig == null || ins.args == null || ins.args.isEmpty()) {
      return;
    }
    FunctionSummary calleeSummary =
        CalleeSummaryKeys.lookup(
                ctx.summaryCache(),
                calleeSig,
                ctx.currentClass(),
                ctx.classHierarchy(),
                ctx.classEdges())
            .summary();
    if (calleeSummary == null) {
      return;
    }
    int offset = argumentOffset(ins, calleeSig);
    if (offset < 0) {
      return;
    }
    for (var entry : calleeSummary.paramOps().entrySet()) {
      for (Operation op : entry.getValue()) {
        if (!(op instanceof Operation.ArrayIndexUse use)) {
          continue;
        }
        int argIndex = use.paramIndex() + offset;
        if (argIndex < 0 || argIndex >= ins.args.size()) {
          continue;
        }
        if (!(ins.args.get(argIndex) instanceof TacOperand.TacVar argument)) {
          continue;
        }
        Long length = arrayLengths.get(argument);
        if (length == null || length < 0) {
          continue;
        }
        if (use.maxIndex() < length) {
          continue;
        }
        reportFinding(
            ins,
            fn,
            ctx,
            "(the index the callee uses ("
                + use.maxIndex()
                + ") is >= the length of the array passed to "
                + calleeSig
                + " ("
                + length
                + "))");
      }
    }
  }

  /**
   * Where the caller's arguments start in the call's argument list.
   *
   * <p>The receiver sits in slot 0 when the call has one, so the caller's arguments start one slot
   * later than the callee's parameters do. The signature's arity is the number of the callee's
   * parameters, so the difference between it and the number of arguments passed says whether there
   * is a receiver.
   *
   * <p>A difference that is neither zero nor one means the shape is not one this rule understands
   * -- a variadic call, or a signature that says something else -- and the rule says nothing.
   *
   * @param ins the call
   * @param calleeSig the callee's signature
   * @return the offset, or -1 when the shape is not understood
   */
  private static int argumentOffset(TacInstruction ins, String calleeSig) {
    int slash = calleeSig.lastIndexOf('/');
    if (slash < 0 || slash + 1 >= calleeSig.length()) {
      return -1;
    }
    int arity;
    try {
      arity = Integer.parseInt(calleeSig.substring(slash + 1));
    } catch (NumberFormatException e) {
      return -1;
    }
    int offset = ins.args.size() - arity;
    return (offset == 0 || offset == 1) ? offset : -1;
  }

  /**
   * Publish the index this function uses on each parameter's array, so the caller can compare it
   * with the length of the array it passes.
   *
   * @param ctx the analysis context
   * @param fn the function being summarised
   * @return the summary, with the published indexes on it
   */
  @Override
  public FunctionSummary summarizeFunction(AnalysisContext ctx, org.plumb.tac.ir.TacFunction fn) {
    FunctionSummary base = super.summarizeFunction(ctx, fn);
    if (paramArrayIndexes.isEmpty()) {
      return base;
    }
    FunctionSummary.Builder b = new FunctionSummary.Builder(base.signature());
    for (var entry : base.paramOps().entrySet()) {
      for (Operation op : entry.getValue()) {
        b.recordParamOp(entry.getKey(), op);
      }
    }
    for (Operation op : base.returnOps()) {
      b.recordReturnOp(op);
    }
    for (var entry : paramArrayIndexes.entrySet()) {
      b.recordParamOp(
          entry.getKey(), new Operation.ArrayIndexUse(entry.getKey(), entry.getValue()));
    }
    return b.build();
  }

  /**
   * Remember the length of the array a place now holds.
   *
   * @param ins the instruction that writes the place
   * @param value the value that was written
   */
  private void recordAtPlace(TacInstruction ins, TacOperand value) {
    TacAccessPath key = locationKey(ins);
    if (key == null) {
      return;
    }
    Long length = value instanceof TacOperand.TacVar v ? arrayLengths.get(v) : null;
    if (length == null) {
      // The place holds something whose length is not known here, so the place has no
      // length here either.
      locationLengths.remove(key);
    } else {
      // The same rule as for a variable: a place that is filled with two arrays of two
      // lengths does not have a length of its own.
      Long known = locationLengths.get(key);
      if (known != null && !known.equals(length)) {
        locationLengths.remove(key);
      } else {
        locationLengths.put(key, length);
      }
    }
  }

  /**
   * Take the length of the array a place holds, when this function is the one that put it there.
   *
   * @param ins the instruction that reads the place
   * @param destination the variable the read fills
   */
  private void takeFromPlace(TacInstruction ins, TacOperand destination) {
    if (!(destination instanceof TacOperand.TacVar dest)) {
      return;
    }
    TacAccessPath key = locationKey(ins);
    Long length = key == null ? null : locationLengths.get(key);
    if (length == null) {
      arrayLengths.remove(dest);
    } else {
      arrayLengths.put(dest, length);
    }
  }

  /**
   * Forget the lengths of the places a receiver that now holds a different object used to name.
   *
   * <p>The path of a place starts at a root, and the root is a variable's name, so a receiver that
   * is reassigned names a different object -- and the length that belonged to the old one is a fact
   * about an array that is no longer there. Every place under that root goes with it.
   *
   * @param receiverName the receiver's variable name
   */
  private void clearPlacesOf(String receiverName) {
    if (receiverName == null || receiverName.isEmpty()) {
      return;
    }
    locationLengths.keySet().removeIf(place -> place.root().equals(receiverName));
    // A temporary that read a place under this root read the object that was there before.
    // The root names a different object now, so the path does not say which place the
    // temporary holds.
    placePaths.entrySet().removeIf(entry -> entry.getValue().root().equals(receiverName));
  }

  /**
   * The length of an allocation, when it is a known constant.
   *
   * @param size the allocation's size operand
   * @return the length, or null when the size is not a known constant
   */
  private Long allocationLength(TacOperand size) {
    if (size instanceof TacOperand.Const c) {
      return constantValue(c);
    }
    if (size instanceof TacOperand.TacVar v) {
      Long exact = exactValue(v.name());
      if (exact != null && exact >= 0) {
        return exact;
      }
      Range r = assignedRanges().get(v);
      if (r == null || r.isBottom || r.lo != r.hi || r.lo < 0) {
        return null;
      }
      return r.lo;
    }
    return null;
  }

  @Override
  protected String valueOfInterest(TacInstruction ins) {
    if (ins == null) {
      return null;
    }
    switch (ins.kind) {
      case ARRAYLOAD, ARRAYSTORE -> {
        // The index is the third operand (per TAC convention).
        if (ins.lhs2 instanceof TacOperand.TacVar index) {
          return index.name();
        }
        return null;
      }
      case NEWARRAY -> {
        // The size is the second operand.
        if (ins.lhs1 instanceof TacOperand.TacVar size) {
          return size.name();
        }
        return null;
      }
      default -> {
        return null;
      }
    }
  }

  /**
   * The largest value the index can hold.
   *
   * <p>The value comes from the JOIN of every value the index was given, and not from the live
   * range. The live range is narrowed in place by the guards, so {@code if (data >= 0)} leaves it
   * at {@code [0, MAX]} -- and a rule that read the largest value of that would say "the index may
   * reach past the end" about the very guard the programmer wrote to keep it in range.
   *
   * <p>The join is not narrowed by the guards, because the guards are not assignments. Its largest
   * value is the one that decides, because the rule asks whether the index MAY be out of bounds:
   * the index may hold any of the values it was given, and the largest of them is the one that
   * reaches past the end. A value the program never gave the index says nothing at all: an unknown
   * index (the bottom of the lattice) is the taint rule's business, and the taint rule is the one
   * that says "this index came from outside".
   *
   * @param operand the index operand
   * @return the largest value the index can hold, or null when it is unknown
   */
  private Long largestIndex(TacOperand operand) {
    if (operand instanceof TacOperand.Const c) {
      return constantValue(c);
    }
    if (operand instanceof TacOperand.TacVar v) {
      // The value the program holds AT THIS POINT, when every write that reaches this point put the
      // same constant there. That is the value the index holds, so it is the value the upper bound
      // has to compare with the length -- and not the join of every value the index was ever given,
      // which still carries the values that were overwritten before the program got here.
      Long exact = exactValue(v.name());
      if (exact != null) {
        return exact;
      }
      Range r = assignedRanges().get(v);
      if (r == null || r.isBottom) {
        return null;
      }
      return r.hi;
    }
    return null;
  }

  private static boolean isArithType(TacType t) {
    if (t == null) return false;
    return switch (t.kind()) {
      case BYTE, SHORT, INT, LONG, UNKNOWN -> true;
      // A floating-point index is a number too. The script languages have no integer type:
      // TypeScript's `number` and JavaScript's numbers are doubles, so an index in those
      // languages is a double -- and a gate that only accepts integer types left the rule
      // switched off for every script language, which is not a safe reading of "the index
      // might be outside the array". A negative index is out of bounds whatever its type is.
      case FLOAT, DOUBLE -> true;
      default -> false;
    };
  }
}
