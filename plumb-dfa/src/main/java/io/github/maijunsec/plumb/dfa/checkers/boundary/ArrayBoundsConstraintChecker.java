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
package io.github.maijunsec.plumb.dfa.checkers.boundary;

import io.github.maijunsec.plumb.dfa.engine.AnalysisContext;
import io.github.maijunsec.plumb.dfa.summary.CalleeSummaryKeys;
import io.github.maijunsec.plumb.dfa.summary.FunctionSummary;
import io.github.maijunsec.plumb.dfa.summary.Operation;
import io.github.maijunsec.plumb.dfa.taint.TaintDomain;
import io.github.maijunsec.plumb.dfa.taint.TaintRule;
import io.github.maijunsec.plumb.tac.ir.CalleeKeyNormalizer;
import io.github.maijunsec.plumb.tac.ir.CalleeKeyParts;
import io.github.maijunsec.plumb.tac.ir.CalleeOwnerMethod;
import io.github.maijunsec.plumb.tac.ir.SourceLanguage;
import io.github.maijunsec.plumb.tac.ir.TacAccessPath;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import io.github.maijunsec.plumb.tac.ir.TacType;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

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
 * io.github.maijunsec.plumb.dfa.solver.SolverZ3Bridge} evaluates against recorded guards.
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
   * The LOWER BOUND of the length of an array whose size was a VARIABLE, by the variable that holds
   * the array.
   *
   * <p><b>Why a bound and not a length.</b> {@code new int[data]} gives the array a length the
   * analysis cannot name: the size is a variable, so the length is whatever that variable held.
   * What the analysis CAN name is the bound a guard put on it -- {@code if (data >= 0)} says the
   * length is at least 0, and {@code if (data > 0)} says it is at least 1. The first leaves a write
   * to index 0 out of bounds; the second does not. That is the whole difference between a program
   * that is safe and one that is not, and it is a question about the LENGTH rather than about the
   * index.
   *
   * <p><b>Why the bound is read where the array is allocated.</b> The length is fixed by the
   * allocation, so the bound has to be the one in force THERE. Reading the size variable's range at
   * the index site instead would answer about a variable the program may have reassigned since, and
   * would answer about a guard that was not in force when the array was made.
   *
   * <p>An absent entry means "no bound is known here": the size was not a variable, or nothing in
   * force bounded it from below, or the bound is the type's own floor rather than a fact. The rule
   * says nothing about such an array, exactly as it says nothing about an array whose length it
   * cannot name.
   */
  private final Map<TacOperand.TacVar, LengthBound> arrayLengthBounds = new LinkedHashMap<>();

  /**
   * A length that is only known through a lower bound: the name of the size the allocation was
   * given, and the smallest value that size can hold where the array was made.
   *
   * @param sizeName the name of the allocation's size operand
   * @param lo the smallest length the array can have
   */
  private record LengthBound(String sizeName, long lo) {}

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

  /**
   * The variables whose value IS a length.
   *
   * <p>{@code int n = data.length;} is ordinary code, and the program uses {@code n} as a number.
   * The length is a fact about the allocation, and the allocation is known in the function that
   * made it -- so the number is known too.
   *
   * <p>The FACT and the VALUE are kept apart. A length is never negative, and that is true of every
   * length -- including the length of an array this function did not allocate, whose value it
   * cannot know. So a variable belongs here as soon as it holds a length, and {@link #lengthValues}
   * holds the number only when the number is known.
   */
  private final Set<TacOperand.TacVar> lengthHolders = new LinkedHashSet<>();

  /**
   * The length each of those variables holds, when the length is known.
   *
   * <p>An absent entry means "the value is not known here": the array came from somewhere else, or
   * its size was not a constant.
   */
  private final Map<TacOperand.TacVar, Long> lengthValues = new LinkedHashMap<>();

  /**
   * The PLACES whose value IS a length.
   *
   * <p>A place can hold a length the same way a variable can: {@code n = data.length} puts a length
   * into the place, and the read of the place takes it out again. Python keeps a module-level
   * variable in the scope object, so the store and the read are a place and not a variable -- and a
   * length tracked per variable alone stops at the store.
   */
  private final Set<TacAccessPath> locationLengthHolders = new LinkedHashSet<>();

  /**
   * The length each of those places holds, when the length is known.
   *
   * <p>An absent entry means "the value is not known here": the array came from somewhere else, or
   * its size was not a constant.
   */
  private final Map<TacAccessPath, Long> locationLengthValues = new LinkedHashMap<>();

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
    TacOperand.TacVar array = null;
    if (ins.kind == TacInstruction.Kind.ARRAYLOAD || ins.kind == TacInstruction.Kind.ARRAYSTORE) {
      if (!(ins.lhs2 instanceof TacOperand.TacVar v)) return null;
      idx = v;
      if (ins.lhs1 instanceof TacOperand.TacVar a) array = a;
    } else if (ins.kind == TacInstruction.Kind.NEWARRAY) {
      if (!(ins.lhs1 instanceof TacOperand.TacVar v)) return null;
      idx = v;
    } else {
      return null;
    }
    // The index IS the length of an array: the length of an array is never negative, so the
    // lower bound cannot hold. Saying so is not a guess -- the value is known, and it is a
    // length.
    if (lengthHolders.contains(idx)) {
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
    if (array != null && isPython(ctx)) {
      return pythonLowerBound(idx, array);
    }
    return "(" + idx.name() + " < 0)";
  }

  /**
   * The lower bound of an index in a Python sequence.
   *
   * <p><b>Python counts a negative index from the END.</b> {@code items[-1]} is the last element
   * and it is legal; {@code items[-5]} of a four-element list is an {@code IndexError}. The lower
   * bound is therefore minus the LENGTH, not zero, and asking "can this index be negative?" of a
   * Python program is asking the wrong question -- the answer is almost always yes and it says
   * nothing.
   *
   * <p>The bound is a fact about the LENGTH, so it can only be asked when the length is known. A
   * sequence whose length the analysis cannot work out -- a dictionary, a list read from a file, a
   * parameter -- says nothing about its lower bound, and a rule that cannot say something does not
   * report it. The upper bound does not have that problem: it is asked in {@link #checkOwnBound},
   * where the length the allocation gave is known.
   *
   * @param idx the index the program uses
   * @param array the sequence the index goes into
   * @return the bound, or null when the length is not known
   */
  private String pythonLowerBound(TacOperand.TacVar idx, TacOperand.TacVar array) {
    Long length = arrayLengths.get(array);
    if (length == null || length < 0) {
      return null;
    }
    return "(" + idx.name() + " < -" + length + ")";
  }

  /** Whether the program being analysed is written in Python. */
  private boolean isPython(AnalysisContext ctx) {
    SourceLanguage language = ctx == null ? SourceLanguage.UNKNOWN : ctx.language();
    return language == SourceLanguage.PYTHON3;
  }

  @Override
  public void initFunction(AnalysisContext ctx, io.github.maijunsec.plumb.tac.ir.TacFunction fn) {
    super.initFunction(ctx, fn);
    arrayLengths.clear();
    arrayLengthBounds.clear();
    locationLengths.clear();
    placePaths.clear();
    paramArrayIndexes.clear();
    paramOrigins.clear();
    lengthHolders.clear();
    lengthValues.clear();
    locationLengthHolders.clear();
    locationLengthValues.clear();
    // Every parameter is the origin of its own array: the array the caller passes arrives here.
    List<TacOperand.TacVar> params = fn == null ? List.of() : fn.params();
    for (int i = 0; i < params.size(); i++) {
      paramOrigins.put(params.get(i), i);
    }
  }

  @Override
  protected void checkOwnBound(
      TacInstruction ins, io.github.maijunsec.plumb.tac.ir.TacFunction fn, AnalysisContext ctx) {
    rememberArrayLength(ins, ctx);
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
    LengthBound bound = length == null ? arrayLengthBounds.get(array) : null;
    if ((length == null || length < 0) && bound == null) {
      // Neither the length nor a bound on it is known here, so the upper bound is not a fact to
      // report on.
      return;
    }
    // The PATH may prove the index is inside the array, and then the length is not the question
    // any more: `if (i < items.length) { items[i] = 1; }` says the access is inside, and a rule
    // that reports it reports a fact the program already refuted.
    //
    // The question needs BOTH bounds, so a program that only bounds the index from above still
    // gets the report: a negative index is out of bounds too.
    if (ins.lhs2 instanceof TacOperand.TacVar indexVar && isIndexProvenInRange(indexVar, array)) {
      return;
    }
    String subject = ins.lhs2 instanceof TacOperand.TacVar v ? v.name() : "index";
    if (length != null && length >= 0) {
      Long index = largestIndex(ins.lhs2);
      if (index == null || index < length) {
        return;
      }
      reportFinding(ins, fn, ctx, "(" + subject + " >= " + length + ")");
      return;
    }
    // The length is a VARIABLE, so what the analysis has is the smallest value the allocation's
    // size can hold. An index that is a CONSTANT can be compared with that: the array can be as
    // short as the bound, and an index at or past it then reaches past the end.
    //
    // An index that is a VARIABLE cannot be compared with it, because an index derived from the
    // size (`a[data - 1]`) moves with the length and intervals cannot say which of the two is
    // larger. Such an index is left to the rules that already handle it, rather than reported
    // against a bound that says nothing about it.
    Long constantIndex = constantIndex(ins.lhs2);
    if (constantIndex == null || constantIndex < 0) {
      return;
    }
    if (bound.lo() > constantIndex) {
      return;
    }
    reportFinding(ins, fn, ctx, "(" + subject + " >= " + bound.sizeName() + ")");
  }

  /**
   * The lower bound a guard put on an allocation's size, or {@code null} when there is none.
   *
   * <p>A length is never negative -- a negative size throws before the array exists -- but that
   * alone is not a bound the rule may use: it would make every {@code new T[n]} followed by a write
   * to index 0 a finding, including the ones whose size is bounded well above zero. What is used is
   * the bound the program actually established, and a range whose lower end is below zero says the
   * program established none: it is the type's own floor, not a fact.
   *
   * @param size the allocation's size operand
   * @return the bound, or {@code null} when nothing in force bounds the size from below
   */
  private LengthBound lengthBoundOf(TacOperand size) {
    if (!(size instanceof TacOperand.TacVar v)) {
      return null;
    }
    Range r = effectiveRangeAt(v);
    if (r == null || r.isBottom || r.lo < 0) {
      return null;
    }
    return new LengthBound(v.name(), r.lo);
  }

  /**
   * The index, when it is a constant at this point.
   *
   * <p>Only a constant index is compared with a bound on the LENGTH. The largest value a variable
   * index can hold says nothing about whether it can pass the end of an array whose length is
   * another variable: the two may be the same value, and then the index is always inside.
   *
   * @param operand the index operand
   * @return the value, or {@code null} when the index is not a constant here
   */
  private Long constantIndex(TacOperand operand) {
    if (operand instanceof TacOperand.Const c) {
      return constantValue(c);
    }
    if (operand instanceof TacOperand.TacVar v) {
      return exactValue(v.name());
    }
    return null;
  }

  /**
   * Remember how long the array is.
   *
   * <p>The allocation gives the length to the variable it fills, and a copy carries the length with
   * it. A variable that is given something else -- another array, a value that is not an array --
   * loses its length: the old length would be a fact about an array that is no longer there.
   */
  private void rememberArrayLength(TacInstruction ins, AnalysisContext ctx) {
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
          // The size was not a constant. What the analysis can still name is the BOUND a guard
          // put on it where the array was made, and that is what decides whether a write to a
          // constant index can reach past the end.
          LengthBound bound = length == null ? lengthBoundOf(ins.lhs1) : null;
          if (bound == null) {
            arrayLengthBounds.remove(array);
          } else {
            arrayLengthBounds.put(array, bound);
          }
          // A fresh array is not the one the caller passed.
          paramOrigins.remove(array);
          // A fresh array is not a member of anything either.
          placePaths.remove(array);
          // A fresh array is not a length.
          lengthHolders.remove(array);
          lengthValues.remove(array);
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
          // The BOUND travels with a copy exactly as the length does, and under the same rule: a
          // variable that holds two arrays allocated under two different bounds has no bound.
          LengthBound bound =
              ins.lhs1 instanceof TacOperand.TacVar boundSrc
                  ? arrayLengthBounds.get(boundSrc)
                  : null;
          if (bound == null) {
            arrayLengthBounds.remove(dest);
          } else {
            LengthBound knownBound = arrayLengthBounds.get(dest);
            if (knownBound != null && !knownBound.equals(bound)) {
              arrayLengthBounds.remove(dest);
            } else {
              arrayLengthBounds.put(dest, bound);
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
          // A copy of a length IS that length.
          if (ins.lhs1 instanceof TacOperand.TacVar src && lengthHolders.contains(src)) {
            lengthHolders.add(dest);
          } else {
            lengthHolders.remove(dest);
          }
          Long lengthValue =
              ins.lhs1 instanceof TacOperand.TacVar src ? lengthValues.get(src) : null;
          if (lengthValue == null) {
            lengthValues.remove(dest);
          } else {
            // THE NUMBER SURVIVES ONLY WHILE EVERY ASSIGNMENT AGREES ON IT. A variable that
            // holds two lengths of two numbers has no NUMBER of its own -- but it is still a
            // length, so the FACT stays.
            Long known = lengthValues.get(dest);
            if (known != null && !known.equals(lengthValue)) {
              lengthValues.remove(dest);
            } else {
              lengthValues.put(dest, lengthValue);
            }
          }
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
        // The length of an array is a number the program can use.
        recordLengthValue(ins, ins.dest);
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
          arrayLengthBounds.remove(dest);
          paramOrigins.remove(dest);
          placePaths.remove(dest);
          lengthHolders.remove(dest);
          lengthValues.remove(dest);
        }
      }
      case ARRAYLOAD -> {
        if (locationKey(ins) != null) {
          // A keyed access, not an array access: the side cars' namespace.
          takeFromPlace(ins, ins.dest);
          rememberPlace(ins, ins.dest);
          // The length of an array is a number the program can use.
          recordLengthValue(ins, ins.dest);
          return;
        }
        if (ins.dest instanceof TacOperand.TacVar dest) {
          arrayLengths.remove(dest);
          arrayLengthBounds.remove(dest);
          paramOrigins.remove(dest);
          placePaths.remove(dest);
          lengthHolders.remove(dest);
          lengthValues.remove(dest);
        }
      }
      case BINOP, UNARYOP, CALL, UNINTERPRETED -> {
        if (ins.dest instanceof TacOperand.TacVar dest) {
          // The destination holds something else now, and the old length is a fact about
          // an array that is no longer there.
          arrayLengths.remove(dest);
          arrayLengthBounds.remove(dest);
          paramOrigins.remove(dest);
          // A value that came from a call is a different object, so the places it used to
          // name are not its places either.
          if (ins.kind == TacInstruction.Kind.CALL) {
            clearPlacesOf(dest.name());
          }
          placePaths.remove(dest);
          // A computed value is not a length -- unless the call IS the way the program asks
          // for a length.
          lengthHolders.remove(dest);
          lengthValues.remove(dest);
          if (isLengthCall(ins, ctx)) {
            lengthHolders.add(dest);
            Long length = lengthFromCall(ins, ctx);
            if (length != null) {
              lengthValues.put(dest, length);
            }
          }
        }
      }
      default -> {
        /* only an allocation and a copy change what a variable holds */
        if (ins.dest instanceof TacOperand.TacVar dest) {
          // A new object is not a member of anything either.
          placePaths.remove(dest);
          // And it is not a length.
          lengthHolders.remove(dest);
          lengthValues.remove(dest);
          // Whatever the variable holds now, it is not the array the bound was read for. The
          // bound is dropped here even though the constant length is not: a bound that outlives
          // its allocation would claim an index can reach past the end of an array this
          // variable no longer holds.
          arrayLengthBounds.remove(dest);
        }
      }
    }
  }

  /**
   * Remember the length an instruction READ, when it read the length of an array.
   *
   * @param ins the instruction that read the length
   * @param destination the variable the read fills
   */
  private void recordLengthValue(TacInstruction ins, TacOperand destination) {
    if (!(destination instanceof TacOperand.TacVar dest)) {
      return;
    }
    if (!readsLength(ins)) {
      // The read was not a length. What the destination holds is settled by the PLACE that
      // was read -- not here: the place knows what it holds, and it may hold a length.
      return;
    }
    // The value IS a length, and a length is never negative -- whether or not the number
    // behind it is known here.
    lengthHolders.add(dest);
    Long length = lengthReadBy(ins);
    if (length == null) {
      lengthValues.remove(dest);
      return;
    }
    lengthValues.put(dest, length);
  }

  /**
   * Whether the instruction reads the LENGTH of an array.
   *
   * <p>It reads one when it reads the member "length" of an array -- Java's spelling -- or the
   * attribute "length" of an array, which is the side cars' spelling. A receiver that is not an
   * array has no length, and a member called "length" on it says nothing about one.
   *
   * @param ins the instruction
   * @return true when the instruction reads a length
   */
  private boolean readsLength(TacInstruction ins) {
    if (ins == null) {
      return false;
    }
    if (ins.kind == TacInstruction.Kind.FIELDLOAD && "length".equals(ins.fieldName)) {
      return isArrayAt(ins.lhs1);
    }
    if (ins.kind == TacInstruction.Kind.ARRAYLOAD
        && ins.lhs2 instanceof TacOperand.Const key
        && key.kind() == TacOperand.Const.Kind.STRING
        && "length".equals(key.value())) {
      return isArrayAt(ins.lhs1);
    }
    return false;
  }

  /**
   * Whether the receiver holds an array.
   *
   * @param receiver the receiver
   * @return true when the receiver's type is an array
   */
  private boolean isArrayAt(TacOperand receiver) {
    if (!(receiver instanceof TacOperand.TacVar v)) {
      return false;
    }
    TacType type = v.type();
    return type != null && type.kind() == TacType.Kind.ARRAY;
  }

  /**
   * The length the instruction reads, when it reads the length of an array.
   *
   * <p><b>The Java spelling.</b> {@code data.length} is a read of the member "length" on the array.
   *
   * <p><b>The side car spelling.</b> The side cars keep an attribute in the receiver's NAMESPACE
   * and address it by name, so {@code data.length} is a keyed access whose key is the name "length"
   * -- and the length is the one attribute every array has.
   *
   * @param ins the instruction
   * @return the length, or {@code null} when it did not read one
   */
  private Long lengthReadBy(TacInstruction ins) {
    if (ins == null) {
      return null;
    }
    if (ins.kind == TacInstruction.Kind.FIELDLOAD && "length".equals(ins.fieldName)) {
      return arrayLengthAt(ins.lhs1);
    }
    if (ins.kind == TacInstruction.Kind.ARRAYLOAD
        && ins.lhs2 instanceof TacOperand.Const key
        && key.kind() == TacOperand.Const.Kind.STRING
        && "length".equals(key.value())) {
      return arrayLengthAt(ins.lhs1);
    }
    return null;
  }

  /**
   * The length of the array a receiver holds, when this function knows it.
   *
   * @param receiver the receiver
   * @return the length, or {@code null} when it is not known here
   */
  private Long arrayLengthAt(TacOperand receiver) {
    if (receiver instanceof TacOperand.TacVar v) {
      return arrayLengths.get(v);
    }
    return null;
  }

  /**
   * The length of a collection, when the program asks for it with a CALL.
   *
   * <p>Python writes it {@code len(data)} and PHP writes it {@code count($data)}: there is no
   * member to read, so the length arrives as the RESULT of a call. The call is recognised by the
   * language it is written in and by the name it carries -- and Python's owner says whether the
   * name is the builtin or the program's own function.
   *
   * @param ins the call
   * @param ctx the analysis context
   * @return the length, or {@code null} when the call did not ask for one
   */
  private Long lengthFromCall(TacInstruction ins, AnalysisContext ctx) {
    if (!isLengthCall(ins, ctx)) {
      return null;
    }
    // The collection is the LAST argument: a call that carries a receiver carries it first.
    return arrayLengthAt(ins.args.get(ins.args.size() - 1));
  }

  /**
   * The length an instruction returns, when this checker knows it.
   *
   * <p>This checker is the one that tracks how long the arrays are, so it is the one that can say
   * what {@code len(items)} and {@code items.length} return. The base class uses the answer to put
   * the length into the interval lattice, and a loop that counts up to it can then be seen from the
   * inside: the counter of {@code for i in range(len(items))} never reaches the length.
   *
   * @param ins the instruction
   * @param ctx the analysis context
   * @return the length, or null when this checker does not know it
   */
  @Override
  protected Long knownLengthValue(TacInstruction ins, AnalysisContext ctx) {
    Long fromCall = lengthFromCall(ins, ctx);
    if (fromCall != null) {
      return fromCall;
    }
    return lengthReadBy(ins);
  }

  /**
   * Whether the call is the way the program asks for a LENGTH.
   *
   * <p>Python writes it {@code len(data)} and PHP writes it {@code count($data)}: there is no
   * member to read, so the length arrives as the RESULT of a call. The call is recognised by the
   * language it is written in and by the name it carries -- and Python's owner says whether the
   * name is the builtin or the program's own function.
   *
   * @param ins the call
   * @param ctx the analysis context
   * @return true when the call asks for a length
   */
  private boolean isLengthCall(TacInstruction ins, AnalysisContext ctx) {
    if (ins == null || ins.calleeSig == null || ins.args == null || ins.args.isEmpty()) {
      return false;
    }
    CalleeKeyParts parts = CalleeKeyNormalizer.splitCalleeKey(ins.calleeSig);
    if (parts == null || !"1".equals(parts.arity())) {
      return false;
    }
    CalleeOwnerMethod split = CalleeKeyNormalizer.splitOwnerMethodAll(ins.calleeSig);
    if (split == null) {
      return false;
    }
    String owner = split.owner();
    String method = split.method();
    SourceLanguage language = ctx == null ? SourceLanguage.UNKNOWN : ctx.language();
    return switch (language) {
      case PYTHON3 -> "len".equals(method) && "builtins".equals(owner);
      // PHP's `count` is a GLOBAL function, and the evidence that a call is the builtin is
      // that the file does not declare it: a call the engine could resolve is a call of the
      // program's own function, and a namespaced function of that name shadows the builtin.
      // It is a FUNCTION and not a method: PHP spells a method `owner::member`, and a method
      // that happens to be named `count` is not the builtin.
      case PHP ->
          "count".equals(method)
              && ins.kind == TacInstruction.Kind.UNINTERPRETED
              && !parts.qualified().contains("::");
      default -> false;
    };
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
    // The places UNDER the written one held the old object's members, and one of them may
    // have held a length.
    locationLengthHolders.removeIf(
        place -> written.isPrefixOf(place) && !written.sameLocation(place));
    locationLengthValues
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
      TacInstruction ins, io.github.maijunsec.plumb.tac.ir.TacFunction fn, AnalysisContext ctx) {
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
  public FunctionSummary summarizeFunction(
      AnalysisContext ctx, io.github.maijunsec.plumb.tac.ir.TacFunction fn) {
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
    // The value that went into the place may ITSELF be a length: `n = data.length` puts one
    // there, and the read of the place takes it out again.
    if (!(value instanceof TacOperand.TacVar v) || !lengthHolders.contains(v)) {
      locationLengthHolders.remove(key);
      locationLengthValues.remove(key);
      return;
    }
    locationLengthHolders.add(key);
    Long number = lengthValues.get(v);
    if (number == null) {
      locationLengthValues.remove(key);
      return;
    }
    // Two lengths of two numbers leave the place without a NUMBER -- and it is still a place
    // that holds a length.
    Long knownNumber = locationLengthValues.get(key);
    if (knownNumber != null && !knownNumber.equals(number)) {
      locationLengthValues.remove(key);
    } else {
      locationLengthValues.put(key, number);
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
    // The place may hold a LENGTH: `n = data.length` puts one there, and the read of the
    // place takes it out again.
    if (key == null || !locationLengthHolders.contains(key)) {
      lengthHolders.remove(dest);
      lengthValues.remove(dest);
      return;
    }
    lengthHolders.add(dest);
    Long number = locationLengthValues.get(key);
    if (number == null) {
      lengthValues.remove(dest);
    } else {
      lengthValues.put(dest, number);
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
    locationLengthHolders.removeIf(place -> place.root().equals(receiverName));
    locationLengthValues.keySet().removeIf(place -> place.root().equals(receiverName));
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
      // The index IS a length: `int n = data.length; ... b[n]` -- the number is known, and it
      // is the length of the array it was read from.
      Long lengthValue = lengthValues.get(v);
      if (lengthValue != null) {
        return lengthValue;
      }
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
      long hi = r.hi;
      // The counter of a loop is incremented AFTER the access that uses it, and the engine walks
      // every block once, so the values the counter was assigned do not say how far it counted --
      // they say it started at zero. The loop's condition says the rest, and it holds in the body:
      // `for (int i = 0; i < items.length; i++)` keeps the counter below the length there.
      //
      // The two ends are joined by taking the LARGER of them. Both are upper bounds on the value
      // the index holds here, so the larger is the one that cannot be too small; the smaller
      // would trust a bound the program never reached.
      Long loopBound = loopUpperBoundOn(v);
      if (loopBound != null && loopBound > hi) {
        hi = loopBound;
      }
      return hi;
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
