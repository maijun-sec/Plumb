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

import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/**
 * The dotted path a value sits at: {@code request.session}, {@code ctx.session}, {@code session}.
 *
 * <p><b>Why a path is needed at all.</b> A sink is recognised by the symbol it calls, and a CALL
 * carries its receiver's name in the callee signature. A WRITE does not: {@code
 * request.session["x"] = value} is a store into a container, and the only thing that says "this is
 * the session" is the path of the container the value is stored into. Without the path, a store
 * into a session cannot be told apart from a store into a list, and the family that watches for
 * untrusted data crossing into a trusted store never sees it.
 *
 * <p><b>Why the path is rebuilt rather than carried.</b> The path is a property of the CHAIN of
 * loads that produced the container, and that chain is spread over instructions the value itself
 * was never part of. So the chain is walked back from the container, the same way the literal
 * context is rebuilt at a sink: the front end lowered {@code request.session} into a load of the
 * key "session" from the variable {@code request}, and the path is those pieces put back together.
 *
 * <p><b>Why a path that cannot be rebuilt is the variable's own name.</b> A value the engine cannot
 * place is not a path, and a path that is not a path would match a catalogue entry by accident. So
 * an unreadable chain yields the name the variable has, and the catalogue is free to name that name
 * -- {@code session} is a session however it was produced.
 *
 * <p>Per-function state, like the other trackers: the chain is the function's own, and it is
 * cleared at every function boundary.
 */
public final class StorePathTracker {

  /** How many levels of the chain the walk may follow before it gives up. */
  private static final int MAX_DEPTH = 32;

  /** The variable name to the instruction that produced it. */
  private final Map<String, TacInstruction> producer = new HashMap<>();

  /** Clears the state: the chain is per function. */
  public void clear() {
    producer.clear();
  }

  /**
   * Records the instruction that produced its destination.
   *
   * @param ins the instruction
   */
  public void observe(TacInstruction ins) {
    if (ins == null || ins.dest == null || !(ins.dest instanceof TacOperand.TacVar dv)) return;
    producer.put(dv.name(), ins);
  }

  /**
   * The dotted path of the given value.
   *
   * @param value the value
   * @return the path, or null when the value is not a variable
   */
  public String pathOf(TacOperand.TacVar value) {
    if (value == null) return null;
    return pathOf(value, 0, new HashSet<>());
  }

  /**
   * The walk over the chain of loads.
   *
   * @param value the value
   * @param depth how many levels have been followed
   * @param seen the variables already on this path
   * @return the path
   */
  private String pathOf(TacOperand.TacVar value, int depth, Set<String> seen) {
    String name = value.name();
    if (name == null || name.isEmpty()) return null;
    if (!seen.add(name)) {
      // The chain came back to a variable it had already followed.
      return name;
    }
    if (depth > MAX_DEPTH) return name;
    TacInstruction p = producer.get(name);
    if (p == null) {
      // Nothing produced it: the name is all the engine knows.
      return name;
    }
    switch (p.kind) {
      case ARRAYLOAD -> {
        String key = stringKey(p.lhs2);
        if (key == null) return name;
        String base = basePath(p.lhs1, depth + 1, seen);
        return base == null ? name : base + "." + key;
      }
      case FIELDLOAD -> {
        if (p.fieldName == null || p.fieldName.isEmpty()) return name;
        String base = basePath(p.lhs1, depth + 1, seen);
        return base == null ? name : base + "." + p.fieldName;
      }
      case MOVE -> {
        // A copy is the same value under another name, so it keeps the path.
        String base = basePath(p.lhs1, depth + 1, seen);
        return base == null ? name : base;
      }
      default -> {
        return name;
      }
    }
  }

  /**
   * The path of the base of a load.
   *
   * @param op the base operand
   * @param depth how many levels have been followed
   * @param seen the variables already on this path
   * @return the path, or null when the base is not a variable
   */
  private String basePath(TacOperand op, int depth, Set<String> seen) {
    if (!(op instanceof TacOperand.TacVar v)) return null;
    return pathOf(v, depth, seen);
  }

  /**
   * The text of a string constant, or null when the operand is not one.
   *
   * @param op the operand
   * @return the text, or null
   */
  private static String stringKey(TacOperand op) {
    if (!(op instanceof TacOperand.Const k)) return null;
    if (k.kind() != TacOperand.Const.Kind.STRING) return null;
    Object raw = k.value();
    return raw instanceof String s && !s.isEmpty() ? s : null;
  }
}
