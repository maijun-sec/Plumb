package io.github.maijunsec.plumb.dfa.taint;

/*
 * Copyright 2026 Plumb contributors.
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */

import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Per-function: which values were written into which container, and under which key.
 *
 * <p><b>Why this is needed.</b> A copy -- {@code Object.assign(target, source)} -- puts the
 * SOURCE's contents INTO the target, so what crosses into the target is not the source variable but
 * the VALUES that were written into it. The engine already tracks those writes per element, but
 * that record keeps only a label and a path: the BOUND a program established about a value -- the
 * characters a guard allowed -- is not part of it. So a value that was checked and then copied into
 * a trusted store reads as an unbounded one, and the check that the program actually performed is
 * lost exactly where it matters.
 *
 * <p>This tracker keeps the VALUE itself, so the bound the value carries can still be read at the
 * copy.
 *
 * <p><b>Why the last write wins.</b> A key written twice holds the value of the second write; that
 * is what the container holds when it is copied. A key the analysis cannot resolve may have landed
 * on any entry, so those writes are kept apart from each other rather than collapsed.
 *
 * <p><b>Why it is per-function.</b> The writes are the function's own, so this is cleared at every
 * function boundary like the other trackers. A copy of a container built in another function falls
 * back to what the engine knows about the container itself.
 */
public final class ContainerMemberTracker {

  /** A value written into a container under a key. */
  public record Member(String key, TacOperand.TacVar value) {}

  /** The key of a write the analysis cannot resolve: it may have landed on any entry. */
  private static final String UNRESOLVED_KEY = "?";

  private final Map<String, Map<String, Member>> membersByContainer = new LinkedHashMap<>();

  /** The variable a name was given a value from: a copy makes two names one value. */
  private final Map<String, String> aliasOf = new LinkedHashMap<>();

  /**
   * Record a write into a container, and the copies that name the same value.
   *
   * @param ins the instruction being seen
   */
  public void observe(TacInstruction ins) {
    if (ins == null) return;
    // A name that is given a FRESH value is no longer the name it was, so any copy it was
    // standing for is forgotten with it.
    if (ins.dest instanceof TacOperand.TacVar written && ins.kind != TacInstruction.Kind.MOVE) {
      aliasOf.remove(written.name());
    }
    if (ins.kind == TacInstruction.Kind.MOVE) {
      if (ins.dest instanceof TacOperand.TacVar moved) {
        if (ins.lhs1 instanceof TacOperand.TacVar source) {
          aliasOf.put(moved.name(), source.name());
        } else {
          aliasOf.remove(moved.name());
        }
      }
      return;
    }
    boolean store = ins.kind == TacInstruction.Kind.ARRAYSTORE;
    boolean fieldStore = ins.kind == TacInstruction.Kind.FIELDSTORE;
    if (!store && !fieldStore) return;
    if (!(ins.lhs1 instanceof TacOperand.TacVar container)) return;
    if (!(ins.dest instanceof TacOperand.TacVar value)) return;
    String key = fieldStore ? keyOfField(ins) : keyOf(ins.lhs2);
    Map<String, Member> members =
        membersByContainer.computeIfAbsent(container.name(), k -> new LinkedHashMap<>());
    if (UNRESOLVED_KEY.equals(key)) {
      // A write whose key the analysis cannot resolve may have landed on any entry, so it is
      // kept apart from the resolved ones: collapsing them would make a later resolved write
      // hide it, or the other way round.
      members.put(UNRESOLVED_KEY + "#" + members.size(), new Member(UNRESOLVED_KEY, value));
      return;
    }
    members.put(key, new Member(key, value));
  }

  /**
   * The values a container holds, one per key, in the order they were written.
   *
   * <p>A container that is reached through a copy -- {@code const payload = {...}} -- is asked
   * about through the name the copy made, so the chain of copies is followed until the container
   * that was actually written into is found.
   *
   * @param container the container
   * @return the members it holds; empty when nothing was written into it
   */
  public List<Member> membersOf(TacOperand.TacVar container) {
    if (container == null) return List.of();
    Set<String> seen = new LinkedHashSet<>();
    String name = container.name();
    while (seen.add(name)) {
      Map<String, Member> members = membersByContainer.get(name);
      if (members != null && !members.isEmpty()) return new ArrayList<>(members.values());
      String next = aliasOf.get(name);
      if (next == null) return List.of();
      name = next;
    }
    return List.of();
  }

  /** Forget every write: the next function starts from nothing. */
  public void clear() {
    membersByContainer.clear();
    aliasOf.clear();
  }

  /** The key of a subscript write, when the analysis can resolve it. */
  private static String keyOf(TacOperand operand) {
    if (operand instanceof TacOperand.Const c) {
      if (c.kind() == TacOperand.Const.Kind.STRING) {
        Object raw = c.value();
        if (raw instanceof String s) return s;
      }
      if (c.kind() == TacOperand.Const.Kind.INT || c.kind() == TacOperand.Const.Kind.DOUBLE) {
        return String.valueOf(c.value());
      }
    }
    return UNRESOLVED_KEY;
  }

  /** The key of a field write: the field's name. */
  private static String keyOfField(TacInstruction ins) {
    String name = ins.fieldName;
    if (name == null || name.isEmpty()) return UNRESOLVED_KEY;
    return name;
  }
}
