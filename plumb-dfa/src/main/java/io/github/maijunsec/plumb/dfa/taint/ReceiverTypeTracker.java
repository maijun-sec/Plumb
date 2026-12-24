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

import io.github.maijunsec.plumb.tac.ir.CalleeKeyNormalizer;
import io.github.maijunsec.plumb.tac.ir.CalleeKeyParts;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Who a value belongs to, when the program says so.
 *
 * <p><b>Why this exists.</b> A script front end names the RECEIVER of a method call by the type it
 * could not resolve, and the placeholder it uses says so: {@code <unknown>.write/1}. The catalogue
 * is written against real owners -- {@code django.http.HttpResponse.write/1} -- so a call whose
 * receiver the front end could not type matches nothing, and the defect is not reported. That is
 * not a gap in the catalogue: the catalogue cannot help, because the information it needs was never
 * in the callee key.
 *
 * <p>The information IS in the program, though. A program that says {@code resp = HttpResponse()}
 * has said what {@code resp} is, and a program that says {@code resp.stream.write(...)} has said
 * that the thing it writes through is the stream OF a response. The front end cannot see that
 * across a module boundary, but the engine can: it sees the assignment and it sees the call.
 *
 * <p><b>What is known, and how.</b> A variable's owner is known when it was given by a CONSTRUCTOR
 * the engine knows: a call whose callee is one of the {@link #FACTORIES} below is a call of a named
 * class, so the value it produces is an instance of that class. An owner travels through a copy,
 * and it grows by a member: a value read out of {@code resp} is a member of {@code resp}'s owner,
 * so its owner is the member path.
 *
 * <p><b>Why the table is here and not in the catalogue.</b> A constructor table is a statement
 * about a LIBRARY, not about a defect, and it is read on every instruction of every function. The
 * catalogue is the file a reviewer reads to see what the engine reports, and a table of
 * constructors does not belong in it.
 *
 * <p><b>What this does not claim.</b> It claims an owner for the values the program built in front
 * of the engine. It does not claim that a value of that owner is tainted, and it does not claim
 * anything about a receiver whose type the program never states.
 *
 * <p>Per-function state, like the other trackers: the owner of a value is a fact about one
 * function's assignments, and it is cleared at every function boundary.
 */
public final class ReceiverTypeTracker {

  /**
   * The calls whose RESULT is an instance of a named class.
   *
   * <p>The key is the callee signature without its arity, and the value is the owner the result
   * has. An entry names a CONSTRUCTOR, so it is a statement about the library's own API: Django's
   * {@code HttpResponse} is a class, and calling it makes a response.
   */
  private static final Map<String, String> FACTORIES =
      Map.of(
          "django.http.HttpResponse", "django.http.HttpResponse",
          "django.http.JsonResponse", "django.http.JsonResponse",
          "flask.Response", "flask.Response");

  /** The variable name to the owner it belongs to. */
  private final Map<String, String> owners = new HashMap<>();

  /** The variable name to the index of the instruction that produced it. */
  private final Map<String, Integer> producerIndexes = new HashMap<>();

  /** The variables that more than one instruction produced. */
  private final Set<String> ambiguous = new HashSet<>();

  /** Clears the state: the owners are the function's own. */
  public void clear() {
    owners.clear();
    producerIndexes.clear();
    ambiguous.clear();
  }

  /**
   * Records what the instruction says about the value it produces.
   *
   * @param ins the instruction
   * @param index the instruction's index within the function, or -1 when it is unknown
   */
  public void observe(TacInstruction ins, int index) {
    if (ins == null || !(ins.dest instanceof TacOperand.TacVar dest)) return;
    String name = dest.name();
    Integer known = producerIndexes.get(name);
    if (known != null) {
      // A second write to the same name: the analysis is path-insensitive, so the owner the
      // value carries is one of several and none of them can be named.
      if (index >= 0 && known.intValue() >= 0 && known.intValue() != index) {
        ambiguous.add(name);
        owners.remove(name);
      }
      return;
    }
    producerIndexes.put(name, index);
    String owner = ownerFrom(ins);
    if (owner != null) owners.put(name, owner);
  }

  /**
   * The owner the instruction gives its result, when the instruction says so.
   *
   * @param ins the instruction
   * @return the owner, or null when the instruction does not name one
   */
  private String ownerFrom(TacInstruction ins) {
    switch (ins.kind) {
      case CALL, UNINTERPRETED -> {
        String sig = ins.calleeSig;
        if (sig == null) return null;
        CalleeKeyParts parts = CalleeKeyNormalizer.splitCalleeKey(sig);
        if (parts == null) return null;
        return FACTORIES.get(parts.qualified());
      }
      case MOVE -> {
        // A copy is the value it copies.
        if (ins.lhs1 instanceof TacOperand.TacVar src) {
          if (ambiguous.contains(src.name())) return null;
          return owners.get(src.name());
        }
        return null;
      }
      case ARRAYLOAD -> {
        // A MEMBER read is a value of the object it was read from: the stream of a response is a
        // member of the response, and that is what names the writer it is.
        if (ins.lhs1 instanceof TacOperand.TacVar base
            && ins.lhs2 instanceof TacOperand.Const key
            && key.kind() == TacOperand.Const.Kind.STRING
            && key.value() instanceof String member) {
          if (ambiguous.contains(base.name())) return null;
          String baseOwner = owners.get(base.name());
          if (baseOwner == null) return null;
          return baseOwner + "." + member;
        }
        return null;
      }
      default -> {
        return null;
      }
    }
  }

  /**
   * The owner of the value the given operand holds.
   *
   * @param receiver the receiver operand of a call
   * @return the owner path, or null when the program did not say
   */
  public String ownerOf(TacOperand receiver) {
    if (!(receiver instanceof TacOperand.TacVar v)) return null;
    String name = v.name();
    if (ambiguous.contains(name)) return null;
    return owners.get(name);
  }

  /**
   * The callee signature with the receiver's owner filled in, when the program said what the
   * receiver is.
   *
   * <p><b>Why only the unresolved form is rewritten.</b> A signature that already names its owner
   * is the front end's own answer and is left alone. The placeholder form is the one that says "the
   * owner could not be resolved", and the engine can resolve it from the program.
   *
   * @param calleeSig the callee signature
   * @param args the call's arguments, the receiver among them
   * @return the signature to match the catalogue against
   */
  public String refine(String calleeSig, List<TacOperand> args) {
    if (calleeSig == null || args == null || args.isEmpty()) return calleeSig;
    String placeholder = "<unknown>";
    if (!calleeSig.startsWith(placeholder + ".")) return calleeSig;
    String owner = ownerOf(args.get(0));
    if (owner == null) return calleeSig;
    return owner + calleeSig.substring(placeholder.length());
  }
}
