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
 * Where a value sits in the text it is built from: the quoted literal the tainted part is inside,
 * and the quote characters that are inert in it.
 *
 * <p><b>Why the answer is reconstructed at the sink.</b> The context is a property of the POSITION
 * of the tainted part inside the concatenated text, and the position is only visible in the
 * concatenation itself: {@code "SELECT ... WHERE id = '" + value + "'"} puts the value between two
 * literals, and the quote the first literal opens is what confines it. A fact carried along the
 * data flow would have to remember the quote state at every step, and the state before the tainted
 * part is spread over the literals that precede it -- which are not on the tainted part's own path.
 * So the chain is walked back from the sink instead, and the text is read off it.
 *
 * <p><b>What the walk reads.</b> The chain of concatenations is followed through {@code BINOP} and
 * through {@code MOVE} (a copy), and a call is where the walk stops: the result of a call is a new
 * string, and the value the call was given is not part of the text any more. Each piece of the text
 * is therefore either literal text or a HOLE -- a place where a value the program computed was put
 * into the string.
 *
 * <p><b>Why the value has to have exactly ONE hole.</b> The value at the sink is tainted, and the
 * literal text is the program's own, so the taint is in a hole. With one hole, that hole is where
 * the taint is. With more than one, the engine cannot tell which of them carries the taint, and a
 * context read off the wrong one would claim a confinement that does not exist -- so it claims
 * none.
 *
 * <p><b>Why a value written more than once is not followed.</b> The analysis is path-insensitive,
 * so a variable assigned on two branches has two possible texts and the engine cannot say which one
 * the value at the sink carries. Following it would read a context off one branch and apply it to
 * the other.
 *
 * <p><b>The dialect this model describes.</b> The escape read here is the one the SQL standard
 * defines: a quote inside a literal is written twice, and the doubled quote is an escaped quote. A
 * dialect whose escape character is the backslash does not work that way -- a backslash before the
 * doubled quote escapes the first of the two and lets the second close the literal -- and this
 * model does not describe that dialect. The engine reads the doubling as the program wrote it,
 * which is the escape the program believes its dialect uses.
 *
 * <p>Per-function state, like the other trackers: the chain is the function's own, and it is
 * cleared at every function boundary.
 */
public final class LiteralContextTracker {

  /** How many levels of the chain the walk may follow before it gives up. */
  private static final int MAX_DEPTH = 64;

  /** The variable name to the index of the instruction that produced it. */
  private final Map<String, Integer> producerIndex = new HashMap<>();

  /** The variable name to the instruction that produced it. */
  private final Map<String, TacInstruction> producerInstruction = new HashMap<>();

  /** The variables that more than one instruction produced. */
  private final Set<String> ambiguous = new HashSet<>();

  /** Clears the state: the chain is per function. */
  public void clear() {
    producerIndex.clear();
    producerInstruction.clear();
    ambiguous.clear();
  }

  /**
   * Records the instruction that produced its destination.
   *
   * <p>The index is what tells a second write from the same instruction being seen again: the
   * analysis may walk a function's instructions more than once, and a variable written once is
   * written once however many times the walk passes over it. When the index is not known -- a
   * caller that drives a checker without publishing the position -- the instruction itself is the
   * identity instead.
   *
   * @param ins the instruction
   * @param index the instruction's index within the function, or -1 when it is unknown
   */
  public void observe(TacInstruction ins, int index) {
    if (ins == null || ins.dest == null || !(ins.dest instanceof TacOperand.TacVar dv)) return;
    String name = dv.name();
    Integer known = producerIndex.get(name);
    if (known == null) {
      producerIndex.put(name, index);
      producerInstruction.put(name, ins);
      return;
    }
    if (index >= 0 && known.intValue() >= 0) {
      if (known.intValue() != index) ambiguous.add(name);
      return;
    }
    if (producerInstruction.get(name) != ins) ambiguous.add(name);
  }

  /**
   * Whether the value is a PIECE of a text the program built.
   *
   * <p><b>Why the question is asked.</b> A value that reaches a sink as a piece of a larger text --
   * {@code os.system('echo ' + value)} -- can only add to the text the program wrote. A value that
   * IS the whole text is a different thing: it says what the text is. The question decides which of
   * the two the engine is looking at, and a sink that asks it (the shell) keeps its finding when
   * the answer is no.
   *
   * <p><b>How the answer is read.</b> The chain of the value is walked, and the answer is yes when
   * the chain contains a piece of literal text: the value is then part of a text the program wrote.
   * A chain the engine cannot follow is not a yes: an unreadable chain is not evidence of anything.
   *
   * @param value the value
   * @return true when the value is a piece of a text the program built
   */
  public boolean isFragmentOfConstantText(TacOperand.TacVar value) {
    if (value == null) return false;
    Walk walk = new Walk();
    walk.collect(value, 0, new HashSet<>());
    return walk.usable && walk.sawText;
  }

  /**
   * The context of the tainted part of the given value.
   *
   * @param value the value
   * @return the context, or {@link LiteralContext#OUTSIDE} when the engine cannot place the tainted
   *     part
   */
  public LiteralContext contextOf(TacOperand.TacVar value) {
    if (value == null) return LiteralContext.OUTSIDE;
    Walk walk = new Walk();
    walk.collect(value, 0, new HashSet<>());
    if (!walk.usable || walk.holes != 1) return LiteralContext.OUTSIDE;
    return new LiteralContext(walk.holeQuote, walk.holeEscaped);
  }

  /**
   * The walk over the chain.
   *
   * <p>The state is the quote the text is inside as the walk reads it; the holes are counted, and
   * the first one keeps the quote it was found in.
   */
  private final class Walk {

    /** The quote the text is inside right now; null when it is inside none. */
    private Character quote;

    /** How many holes the chain has. */
    private int holes;

    /** The quote the first hole was found in. */
    private Character holeQuote;

    /** The quote characters that are inert in the first hole. */
    private Set<Character> holeEscaped = Set.of();

    /** False when the chain is not understood, and no context may be claimed. */
    private boolean usable = true;

    /** True when the chain contains a piece of literal text the program wrote. */
    private boolean sawText;

    /**
     * Reads a piece of literal text.
     *
     * <p>A quote character opens a literal when no literal is open, and closes it when the same
     * quote is open. A doubled quote inside a literal closes it and opens it again, so the text
     * after it is still inside a literal -- which is the right answer for the SQL standard's
     * escaped quote.
     *
     * @param text the literal text
     */
    private void scanLiteral(String text) {
      for (int i = 0; i < text.length(); i++) {
        char c = text.charAt(i);
        if (c != '\'' && c != '"') continue;
        if (quote == null) quote = c;
        else if (quote == c) quote = null;
      }
    }

    /**
     * Records a hole: a place where a value the program computed went into the text.
     *
     * @param at the quote the text is inside at that place
     * @param escaped the quote characters that are inert in the value
     */
    private void addHole(Character at, Set<Character> escaped) {
      holes++;
      if (holes == 1) {
        holeQuote = at;
        holeEscaped = escaped;
      }
    }

    /**
     * Follows one operand of the chain.
     *
     * @param op the operand
     * @param depth how many levels of the chain have been followed
     * @param seen the variables already on this path
     */
    private void collect(TacOperand op, int depth, Set<String> seen) {
      if (depth > MAX_DEPTH) {
        usable = false;
        return;
      }
      if (op == null) {
        usable = false;
        return;
      }
      if (op instanceof TacOperand.Const k) {
        if (k.kind() == TacOperand.Const.Kind.STRING) {
          Object raw = k.value();
          if (raw instanceof String text) {
            if (!text.isEmpty()) sawText = true;
            scanLiteral(text);
          }
        }
        return;
      }
      if (!(op instanceof TacOperand.TacVar v)) {
        usable = false;
        return;
      }
      String name = v.name();
      if (!seen.add(name)) {
        // The chain came back to a variable it had already followed.
        usable = false;
        return;
      }
      if (ambiguous.contains(name)) {
        // Two instructions wrote it, so the text it holds is not known.
        usable = false;
        return;
      }
      TacInstruction producer = producerInstruction.get(name);
      if (producer == null) {
        // Nothing is known about where this value came from: it is a hole.
        addHole(quote, Set.of());
        return;
      }
      switch (producer.kind) {
        case BINOP -> {
          collect(producer.lhs1, depth + 1, seen);
          collect(producer.lhs2, depth + 1, seen);
        }
        case MOVE -> collect(producer.lhs1, depth + 1, seen);
        case CALL, UNINTERPRETED -> addHole(quote, escapedQuotesOf(producer));
        default -> addHole(quote, Set.of());
      }
    }
  }

  /**
   * The quote characters that are inert in the value a call produced.
   *
   * <p>The shape is a replacement of one character by that character twice: {@code
   * str(data).replace('"', '""')}. The result carries the quote only in doubled pairs, so the quote
   * cannot close the literal it is in.
   *
   * @param call the call that produced the value
   * @return the quote characters that are inert in the result
   */
  private static Set<Character> escapedQuotesOf(TacInstruction call) {
    String sig = call.calleeSig;
    if (sig == null) return Set.of();
    CalleeKeyParts parts = CalleeKeyNormalizer.splitCalleeKey(sig);
    if (parts == null) return Set.of();
    if (!"replace".equals(parts.method())) return Set.of();
    List<TacOperand> args = call.args;
    if (args == null || args.size() < 3) return Set.of();
    String from = stringValue(args.get(1));
    String to = stringValue(args.get(2));
    if (from == null || to == null) return Set.of();
    if (from.length() != 1) return Set.of();
    if (!to.equals(from + from)) return Set.of();
    return Set.of(from.charAt(0));
  }

  /**
   * The text of a string constant, or null when the operand is not one.
   *
   * @param op the operand
   * @return the text, or null
   */
  private static String stringValue(TacOperand op) {
    if (!(op instanceof TacOperand.Const k)) return null;
    if (k.kind() != TacOperand.Const.Kind.STRING) return null;
    Object raw = k.value();
    return raw instanceof String s ? s : null;
  }
}
