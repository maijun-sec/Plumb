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
import org.plumb.tac.ir.TacOperand;
import org.plumb.tac.ir.TacType;
import org.plumb.tac.ir.UnaryOperator;

/**
 * The allowlist guard: a regular-expression check that rejects a value the program does not want.
 *
 * <h2>What it recognises</h2>
 *
 * <p>The idiom is everywhere in PHP, and it is the defence the corpus's safe variants use:
 *
 * <pre>
 *   if (!preg_match('#^[a-zA-Z0-9 _.\#~\-]+$#', $data)) {
 *       return response()-&gt;json(['error' =&gt; 'invalid'], 400);
 *   }
 *   $content = file_get_contents('/var/app/data/' . $data);
 * </pre>
 *
 * <p>The guard is a VALUE's property, not a call's: the engine has no way to know that a pattern
 * admits only these characters, because no callee signature says so. So the tracker reads the
 * pattern, turns it into the set of characters it admits, and hands that set to the checker as a
 * {@link CharsetRestriction}.
 *
 * <h2>Why the guard has to REJECT and EXIT</h2>
 *
 * <p>A check that does not stop the program proves nothing about the code after it: the value that
 * reaches the sink may be the one the check rejected. What makes the idiom work is that the
 * rejecting branch RETURNS, so the only path that reaches the sink is the one on which the check
 * passed.
 *
 * <p>That is the condition this tracker requires, and it is checked structurally: the branch's
 * rejecting edge must lead to a block with no successors, which is what a block that returns or
 * throws looks like in the control-flow graph. A guard whose rejecting edge falls through proves
 * nothing and is ignored.
 *
 * <h2>Which edge is the rejecting one</h2>
 *
 * <p>The condition may be the match itself or its negation, and the answer is read off the shape:
 *
 * <pre>
 *   if (!preg_match(P, $s)) { return; }   // the TRUE edge rejects
 *   if (preg_match(P, $s)) { use($s); }   // the FALSE edge rejects
 * </pre>
 *
 * <p>What matters is not which edge rejects but WHICH EDGE CONTINUES. The bound holds on the path
 * that reaches the sink, so the tracker asks the other question: of the two edges, which one does
 * not exit the function, and what does the condition say there?
 *
 * <ul>
 *   <li>the continuing edge makes the condition FALSE, and the condition is a negation of the match
 *       -- then the match held, and the subject satisfies the pattern;
 *   <li>the continuing edge makes the condition TRUE, and the condition is the match itself -- then
 *       the match held too.
 * </ul>
 *
 * <p>Everything else is ignored. In particular a condition that mixes a negated match with
 * something else proves nothing about the match: the branch may have been taken for the other
 * reason.
 *
 * <h2>Conjunctions</h2>
 *
 * <p>{@code if (!preg_match(P1, $a) &amp;&amp; !preg_match(P2, $b)) { return; }} constrains both
 * values: the continuing path needs the condition to be false, and a conjunction of negations is
 * false only when both matches held. A disjunction of negations says the same thing, by De Morgan.
 * A conjunction of POSITIVE matches is the opposite -- it continues when neither matched -- and is
 * ignored.
 *
 * <h2>Why the tracker builds the graph itself</h2>
 *
 * <p>The tracker needs the function's control-flow graph to tell a branch's rejecting edge from its
 * continuing one. The engine publishes one through the analysis context -- and the context is
 * shared by the workers of a parallel scan, so what a checker reads there is whatever another
 * thread wrote last. A proof that depends on that is a proof that appears and disappears with the
 * schedule. So the tracker builds the graph itself, once per function that has a guard in it, and
 * reads the edges from that.
 */
public final class RegexGuardTracker {

  /**
   * The proof a guard establishes: the value the bound is about, and the bound.
   *
   * @param variable the value whose characters the bound is about
   * @param restriction the bound
   * @param rejectBlock the block the REJECTING edge leads to
   */
  public record GuardProof(
      TacOperand.TacVar variable, CharsetRestriction restriction, int rejectBlock) {}

  /**
   * One match result: which value was tested, what the pattern admits, and whether the expression
   * negates the result.
   *
   * @param subject the value the pattern was tested against
   * @param restriction the characters the pattern admits
   * @param negated whether the expression this result took part in negates it
   */
  private record Match(
      TacOperand.TacVar subject, CharsetRestriction restriction, boolean negated) {}

  /**
   * The boolean expression a temporary holds, as far as the match results in it go.
   *
   * @param matches the match results the expression is built from
   * @param allNegated whether every one of them is negated
   */
  private record MatchExpr(List<Match> matches, boolean allNegated) {}

  /** The match results, keyed by the temporary that holds them. */
  private final Map<String, Match> matchByResult = new LinkedHashMap<>();

  /** The boolean expressions, keyed by the temporary that holds them. */
  private final Map<String, MatchExpr> exprByTemp = new LinkedHashMap<>();

  /** The value a string cast was taken of, keyed by the temporary the cast produced. */
  private final Map<String, TacOperand.TacVar> castSource = new LinkedHashMap<>();

  /**
   * The blocks a guard's REJECTING edge leads to.
   *
   * <p>The bound holds on the path that CONTINUES, and not on the path the guard rejected -- which
   * is the very path where the value is still whatever the client sent. A sink in the rejecting
   * block is therefore the one place the bound must not be applied, and the block is recorded so
   * that the sink check can tell.
   *
   * <p>Only the block that ends the function is recorded: the proof is established only when the
   * rejecting edge leaves the function, and a block that leaves the function has no successors, so
   * nothing else is on that path.
   */
  private final Set<Integer> rejectBlocks = new LinkedHashSet<>();

  /** The function the graph below was built for. */
  private TacFunction graphFunction;

  /** The successors of every block, keyed by block id. */
  private Map<Integer, List<Integer>> successors;

  /** The block each label starts, keyed by the label. */
  private Map<String, Integer> labelToBlock;

  /** The signature of the function being analysed; for the log. */
  private String signature;

  /**
   * Reset for a new function. The tracker is per-function, like the guard tracker beside it.
   *
   * @param signature the function's signature
   */
  public void reset(String signature) {
    this.signature = signature;
    this.matchByResult.clear();
    this.exprByTemp.clear();
    this.castSource.clear();
    this.rejectBlocks.clear();
    this.graphFunction = null;
    this.successors = null;
    this.labelToBlock = null;
  }

  /**
   * Whether a block is one a guard's rejecting edge leads to.
   *
   * @param blockId the block
   * @return true when the block is a rejecting block
   */
  public boolean isRejectBlock(int blockId) {
    return blockId >= 0 && rejectBlocks.contains(blockId);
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
    switch (ins.kind) {
      case UNINTERPRETED -> observeCall(ins, fn);
      case UNARYOP -> observeUnary(ins);
      case BINOP -> observeBinary(ins);
      case BRANCH -> {
        return observeBranch(ins, fn);
      }
      default -> {
        // nothing to read here
      }
    }
    return List.of();
  }

  /**
   * Read a {@code preg_match} call: the pattern it tests against, and the value it tests.
   *
   * <p>Only a call whose pattern is a LITERAL says anything: a pattern built at runtime cannot be
   * read, and the characters it would admit are unknown.
   */
  private void observeCall(TacInstruction ins, TacFunction fn) {
    if (ins.calleeSig == null || !ins.calleeSig.endsWith("/2")) return;
    String name = ins.calleeSig.substring(0, ins.calleeSig.lastIndexOf('/'));
    // The qualified name is cut at the last separator, and PHP's separator is a backslash as well
    // as a dot: the call arrives as "\preg_match/2".
    int separator = Math.max(name.lastIndexOf('.'), name.lastIndexOf('\\'));
    if (separator >= 0) name = name.substring(separator + 1);
    if (!"preg_match".equals(name)) return;
    if (ins.args == null || ins.args.size() < 3) return;
    // The TAC keeps a slot at args[0] for the receiver -- a static call puts the type there -- so
    // the pattern is the FIRST user argument and the value the second.
    if (!(ins.args.get(1) instanceof TacOperand.Const patternConst)) return;
    if (patternConst.kind() != TacOperand.Const.Kind.STRING) return;
    if (!(patternConst.value() instanceof String pattern)) return;
    if (!(ins.args.get(2) instanceof TacOperand.TacVar subject)) return;
    if (!(ins.dest instanceof TacOperand.TacVar result)) return;
    CharsetRestriction restriction = restrictionOf(pattern);
    if (restriction == null) return;
    // The graph is built only for a function that HAS a guard in it, which is a small minority.
    ensureGraph(fn);
    matchByResult.put(result.name(), new Match(subject, restriction, false));
  }

  /**
   * Read a negation of a match result, and a string cast.
   *
   * <p>The negation is what the branch condition is usually built from, and the cast is what says
   * which value the pattern was really about: {@code preg_match(P, (string) $s)} constrains the
   * string form of {@code $s}, which is the same value the sink will see.
   */
  private void observeUnary(TacInstruction ins) {
    if (!(ins.dest instanceof TacOperand.TacVar dest)) return;
    if (ins.unop == UnaryOperator.NOT && ins.lhs1 instanceof TacOperand.TacVar from) {
      Match match = matchByResult.get(from.name());
      if (match != null) {
        exprByTemp.put(
            dest.name(),
            new MatchExpr(List.of(new Match(match.subject(), match.restriction(), true)), true));
      }
      return;
    }
    if (ins.unop == UnaryOperator.CAST
        && ins.lhs1 instanceof TacOperand.TacVar source
        && isCastToString(ins)) {
      castSource.put(dest.name(), source);
    }
  }

  /**
   * Read a conjunction or a disjunction of the expressions already known.
   *
   * <p>Only the boolean operators are read: an arithmetic combine says nothing about which match
   * results hold.
   */
  private void observeBinary(TacInstruction ins) {
    if (ins.binop != BinaryOperator.LAND && ins.binop != BinaryOperator.LOR) return;
    if (!(ins.dest instanceof TacOperand.TacVar dest)) return;
    if (!(ins.lhs1 instanceof TacOperand.TacVar left)) return;
    if (!(ins.lhs2 instanceof TacOperand.TacVar right)) return;
    MatchExpr leftExpr = exprFor(left.name());
    MatchExpr rightExpr = exprFor(right.name());
    if (leftExpr == null || rightExpr == null) return;
    List<Match> matches = new ArrayList<>(leftExpr.matches());
    matches.addAll(rightExpr.matches());
    exprByTemp.put(
        dest.name(), new MatchExpr(matches, leftExpr.allNegated() && rightExpr.allNegated()));
  }

  /**
   * The proofs a branch establishes, if it establishes any.
   *
   * <p>The proof needs three things to line up: an expression built from match results, a pair of
   * edges of which exactly one leaves the function, and a condition value on the continuing edge
   * that implies the match held.
   */
  private List<GuardProof> observeBranch(TacInstruction ins, TacFunction fn) {
    if (!(ins.lhs1 instanceof TacOperand.TacVar condition)) return List.of();
    MatchExpr expr = exprFor(condition.name());
    if (expr == null || expr.matches().isEmpty()) return List.of();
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
    List<Match> constrained;
    if (conditionHoldsOnContinuingPath) {
      // The condition is TRUE on the continuing path. Only a POSITIVE match says the pattern held;
      // a negated one says the opposite.
      if (expr.matches().size() != 1 || expr.matches().get(0).negated()) return List.of();
      constrained = expr.matches();
    } else {
      // The condition is FALSE on the continuing path. Only negations of matches say the pattern
      // held, and they say it for every one of them.
      if (!expr.allNegated()) return List.of();
      constrained = expr.matches();
    }
    // The other edge is the rejecting one, and its block is where the value is still whatever the
    // client sent.
    int rejectBlock = conditionHoldsOnContinuingPath ? falseBlock : trueBlock;
    rejectBlocks.add(rejectBlock);
    List<GuardProof> proofs = new ArrayList<>();
    Set<String> seen = new LinkedHashSet<>();
    for (Match match : constrained) {
      TacOperand.TacVar subject = underlying(match.subject());
      if (subject == null || !seen.add(subject.name())) continue;
      proofs.add(new GuardProof(subject, match.restriction(), rejectBlock));
    }
    return proofs;
  }

  /**
   * The expression a temporary holds, if it is built from match results.
   *
   * @param name the temporary's name
   * @return the expression, or null when the temporary says nothing about a match
   */
  private MatchExpr exprFor(String name) {
    MatchExpr expr = exprByTemp.get(name);
    if (expr != null) return expr;
    Match match = matchByResult.get(name);
    if (match == null) return null;
    return new MatchExpr(List.of(match), false);
  }

  /**
   * The value a bound about a cast temp is really about.
   *
   * <p>{@code preg_match(P, (string) $s)} constrains the string form of {@code $s}, and the string
   * form is what the sink receives. The bound therefore belongs to {@code $s}. A cast to a NUMBER
   * is not followed: the text of a number is not the value's own text.
   *
   * @param subject the value the pattern was tested against
   * @return the value the bound is about
   */
  private TacOperand.TacVar underlying(TacOperand.TacVar subject) {
    if (subject == null) return null;
    TacOperand.TacVar source = castSource.get(subject.name());
    return source == null ? subject : source;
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
    List<Integer> next = successors.get(blockId);
    return next == null || next.isEmpty();
  }

  /**
   * Whether an instruction casts its operand to a string.
   *
   * @param ins the instruction
   * @return true when the instruction casts to a string
   */
  private static boolean isCastToString(TacInstruction ins) {
    if (ins == null || ins.unop != UnaryOperator.CAST) return false;
    TacType castType = ins.castType;
    return castType != null && castType.kind() == TacType.Kind.STRING;
  }

  /**
   * The characters a pattern admits, or null when the pattern says nothing the engine can use.
   *
   * <p>Only three shapes are read, and each of them bounds the characters completely:
   *
   * <ul>
   *   <li>{@code ^<class>$} -- an anchored character class;
   *   <li>{@code ^(<literal>|<literal>|...)$} -- an anchored alternation of plain literals;
   *   <li>{@code ^<literal>$} -- an anchored plain literal.
   * </ul>
   *
   * <p>Everything else is ignored: a pattern that is not anchored, a negated class, a pattern with
   * a metacharacter the engine does not model -- none of them admits a set of characters the engine
   * can name.
   *
   * @param pattern the pattern
   * @return the bound, or null
   */
  static CharsetRestriction restrictionOf(String pattern) {
    String body = bodyOf(pattern);
    if (body == null) return null;
    if (!body.startsWith("^") || !body.endsWith("$") || body.length() < 2) return null;
    String inner = body.substring(1, body.length() - 1);
    // A quantifier after the whole expression changes how many characters there are, not which
    // ones, so it does not change the bound.
    if (inner.endsWith("+") || inner.endsWith("*") || inner.endsWith("?")) {
      inner = inner.substring(0, inner.length() - 1);
    }
    if (inner.startsWith("(") && inner.endsWith(")") && inner.length() > 1) {
      inner = inner.substring(1, inner.length() - 1);
    }
    Set<Character> allowed;
    if (inner.startsWith("[")) {
      allowed = characterClass(inner);
    } else if (inner.indexOf('|') >= 0) {
      allowed = alternation(inner);
    } else {
      allowed = plainLiteral(inner);
    }
    if (allowed == null || allowed.isEmpty()) return null;
    return CharsetRestriction.of(allowed, pattern);
  }

  /**
   * The body of a pattern: what is between its delimiters.
   *
   * @param pattern the pattern
   * @return the body, or null when the pattern has no readable delimiters
   */
  private static String bodyOf(String pattern) {
    if (pattern == null || pattern.length() < 2) return null;
    char open = pattern.charAt(0);
    if (Character.isLetterOrDigit(open) || open == '\\' || open == '_' || open == ' ') return null;
    char close =
        switch (open) {
          case '{' -> '}';
          case '(' -> ')';
          case '[' -> ']';
          case '<' -> '>';
          default -> open;
        };
    int end = pattern.lastIndexOf(close);
    if (end <= 0) return null;
    return pattern.substring(1, end);
  }

  /**
   * The characters a character class admits.
   *
   * @param inner the expression, which starts with the class
   * @return the characters, or null when the class is not one the engine can read
   */
  private static Set<Character> characterClass(String inner) {
    int end = inner.lastIndexOf(']');
    if (end <= 0) return null;
    String content = inner.substring(1, end);
    // A negated class admits everything the engine cannot name, so it bounds nothing.
    if (content.startsWith("^")) return null;
    Set<Character> allowed = new LinkedHashSet<>();
    int i = 0;
    while (i < content.length()) {
      char c = content.charAt(i);
      if (c == '\\') {
        if (i + 1 >= content.length()) return null;
        allowed.add(content.charAt(i + 1));
        i += 2;
        continue;
      }
      if (i + 2 < content.length() && content.charAt(i + 1) == '-') {
        char low = c;
        char high;
        int step;
        if (content.charAt(i + 2) == '\\' && i + 3 < content.length()) {
          high = content.charAt(i + 3);
          step = 4;
        } else {
          high = content.charAt(i + 2);
          step = 3;
        }
        if (low > high) return null;
        for (char k = low; k <= high; k++) {
          allowed.add(k);
          if (k == Character.MAX_VALUE) break;
        }
        i += step;
        continue;
      }
      allowed.add(c);
      i++;
    }
    return allowed;
  }

  /**
   * The characters an alternation of plain literals admits.
   *
   * @param inner the expression
   * @return the characters, or null when one of the alternatives is not a plain literal
   */
  private static Set<Character> alternation(String inner) {
    Set<Character> allowed = new LinkedHashSet<>();
    for (String part : inner.split("\\|", -1)) {
      Set<Character> chars = plainLiteral(part);
      if (chars == null) return null;
      allowed.addAll(chars);
    }
    return allowed;
  }

  /**
   * The characters a plain literal is made of.
   *
   * <p>A literal with a metacharacter in it is not a literal, and the engine does not evaluate the
   * pattern to find out what it means -- so it declines to bound the value.
   *
   * @param literal the candidate literal
   * @return the characters, or null when the text is not a plain literal
   */
  private static Set<Character> plainLiteral(String literal) {
    if (literal.isEmpty()) return null;
    Set<Character> allowed = new LinkedHashSet<>();
    for (int i = 0; i < literal.length(); i++) {
      char c = literal.charAt(i);
      boolean plain =
          (c >= 'a' && c <= 'z')
              || (c >= 'A' && c <= 'Z')
              || (c >= '0' && c <= '9')
              || c == '_'
              || c == '-'
              || c == '.'
              || c == '~'
              || c == '%'
              || c == '@'
              || c == ' ';
      if (!plain) return null;
      allowed.add(c);
    }
    return allowed;
  }
}
