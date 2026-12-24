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

import io.github.maijunsec.plumb.tac.ir.BinaryOperator;
import io.github.maijunsec.plumb.tac.ir.CalleeKeyNormalizer;
import io.github.maijunsec.plumb.tac.ir.CalleeKeyParts;
import io.github.maijunsec.plumb.tac.ir.CalleeOwnerMethod;
import io.github.maijunsec.plumb.tac.ir.TacBasicBlock;
import io.github.maijunsec.plumb.tac.ir.TacCfg;
import io.github.maijunsec.plumb.tac.ir.TacCfgBuilder;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import io.github.maijunsec.plumb.tac.ir.TacType;
import io.github.maijunsec.plumb.tac.ir.UnaryOperator;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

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

  /** PHP's own matcher. */
  private static final String PHP_GUARD_METHOD = "preg_match";

  /**
   * Python's matchers.
   *
   * <p>They differ in where they look -- {@code re.match} at the start of the subject, {@code
   * re.search} anywhere in it, {@code re.fullmatch} at all of it -- but the engine only reads a
   * pattern anchored at BOTH ends, and for such a pattern the three say the same thing.
   */
  private static final Set<String> PYTHON_GUARD_METHODS = Set.of("fullmatch", "match", "search");

  /** The module Python's own regular expressions live in. */
  private static final String PYTHON_REGEX_MODULE = "re";

  /**
   * The owner the script languages give a regular expression's own test.
   *
   * <p>In JavaScript and TypeScript a regular expression literal is an object, and the idiom is
   * {@code /^[a-z]+$/.test(value)}: the pattern is the RECEIVER of the test and the value is its
   * argument. The owner is what says the receiver really is a regular expression -- a {@code test}
   * on anything else is not read, exactly as a {@code match} on anything but Python's {@code re}
   * module is not read.
   */
  private static final String SCRIPT_REGEX_OWNER = "RegExp";

  /** The method a regular expression tests a value with. */
  private static final String SCRIPT_GUARD_METHOD = "test";

  /**
   * Java's own matcher: {@code String.matches(regex)}.
   *
   * <p>Java spells it as an INSTANCE method, so the value it tests is the RECEIVER and the pattern
   * is its argument -- the opposite way round from the script languages, where the pattern is the
   * receiver and the value is the argument.
   */
  private static final String JAVA_GUARD_METHOD = "matches";

  /**
   * The type Java's {@code String.matches} belongs to.
   *
   * <p>Matched by SIMPLE NAME, because the IR keeps the short form when the symbol solver could not
   * resolve the receiver's type: {@code String.matches/1} and {@code java.lang.String.matches/1}
   * are the same call.
   */
  private static final String JAVA_STRING_OWNER = "String";

  /**
   * Java's STATIC matcher: {@code Pattern.matches(regex, input)}.
   *
   * <p>The arguments are the other way round from the instance form -- the pattern first, the value
   * second -- so it is read separately.
   */
  private static final String JAVA_PATTERN_OWNER = "Pattern";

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
  record Match(TacOperand.TacVar subject, CharsetRestriction restriction, boolean negated) {}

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
   * The value a string RENDERING was taken of, keyed by the temporary the rendering produced.
   *
   * <p>Python's {@code str(x)} is a rendering rather than a cast, and the guard idiom tests the
   * rendering -- {@code re.fullmatch("^(asc|desc)$", str(data))} -- so the bound the guard
   * establishes is about the text of {@code x}.
   */
  private final Map<String, TacOperand.TacVar> renderedSource = new LinkedHashMap<>();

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

  /**
   * The analysis of a function whose condition is a merge, kept because it is expensive.
   *
   * <p>It is built the first time a branch needs it and kept until the next function.
   */
  private GuardConditionAnalysis analysis;

  /** The function the analysis above was built for. */
  private TacFunction analysisFunction;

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
    this.renderedSource.clear();
    this.rejectBlocks.clear();
    this.graphFunction = null;
    this.successors = null;
    this.labelToBlock = null;
    this.analysis = null;
    this.analysisFunction = null;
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
      case UNINTERPRETED, CALL -> observeCall(ins, fn);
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
   * Read a guard call: the pattern it tests against, and the value it tests.
   *
   * <p>Only a call whose pattern is a LITERAL says anything: a pattern built at runtime cannot be
   * read, and the characters it would admit are unknown.
   *
   * <h2>Which calls are guards</h2>
   *
   * <p>PHP has one matcher and Python has three, and the three differ in where they look: {@code
   * re.match} looks at the start of the subject, {@code re.search} anywhere in it, and {@code
   * re.fullmatch} at all of it. The engine only reads a pattern that is anchored at BOTH ends, and
   * for such a pattern the three say the same thing -- so all three are guards.
   *
   * <p>Python's own module is what tells them apart from a method of the same name that has nothing
   * to do with regular expressions: the owner of {@code re.fullmatch} is {@code re}, and a {@code
   * match} on anything else is not read.
   *
   * <p>The script languages have one matcher too, and it is spelled the other way round: {@code
   * /^[a-z]+$/.test(value)} -- the pattern is the receiver of the test, and the value is its
   * argument. The owner of the call is {@code RegExp}, and that is what says the receiver really is
   * a regular expression rather than some other object with a {@code test} method.
   */
  private void observeCall(TacInstruction ins, TacFunction fn) {
    // A value rendered as text is remembered BEFORE the guard is read: the guard tests the
    // RENDERED value, and the bound it establishes belongs to the value that was rendered.
    recordStringRendering(ins);
    Match match = guardMatchOf(ins);
    if (match == null) return;
    // The graph is built only for a function that HAS a guard in it, which is a small minority.
    ensureGraph(fn);
    if (ins.dest instanceof TacOperand.TacVar result) {
      matchByResult.put(result.name(), match);
    }
  }

  /**
   * The match a guard call performs, or null when the call is not a guard.
   *
   * <p>This is the READING of a guard call, separated from the bookkeeping around it, because a
   * second reader needs it: {@link GuardConditionAnalysis} walks the whole function at once and has
   * to know about every guard in it, including the ones the tracker has not reached yet.
   *
   * <h2>Which calls are guards</h2>
   *
   * <p>PHP has one matcher and Python has three, and the three differ in where they look: {@code
   * re.match} looks at the start of the subject, {@code re.search} anywhere in it, and {@code
   * re.fullmatch} at all of it. The engine only reads a pattern that is anchored at BOTH ends, and
   * for such a pattern the three say the same thing -- so all three are guards.
   *
   * <p>Python's own module is what tells them apart from a method of the same name that has nothing
   * to do with regular expressions: the owner of {@code re.fullmatch} is {@code re}, and a {@code
   * match} on anything else is not read.
   *
   * <p>The script languages have one matcher too, and it is spelled the other way round: {@code
   * /^[a-z]+$/.test(value)} -- the pattern is the receiver of the test, and the value is its
   * argument. The owner of the call is {@code RegExp}, and that is what says the receiver really is
   * a regular expression rather than some other object with a {@code test} method.
   *
   * @param ins the instruction
   * @return the match, or null when the call is not a guard
   */
  static Match guardMatchOf(TacInstruction ins) {
    if (ins == null || ins.calleeSig == null) return null;
    int slash = ins.calleeSig.lastIndexOf('/');
    if (slash <= 0) return null;
    // The qualified name is cut at the last separator, and PHP's separator is a backslash as well
    // as a dot: the call arrives as "\preg_match/2". The shared reader does the cut, so the
    // question has one place to be answered.
    CalleeOwnerMethod split = CalleeKeyNormalizer.splitOwnerMethod(ins.calleeSig, ".", "\\");
    String owner = split.owner();
    String name = split.method();
    // The script languages put the pattern in the RECEIVER of the test, so the pattern is the
    // first argument and the value the second -- there is no receiver slot to skip, and the
    // signature's arity is the test's own (one argument) rather than the call's.
    if (SCRIPT_REGEX_OWNER.equals(owner) && SCRIPT_GUARD_METHOD.equals(name)) {
      if (ins.args == null || ins.args.size() < 2) return null;
      if (!(ins.args.get(0) instanceof TacOperand.Const patternConst)) return null;
      if (patternConst.kind() != TacOperand.Const.Kind.STRING) return null;
      if (!(patternConst.value() instanceof String pattern)) return null;
      if (!(ins.args.get(1) instanceof TacOperand.TacVar subject)) return null;
      if (!(ins.dest instanceof TacOperand.TacVar result)) return null;
      CharsetRestriction restriction = restrictionOf(pattern);
      if (restriction == null) return null;
      return new Match(subject, restriction, false);
    }
    // Java's own matcher, as an INSTANCE method: the value it tests is the
    // receiver and the pattern is its argument.
    if (JAVA_GUARD_METHOD.equals(name) && JAVA_STRING_OWNER.equals(simpleName(owner))) {
      if (!ins.calleeSig.endsWith("/1")) return null;
      if (ins.args == null || ins.args.size() < 2) return null;
      if (!(ins.args.get(0) instanceof TacOperand.TacVar subject)) return null;
      if (!(ins.args.get(1) instanceof TacOperand.Const patternConst)) return null;
      if (patternConst.kind() != TacOperand.Const.Kind.STRING) return null;
      if (!(patternConst.value() instanceof String pattern)) return null;
      if (!(ins.dest instanceof TacOperand.TacVar result)) return null;
      CharsetRestriction restriction = restrictionOfJavaMatch(pattern);
      if (restriction == null) return null;
      return new Match(subject, restriction, false);
    }
    // Java's own matcher, as a STATIC method: the pattern is the first
    // argument and the value the second.
    if (JAVA_GUARD_METHOD.equals(name) && JAVA_PATTERN_OWNER.equals(simpleName(owner))) {
      if (!ins.calleeSig.endsWith("/2")) return null;
      if (ins.args == null || ins.args.size() < 3) return null;
      if (!(ins.args.get(1) instanceof TacOperand.Const patternConst)) return null;
      if (patternConst.kind() != TacOperand.Const.Kind.STRING) return null;
      if (!(patternConst.value() instanceof String pattern)) return null;
      if (!(ins.args.get(2) instanceof TacOperand.TacVar subject)) return null;
      if (!(ins.dest instanceof TacOperand.TacVar result)) return null;
      CharsetRestriction restriction = restrictionOfJavaMatch(pattern);
      if (restriction == null) return null;
      return new Match(subject, restriction, false);
    }
    if (!ins.calleeSig.endsWith("/2")) return null;
    boolean php = PHP_GUARD_METHOD.equals(name);
    boolean python = PYTHON_GUARD_METHODS.contains(name) && PYTHON_REGEX_MODULE.equals(owner);
    if (!php && !python) return null;
    if (ins.args == null || ins.args.size() < 3) return null;
    // The TAC keeps a slot at args[0] for the receiver -- a static call puts the type there -- so
    // the pattern is the FIRST user argument and the value the second.
    if (!(ins.args.get(1) instanceof TacOperand.Const patternConst)) return null;
    if (patternConst.kind() != TacOperand.Const.Kind.STRING) return null;
    if (!(patternConst.value() instanceof String pattern)) return null;
    if (!(ins.args.get(2) instanceof TacOperand.TacVar subject)) return null;
    if (!(ins.dest instanceof TacOperand.TacVar result)) return null;
    CharsetRestriction restriction = restrictionOf(pattern);
    if (restriction == null) return null;
    return new Match(subject, restriction, false);
  }

  /**
   * Whether a call RENDERS its argument as text.
   *
   * <p><b>Why this is shared.</b> Two things need the same answer: the guard tracker, which has to
   * know that a bound about the TEXT belongs to the value whose text it is, and the taint engine,
   * which has to know that a rendering carries the bound about the text across the call. If the two
   * disagreed, a bound would be attributed to a temporary that the sink never sees.
   *
   * <p>The spellings are the ones the front ends emit: Python's {@code str(x)} and the script
   * languages' {@code String(x)}. A rendering spelled some other way is not read, so no bound is
   * claimed for it.
   *
   * @param calleeSig the callee's signature; may be null
   * @return true when the call renders its argument as text
   */
  public static boolean isStringRendering(String calleeSig) {
    if (calleeSig == null) return false;
    if (!calleeSig.endsWith("/1")) return false;
    CalleeKeyParts parts = CalleeKeyNormalizer.splitCalleeKey(calleeSig);
    if (parts == null) return false;
    String qualified = parts.qualified();
    return "str".equals(qualified)
        || "builtins.str".equals(qualified)
        || "String.String".equals(qualified);
  }

  /**
   * The value a call RENDERS as text, when it renders one.
   *
   * <p>{@code str(x)} is Python's way of saying "the text of x", and the guard idiom tests exactly
   * that: {@code re.fullmatch("^(asc|desc|name|created)$", str(data))}. The bound such a guard
   * establishes is about the TEXT, so it belongs to {@code x} -- the value whose text it is -- and
   * the sink that receives {@code str(x)} sees the same text.
   *
   * <p>The script languages say it the same way with {@code String(x)}.
   *
   * @param ins the instruction
   * @return the value that was rendered, or null when the call renders nothing
   */
  static TacOperand.TacVar renderingSource(TacInstruction ins) {
    if (ins == null || ins.calleeSig == null || ins.args == null || ins.args.size() < 2) {
      return null;
    }
    if (!(ins.dest instanceof TacOperand.TacVar dest)) return null;
    if (!isStringRendering(ins.calleeSig)) return null;
    if (!(ins.args.get(1) instanceof TacOperand.TacVar source)) return null;
    return source;
  }

  /** Remember a value that was rendered as text. */
  private void recordStringRendering(TacInstruction ins) {
    TacOperand.TacVar source = renderingSource(ins);
    if (source == null) return;
    if (!(ins.dest instanceof TacOperand.TacVar dest)) return;
    renderedSource.put(dest.name(), source);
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
    // The other edge is the rejecting one, and its block is where the value is still whatever the
    // client sent.
    int rejectBlock = conditionHoldsOnContinuingPath ? falseBlock : trueBlock;

    MatchExpr expr = exprFor(condition.name());
    if (expr != null && !expr.matches().isEmpty()) {
      List<Match> constrained;
      if (conditionHoldsOnContinuingPath) {
        // The condition is TRUE on the continuing path. Only a POSITIVE match says the pattern
        // held; a negated one says the opposite.
        if (expr.matches().size() == 1 && !expr.matches().get(0).negated()) {
          constrained = expr.matches();
        } else {
          constrained = null;
        }
      } else {
        // The condition is FALSE on the continuing path. Only negations of matches say the pattern
        // held, and they say it for every one of them.
        constrained = expr.allNegated() ? expr.matches() : null;
      }
      if (constrained != null) {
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
      // The expression IS readable, and it says nothing about the match on this edge. A second
      // reading would not say more: the expression is the condition itself, not a merge of it.
      return List.of();
    }
    // The condition is not an expression the tracker can read. It is very often a variable that
    // several assignments wrote to -- the merge a short-circuiting boolean operator produces --
    // and then the question is what that variable HOLDS at the branch. The analysis answers it by
    // walking the function's control-flow graph, and it answers it soundly: a fact survives only
    // when every path that reaches the branch agrees on it.
    return mergedConditionProofs(ins, fn, condition, conditionHoldsOnContinuingPath, rejectBlock);
  }

  /**
   * The proofs a branch establishes when its condition is a merge of several assignments.
   *
   * <p>The analysis is per function, so it is built once and kept until the function changes.
   *
   * @param ins the branch
   * @param fn the function being analysed
   * @param condition the variable the branch tests
   * @param conditionHoldsOnContinuingPath whether the condition is TRUE on the continuing edge
   * @param rejectBlock the block the rejecting edge leads to
   * @return the proofs, empty when the analysis establishes none
   */
  private List<GuardProof> mergedConditionProofs(
      TacInstruction ins,
      TacFunction fn,
      TacOperand.TacVar condition,
      boolean conditionHoldsOnContinuingPath,
      int rejectBlock) {
    if (fn == null) return List.of();
    // The analysis is only worth building for a function that HAS a guard in it, which is a small
    // minority of the functions with a branch. A branch whose condition says nothing about a
    // match is not a guard branch, and the tracker knows it has not seen a single guard call in
    // this function yet.
    if (matchByResult.isEmpty()) return List.of();
    if (analysis == null || analysisFunction != fn) {
      analysis = new GuardConditionAnalysis(fn);
      analysisFunction = fn;
    }
    List<GuardConditionAnalysis.MatchFact> facts =
        conditionHoldsOnContinuingPath
            ? analysis.factsWhenTrue(ins, condition)
            : analysis.factsWhenFalse(ins, condition);
    if (facts.isEmpty()) return List.of();
    rejectBlocks.add(rejectBlock);
    List<GuardProof> proofs = new ArrayList<>();
    Set<String> seen = new LinkedHashSet<>();
    for (GuardConditionAnalysis.MatchFact fact : facts) {
      // A negated match that holds says the pattern did NOT hold: that is not a bound, it is the
      // opposite of one, and it licenses nothing.
      if (!fact.held()) continue;
      TacOperand.TacVar subject = fact.subject();
      if (subject == null || !seen.add(subject.name())) continue;
      proofs.add(new GuardProof(subject, fact.restriction(), rejectBlock));
    }
    return proofs;
  }

  /**
   * The match a temporary holds, if it holds one.
   *
   * <p>The tracker reads a match into two places: the result of the call, and the boolean
   * expression built from it. A reader that wants to know what a BRANCH tested asks here -- the
   * branch alone says nothing, and the match is what says which value the condition was about.
   *
   * <p>Only a temporary that holds exactly ONE match is answered: an expression built from several
   * matches says something about the value only when all of them say the same thing, and that is
   * the branch's question, not this one's.
   *
   * @param name the temporary's name
   * @return the match, or null when the temporary says nothing about a single match
   */
  Match matchFor(String name) {
    MatchExpr expr = exprFor(name);
    if (expr == null || expr.matches().size() != 1) return null;
    return expr.matches().get(0);
  }

  /**
   * The value a bound about this variable is really about.
   *
   * @param subject the value
   * @return the value the bound belongs to, or null when the value is null
   */
  TacOperand.TacVar underlyingOf(TacOperand.TacVar subject) {
    return underlying(subject);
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
   * The value a bound about a cast or a rendering is really about.
   *
   * <p>{@code preg_match(P, (string) $s)} constrains the string form of {@code $s}, which is the
   * same value the sink will see, so the bound belongs to {@code $s}. The same holds for Python's
   * {@code re.fullmatch(P, str(s))}: the bound is about the TEXT of {@code s}.
   *
   * <p>A cast to a NUMBER is not followed: the text of a number is not the value's own text.
   *
   * @param subject the value the pattern was tested against
   * @return the value the bound is about
   */
  private TacOperand.TacVar underlying(TacOperand.TacVar subject) {
    return underlying(subject, castSource, renderedSource);
  }

  /**
   * The value a bound about a cast or a rendering is really about.
   *
   * <p>The maps are passed in because a second reader keeps its own: {@link GuardConditionAnalysis}
   * walks the whole function at once, so it has to know about the casts and renderings the tracker
   * has not reached yet.
   *
   * @param subject the value the pattern was tested against
   * @param castSource the value each string cast was taken of, keyed by the cast's result
   * @param renderedSource the value each string rendering was taken of, keyed by the rendering's
   *     result
   * @return the value the bound is about
   */
  static TacOperand.TacVar underlying(
      TacOperand.TacVar subject,
      Map<String, TacOperand.TacVar> castSource,
      Map<String, TacOperand.TacVar> renderedSource) {
    if (subject == null) return null;
    TacOperand.TacVar current = subject;
    // The chain is short in practice, but a cycle must not hang the analysis.
    for (int step = 0; step < 8; step++) {
      TacOperand.TacVar cast = castSource.get(current.name());
      if (cast != null) {
        current = cast;
        continue;
      }
      TacOperand.TacVar rendered = renderedSource.get(current.name());
      if (rendered != null) {
        current = rendered;
        continue;
      }
      break;
    }
    return current;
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
  static boolean isCastToString(TacInstruction ins) {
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
   * <h2>The literals are a stronger claim than the characters</h2>
   *
   * <p>An anchored alternation of plain literals admits those literals and nothing else, so the
   * value that matched it is one of the PROGRAM'S OWN words: the caller does not choose it. That is
   * a fact about the VALUE, not about one family's attack, so the bound carries the literals and
   * the sink check can act on them without asking the family anything.
   *
   * <p>A character class does NOT say that: {@code ^[a-zA-Z0-9]+$} admits any word, and the caller
   * chooses the word. So a class yields characters only, and the family still has to be asked
   * whether its attack survives them.
   *
   * <p>A REPEATED alternation does not say it either: {@code ^(a|b)+$} admits "ab", which is
   * neither of the alternatives. So the whole values are named only when the pattern admits each of
   * them once.
   *
   * <h2>What the anchors do not promise</h2>
   *
   * <p>PHP's {@code $} matches before a final newline as well as at the end, so a guarded value may
   * be one of the literals with a newline after it. A newline on its own carries no payload -- it
   * cannot open a quote, close a filter, start a command or write a tag -- so the claim the engine
   * makes is about the value's CONTENT, which is what the guard proved.
   *
   * @param pattern the pattern
   * @return the bound, or null
   */
  /**
   * The bound Java's own matcher establishes.
   *
   * <p><b>Why Java needs its own reading.</b> The engine reads a pattern that is anchored at BOTH
   * ends, because in Python and PHP an unanchored pattern says less than it looks like it says.
   * Java's {@code String.matches} is a FULL match: the pattern is anchored at both ends whether it
   * says so or not. So {@code value.matches("api\\.svc\\.local")} says exactly what {@code
   * value.matches("^(api\\.svc\\.local)$")} says, and it is read that way.
   *
   * <p>A pattern that already carries an anchor is read as it stands, because adding a second one
   * would change what it matches.
   *
   * @param pattern the pattern
   * @return the bound, or null
   */
  static CharsetRestriction restrictionOfJavaMatch(String pattern) {
    if (pattern == null || pattern.isEmpty()) return null;
    CharsetRestriction direct = restrictionOf(pattern);
    if (direct != null) return direct;
    if (pattern.startsWith("^") || pattern.endsWith("$")) return null;
    return restrictionOf("^" + pattern + "$");
  }

  /**
   * The simple name of an owner: the last segment of its qualified name.
   *
   * @param owner the qualified name, or null
   * @return the simple name, or the empty string
   */
  private static String simpleName(String owner) {
    if (owner == null) return "";
    int dot = owner.lastIndexOf('.');
    return dot >= 0 ? owner.substring(dot + 1) : owner;
  }

  static CharsetRestriction restrictionOf(String pattern) {
    String body = bodyOf(pattern);
    if (body == null) return null;
    if (!body.startsWith("^") || !body.endsWith("$") || body.length() < 2) return null;
    String inner = body.substring(1, body.length() - 1);
    // A quantifier after the whole expression changes how many characters there are, not which
    // ones, so it does not change the CHARACTER bound -- but it does change the WHOLE-VALUE
    // bound: "^(a|b)+$" admits "ab", which is neither "a" nor "b". A pattern that repeats its
    // alternatives therefore gets the characters only, and no whole values.
    boolean repeated = false;
    if (inner.endsWith("+") || inner.endsWith("*") || inner.endsWith("?")) {
      inner = inner.substring(0, inner.length() - 1);
      repeated = true;
    }
    if (inner.startsWith("(") && inner.endsWith(")") && inner.length() > 1) {
      inner = inner.substring(1, inner.length() - 1);
    }
    Set<Character> allowed;
    Set<String> literals = Set.of();
    if (inner.startsWith("[")) {
      allowed = characterClass(inner);
    } else if (inner.indexOf('|') >= 0) {
      allowed = alternation(inner);
      if (!repeated) literals = alternationLiterals(inner);
    } else {
      allowed = plainLiteral(inner);
      String text = literalText(inner);
      if (text != null && !repeated) literals = Set.of(text);
    }
    if (allowed == null || allowed.isEmpty()) return null;
    return CharsetRestriction.of(allowed, literals, pattern);
  }

  /**
   * The body of a pattern: what is between its delimiters.
   *
   * <p>PHP writes a pattern between delimiters ({@code #^a$#}), and Python does not: its pattern is
   * the text itself. A pattern that starts with an ANCHOR is undelimited, and its body is the whole
   * text.
   *
   * @param pattern the pattern
   * @return the body, or null when the pattern has no readable delimiters
   */
  private static String bodyOf(String pattern) {
    if (pattern == null || pattern.length() < 2) return null;
    char open = pattern.charAt(0);
    if (open == '^' || open == '$') {
      // Undelimited: the whole text is the body.
      return pattern;
    }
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
    for (String part : splitAlternatives(inner)) {
      Set<Character> chars = plainLiteral(part);
      if (chars == null) return null;
      allowed.addAll(chars);
    }
    return allowed;
  }

  /**
   * The whole values an alternation of plain literals admits.
   *
   * <p>An anchored alternation of plain literals admits those literals and nothing else, so the
   * value that matched is one of the program's own words.
   *
   * @param inner the expression
   * @return the literals, or an empty set when one of the alternatives is not a plain literal
   */
  private static Set<String> alternationLiterals(String inner) {
    Set<String> literals = new LinkedHashSet<>();
    for (String part : splitAlternatives(inner)) {
      String text = literalText(part);
      if (text == null) return Set.of();
      literals.add(text);
    }
    return literals;
  }

  /**
   * The alternatives of an alternation, with the escapes read.
   *
   * <p>A pipe that is itself escaped ({@code \|}) does not separate alternatives, so the split
   * cannot be a plain {@code String.split}.
   *
   * @param inner the expression
   * @return the alternatives, in order
   */
  private static List<String> splitAlternatives(String inner) {
    List<String> parts = new ArrayList<>();
    StringBuilder current = new StringBuilder();
    for (int i = 0; i < inner.length(); i++) {
      char c = inner.charAt(i);
      if (c == '\\' && i + 1 < inner.length()) {
        current.append(c).append(inner.charAt(i + 1));
        i++;
        continue;
      }
      if (c == '|') {
        parts.add(current.toString());
        current.setLength(0);
        continue;
      }
      current.append(c);
    }
    parts.add(current.toString());
    return parts;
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
    String text = literalText(literal);
    if (text == null) return null;
    Set<Character> allowed = new LinkedHashSet<>();
    for (int i = 0; i < text.length(); i++) {
      allowed.add(text.charAt(i));
    }
    return allowed;
  }

  /**
   * The text a plain literal stands for, with the escapes read.
   *
   * <p>An escaped character is the character it escapes: {@code api\.corp\.lan} is the host name
   * with two dots in it, and the dot is a plain character of the literal.
   *
   * @param literal the candidate literal
   * @return the text, or null when the text is not a plain literal
   */
  private static String literalText(String literal) {
    if (literal == null || literal.isEmpty()) return null;
    StringBuilder text = new StringBuilder();
    for (int i = 0; i < literal.length(); i++) {
      char c = literal.charAt(i);
      if (c == '\\') {
        if (i + 1 >= literal.length()) return null;
        char escaped = literal.charAt(i + 1);
        if (!isPlainLiteralChar(escaped)) return null;
        text.append(escaped);
        i++;
        continue;
      }
      if (!isPlainLiteralChar(c)) return null;
      text.append(c);
    }
    return text.toString();
  }

  /**
   * Whether a character can appear in a plain literal.
   *
   * @param c the character
   * @return true when the character is plain
   */
  private static boolean isPlainLiteralChar(char c) {
    return (c >= 'a' && c <= 'z')
        || (c >= 'A' && c <= 'Z')
        || (c >= '0' && c <= '9')
        || c == '_'
        || c == '-'
        || c == '.'
        || c == '~'
        || c == '%'
        || c == '@'
        || c == ' ';
  }
}
