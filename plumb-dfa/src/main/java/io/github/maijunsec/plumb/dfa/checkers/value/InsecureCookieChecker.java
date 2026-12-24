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
package io.github.maijunsec.plumb.dfa.checkers.value;

import io.github.maijunsec.plumb.dfa.engine.AnalysisContext;
import io.github.maijunsec.plumb.dfa.engine.DfaChecker;
import io.github.maijunsec.plumb.dfa.trace.PatternTrace;
import io.github.maijunsec.plumb.reporter.trace.TraceNode;
import io.github.maijunsec.plumb.rules.RuleDef;
import io.github.maijunsec.plumb.rules.RuleId;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacNamedArg;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * A cookie that reaches the client without the Secure flag (CWE-614).
 *
 * <p><b>Why this is not a taint rule.</b> A taint rule asks "does this value reach that sink". This
 * rule asks a different question: "does the program turn the Secure flag on for this cookie". The
 * answer is in the value the program chose -- an attribute in a header string, an option in an
 * object literal, a flag in an argument list -- and no data flow has to run for it to be true or
 * false.
 *
 * <p><b>The one weakness, in every language.</b> The flag is written in a different shape per
 * language, but the question is the same, so the rule is one rule with one detector per shape:
 *
 * <table>
 *   <caption>Where each language decides the flag</caption>
 *   <tr><th>Language</th><th>Shape</th></tr>
 *   <tr><td>Java</td><td>{@code response.setHeader("Set-Cookie", <string>)} -- the attribute is in
 *       the header; or a cookie object ({@code new Cookie(...)}, {@code
 *       ResponseCookie.from(...)}) that reaches the response without {@code setSecure(true)} /
 *       {@code secure(true)}</td></tr>
 *   <tr><td>PHP</td><td>{@code $response->header('Set-Cookie', <string>)}; the sixth argument of
 *       {@code cookie(...)} / {@code Cookie::create(...)}; or {@code ->withSecure(false)} in the
 *       builder chain</td></tr>
 *   <tr><td>TypeScript / JavaScript</td><td>{@code res.setHeader("Set-Cookie", <string>)}; or the
 *       options object of {@code res.cookie(...)}, {@code serialize(...)} and {@code
 *       stringifySetCookie(...)}</td></tr>
 *   <tr><td>Python</td><td>{@code response.headers['Set-Cookie'] = <string>}; or the options dict of
 *       {@code response.cookies[...].update({...})}</td></tr>
 * </table>
 *
 * <p><b>What counts as evidence, and what does not.</b> The rule reports only when it can READ the
 * decision:
 *
 * <ul>
 *   <li>A header string is read as the literal pieces it is concatenated from. The rule reports
 *       only when it can read the header from its BEGINNING to its END -- a header the program
 *       assembled in parts may carry "; Secure" in a part the rule cannot see, and a rule that
 *       reported it would be guessing.
 *   <li>An options object is read as the entries stored into it. The rule reports only when it
 *       found the object and the object's {@code secure} entry is absent or is the boolean false.
 *       An object the rule cannot see is an object it says nothing about.
 *   <li>A flag argument is read as a constant. An argument the program computes is not read at all:
 *       "the program may end up with a secure cookie" is not "the program says the cookie is
 *       secure", and only the second one can carry a finding.
 *   <li>A cookie object is read by its own history: the calls that built it and the flag they
 *       turned on. A cookie that reaches the response and never had the flag turned on is reported
 *       at the response, because that is where it leaves the program.
 * </ul>
 *
 * <p><b>Why the Secure flag is worth a rule.</b> A cookie without it is sent over plain HTTP, where
 * anyone on the path can read it. The flag is the difference between a session identifier and a
 * published one.
 */
public final class InsecureCookieChecker implements DfaChecker {

  private static final String RULE_ID = "dfa-security-insecure-cookie";

  /** The header that carries a cookie. */
  private static final String SET_COOKIE = "set-cookie";

  /** The option that turns the Secure flag on. */
  private static final String SECURE = "secure";

  /**
   * The Secure attribute inside a raw header value.
   *
   * <p>The attribute is a name between semicolons: "; Secure", ";secure", "; Secure ". A word that
   * merely contains "secure" is not the attribute -- a cookie named "secure_session" is not a
   * secure cookie -- so the match is anchored to a semicolon or to the start of the piece.
   */
  private static final Pattern SECURE_ATTRIBUTE = Pattern.compile("(?i)(^|;)\\s*secure\\b");

  /**
   * The option names that only a cookie options object carries.
   *
   * <p>"path" and "domain" are left out on purpose: they are ordinary keys of ordinary objects, and
   * an object that carries one of them and nothing else is not a cookie options object.
   */
  private static final Set<String> COOKIE_OPTION_KEYS =
      Set.of(
          "secure",
          "httponly",
          "samesite",
          "maxage",
          "expires",
          "partitioned",
          "priority",
          "signed");

  /**
   * The method names that turn the Secure flag on or off.
   *
   * <p>They are the same decision written three ways: Spring's {@code secure(boolean)}, Symfony's
   * {@code withSecure(boolean)} and Java's {@code setSecure(boolean)}.
   */
  private static final Set<String> FLAG_SETTERS = Set.of("secure", "withsecure", "setsecure");

  /** How far the rule walks back through a value's producers. */
  private static final int MAX_DEPTH = 24;

  /** The instruction that produced each variable. */
  private final Map<TacOperand.TacVar, TacInstruction> producers = new HashMap<>();

  /** The entries of each object, by the object they were stored into. */
  private final Map<TacOperand.TacVar, Map<String, TacOperand>> objectEntries = new HashMap<>();

  /** The cookies the function builds, and what is known about their Secure flag. */
  private final Map<TacOperand.TacVar, SecureState> cookies = new HashMap<>();

  /** The defects this checker already reported in the current function. */
  private final Set<String> reported = new HashSet<>();

  @Override
  public String name() {
    return "InsecureCookie";
  }

  @Override
  public void initFunction(AnalysisContext ctx, TacFunction fn) {
    producers.clear();
    objectEntries.clear();
    cookies.clear();
    reported.clear();
  }

  @Override
  public void checkInstruction(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    if (ins == null) {
      return;
    }
    // The state is updated BEFORE the instruction is judged: an instruction that turns the flag on
    // is evidence for the instruction that follows it, and an instruction that stores an entry
    // into an options object is evidence for the call that reads it.
    record(ins);
    String defect = defectOf(ins);
    if (defect == null) {
      return;
    }
    String key = ins.line + "|" + RULE_ID + "|" + defect;
    if (!reported.add(key)) {
      return;
    }
    emit(ctx, fn, ins, defect);
  }

  // ------------------------------------------------------------------ the detectors

  /**
   * The defect this instruction carries, or null when it carries none.
   *
   * @param ins the instruction
   * @return a short description of the defect
   */
  private String defectOf(TacInstruction ins) {
    switch (ins.kind) {
      case ARRAYSTORE -> {
        // Python writes the header into the response's header map:
        // `response.headers['Set-Cookie'] = value`.
        String key = ValueLevelSignals.literal(ins.lhs2);
        if (key != null && key.toLowerCase(Locale.ROOT).equals(SET_COOKIE)) {
          return defectOfHeaderValue(ins.dest);
        }
        return null;
      }
      case CALL, UNINTERPRETED -> {
        if (ins.args == null || ins.args.isEmpty()) {
          return null;
        }
        String path = ValueLevelSignals.path(ins.calleeSig);
        // A header written by name: `setHeader("Set-Cookie", value)`.
        int headerAt = indexOfSetCookie(ins.args);
        if (headerAt >= 0 && headerAt + 1 < ins.args.size()) {
          return defectOfHeaderValue(ins.args.get(headerAt + 1));
        }
        String defect = defectOfOptionsObject(ins, path);
        if (defect != null) {
          return defect;
        }
        defect = defectOfFlagArgument(ins, path);
        if (defect != null) {
          return defect;
        }
        defect = defectOfBuilderChain(ins, path);
        if (defect != null) {
          return defect;
        }
        defect = defectOfNamedFlag(ins, path);
        if (defect != null) {
          return defect;
        }
        return defectOfCookieReachingResponse(ins, path);
      }
      default -> {
        return null;
      }
    }
  }

  /**
   * The defect of a header value, read as the literal pieces it is built from.
   *
   * @param value the value the header is set to
   * @return a short description of the defect, or null
   */
  private String defectOfHeaderValue(TacOperand value) {
    Pieces pieces = new Pieces();
    Ends ends = collect(value, pieces, 0, new HashSet<>());
    if (ends == null || !ends.head || !ends.tail) {
      // The rule cannot read the header from beginning to end, so the header may still carry
      // "; Secure" in a part it cannot see. Saying nothing is the honest answer.
      return null;
    }
    if (pieces.cookieProducer) {
      // The header embeds the result of a cookie builder whose own options the rule reads
      // separately. Reporting here would report a cookie the builder marked secure.
      return null;
    }
    for (String literal : pieces.literals) {
      if (SECURE_ATTRIBUTE.matcher(literal).find()) {
        return null;
      }
    }
    return "cookie without the Secure flag";
  }

  /**
   * The defect of a call that takes a cookie options object.
   *
   * @param ins the instruction
   * @param path the normalised path of the callee
   * @return a short description of the defect, or null
   */
  private String defectOfOptionsObject(TacInstruction ins, String path) {
    TacOperand last = ins.args.get(ins.args.size() - 1);
    if (!(last instanceof TacOperand.TacVar options)) {
      return null;
    }
    Map<String, TacOperand> entries = objectEntries.get(options);
    if (entries == null || entries.isEmpty()) {
      // The options are somewhere the rule cannot see.
      return null;
    }
    if (isOptionsCallee(path, ins)) {
      return defectOfOptions(entries);
    }
    // A call made on a cookie jar takes cookie options: Python writes them with
    // `response.cookies['session'].update({...})` and with
    // `SimpleCookie()['session'].update({...})`, Koa with `ctx.cookies.set(name, value, {...})`.
    if (ins.args.size() >= 2 && isCookieJar(ins.args.get(0))) {
      return defectOfOptions(entries);
    }
    return null;
  }

  /**
   * The defect of a set of options, read by the entry that turns the Secure flag on.
   *
   * @param entries the options
   * @return a short description of the defect, or null
   */
  private String defectOfOptions(Map<String, TacOperand> entries) {
    TacOperand flag = null;
    boolean cookieShaped = false;
    for (Map.Entry<String, TacOperand> entry : entries.entrySet()) {
      String key = entry.getKey().toLowerCase(Locale.ROOT);
      if (key.equals(SECURE)) {
        flag = entry.getValue();
      }
      if (COOKIE_OPTION_KEYS.contains(key)) {
        cookieShaped = true;
      }
    }
    if (!cookieShaped) {
      // The object is not a cookie options object: it carries nothing that only a cookie carries.
      return null;
    }
    if (flag == null) {
      return "cookie without the Secure flag";
    }
    Boolean value = booleanOf(flag);
    if (value == null) {
      // The flag is a value the program computes: the rule cannot read the decision.
      return null;
    }
    return value ? null : "cookie with the Secure flag turned off";
  }

  /**
   * The defect of a call whose argument list carries the Secure flag.
   *
   * <p>PHP's {@code cookie(name, value, minutes, path, domain, secure, httpOnly, raw, sameSite)}
   * and Symfony's {@code Cookie::create(name, value, expire, path, domain, secure, httpOnly,
   * sameSite, raw)} both put the flag at the sixth argument of the call. The receiver occupies the
   * first slot, so the flag is the seventh value the instruction carries.
   *
   * @param ins the instruction
   * @param path the normalised path of the callee
   * @return a short description of the defect, or null
   */
  private String defectOfFlagArgument(TacInstruction ins, String path) {
    String last = lastSegment(path);
    boolean cookieFactory = "cookie".equals(last);
    boolean cookieCreator = "create".equals(last) && path.contains("cookie");
    if (!cookieFactory && !cookieCreator) {
      return null;
    }
    if (ins.args.size() < 7) {
      // Too few arguments for the flag to be there: this is not the nine-argument form.
      return null;
    }
    Boolean flag = booleanOf(ins.args.get(6));
    if (flag == null) {
      return null;
    }
    return flag ? null : "cookie with the Secure flag turned off";
  }

  /**
   * The defect of a builder chain that turns the Secure flag off.
   *
   * <p>Symfony's {@code
   * Cookie::create('session')->withValue(...)->withPath(...)->withSecure(false)} and Spring's
   * {@code ResponseCookie.from(...).secure(false)} decide the flag at the call that sets it, so
   * that call is where the defect is.
   *
   * @param ins the instruction
   * @param path the normalised path of the callee
   * @return a short description of the defect, or null
   */
  private String defectOfBuilderChain(TacInstruction ins, String path) {
    String last = lastSegment(path);
    if (!FLAG_SETTERS.contains(last)) {
      return null;
    }
    if (ins.args.size() < 2) {
      return null;
    }
    if (!isCookieChain(ins.args.get(0))) {
      // A "secure" on something that is not a cookie is not a cookie.
      return null;
    }
    Boolean flag = booleanOf(ins.args.get(1));
    if (flag == null) {
      return null;
    }
    return flag ? null : "cookie with the Secure flag turned off";
  }

  /**
   * The defect of a call whose keyword arguments decide the flag.
   *
   * <p>Python binds an argument by name: {@code response.set_cookie('session', value,
   * httponly=True, samesite='Strict')}. The name is what says what the argument MEANS, and without
   * it a {@code secure=True} and a {@code httponly=True} are the same value in the TAC.
   *
   * <p>The rule reads the names the front end carried. It reports the absence of the flag only when
   * the call configures the cookie by name -- a call that names the other options and not the
   * secure one is a program that turned the flag off -- and says nothing about a call that binds
   * everything positionally, because there the flag may be one of the positional arguments.
   *
   * @param ins the instruction
   * @param path the normalised path of the callee
   * @return a short description of the defect, or null
   */
  private String defectOfNamedFlag(TacInstruction ins, String path) {
    if (!lastSegment(path).contains("cookie")) {
      return null;
    }
    List<TacNamedArg> named = ins.namedArgs;
    if (named == null || named.isEmpty()) {
      return null;
    }
    Boolean flag = null;
    boolean cookieShaped = false;
    for (TacNamedArg argument : named) {
      String key = argument.name().toLowerCase(Locale.ROOT);
      if (key.equals(SECURE)) {
        flag = booleanOf(argument.value());
      } else if (COOKIE_OPTION_KEYS.contains(key)) {
        cookieShaped = true;
      }
    }
    if (!cookieShaped) {
      return null;
    }
    if (flag == null) {
      return "cookie without the Secure flag";
    }
    return flag ? null : "cookie with the Secure flag turned off";
  }

  /**
   * The defect of a cookie that reaches the response without the flag having been turned on.
   *
   * <p>Java builds the cookie first and turns the flag on afterwards: {@code Cookie cookie = new
   * Cookie("session", value); cookie.setSecure(true); response.addCookie(cookie);}. A program that
   * never turns the flag on leaves the cookie readable on the wire, and the response is where it
   * leaves the program.
   *
   * @param ins the instruction
   * @param path the normalised path of the callee
   * @return a short description of the defect, or null
   */
  private String defectOfCookieReachingResponse(TacInstruction ins, String path) {
    String last = lastSegment(path);
    boolean responseCall =
        "setcookie".equals(last)
            || "addcookie".equals(last)
            || "withcookie".equals(last)
            || "setheader".equals(last)
            || "addheader".equals(last);
    if (!responseCall) {
      return null;
    }
    TacOperand sent = ins.args.get(ins.args.size() - 1);
    TacOperand.TacVar cookie = cookieOf(sent);
    if (cookie == null) {
      return null;
    }
    SecureState state = cookies.get(cookie);
    if (state != SecureState.ABSENT) {
      // The flag was turned on, or turned off and already reported where it was decided.
      return null;
    }
    return "cookie without the Secure flag";
  }

  // ------------------------------------------------------------------ the state

  /**
   * Records what this instruction says about the function's state.
   *
   * @param ins the instruction
   */
  private void record(TacInstruction ins) {
    // Only an instruction that DEFINES a value is its producer. A store does not define one: the
    // destination of an ARRAYSTORE is the value being stored, and recording it as the producer
    // would replace the instruction that really built the value -- the concatenation that built a
    // cookie header, say -- and the rule would then read the header as a value it cannot see.
    switch (ins.kind) {
      case MOVE, BINOP, UNARYOP, CALL, UNINTERPRETED, NEW, NEWARRAY, ARRAYLOAD, FIELDLOAD -> {
        if (ins.dest instanceof TacOperand.TacVar dest) {
          producers.put(dest, ins);
        }
      }
      default -> {
        /* not a definition */
      }
    }
    switch (ins.kind) {
      case ARRAYSTORE -> {
        if (ins.lhs1 instanceof TacOperand.TacVar object) {
          String key = ValueLevelSignals.literal(ins.lhs2);
          if (key != null) {
            objectEntries
                .computeIfAbsent(object, ignored -> new LinkedHashMap<>())
                .put(key, ins.dest);
          }
        }
      }
      case MOVE -> {
        if (ins.dest instanceof TacOperand.TacVar dest
            && ins.lhs1 instanceof TacOperand.TacVar source) {
          if (cookies.containsKey(source)) {
            cookies.put(dest, cookies.get(source));
          }
          Map<String, TacOperand> entries = objectEntries.get(source);
          if (entries != null) {
            objectEntries.put(dest, new LinkedHashMap<>(entries));
          }
        }
      }
      case NEW -> {
        if (ins.dest instanceof TacOperand.TacVar dest && isCookieTyped(dest)) {
          cookies.put(dest, SecureState.ABSENT);
        }
      }
      case CALL, UNINTERPRETED -> {
        recordCall(ins);
      }
      default -> {
        /* nothing to record */
      }
    }
  }

  /**
   * Records what a call says about the cookies the function builds.
   *
   * @param ins the instruction
   */
  private void recordCall(TacInstruction ins) {
    if (ins.args == null || ins.args.isEmpty() || !(ins.dest instanceof TacOperand.TacVar dest)) {
      return;
    }
    String path = ValueLevelSignals.path(ins.calleeSig);
    String last = lastSegment(path);
    TacOperand.TacVar receiver = receiverVar(ins);

    // A builder step that turns the flag on or off: it decides the flag of the cookie.
    if (FLAG_SETTERS.contains(last) && ins.args.size() >= 2) {
      if (receiver != null && cookies.containsKey(receiver)) {
        SecureState state = stateOf(ins.args.get(1));
        cookies.put(receiver, state);
        cookies.put(dest, state);
        return;
      }
    }
    // Any other builder step carries the flag of the cookie it was called on.
    if (receiver != null && cookies.containsKey(receiver)) {
      cookies.put(dest, cookies.get(receiver));
      return;
    }
    // A call that creates a cookie.
    if ("create".equals(last) || "from".equals(last)) {
      if (path.contains("cookie")) {
        // The nine-argument form takes the flag as its sixth argument; the builder form does not
        // take a flag at all, and the chain that follows decides it.
        cookies.put(dest, ins.args.size() >= 7 ? stateOf(ins.args.get(6)) : SecureState.ABSENT);
      }
      return;
    }
    if ("cookie".equals(last) && ins.args.size() >= 7) {
      // PHP's helper takes the flag as its sixth argument.
      cookies.put(dest, stateOf(ins.args.get(6)));
    }
  }

  /**
   * What a value says about the Secure flag.
   *
   * @param operand the value
   * @return the state it states
   */
  private static SecureState stateOf(TacOperand operand) {
    Boolean flag = booleanOf(operand);
    if (flag == null) {
      // The value is not a constant the rule can read: the decision is not visible.
      return SecureState.UNKNOWN;
    }
    return flag ? SecureState.ON : SecureState.OFF;
  }

  /**
   * The variable a call was made on, when the call has a receiver.
   *
   * @param ins the instruction
   * @return the receiver, or null
   */
  private static TacOperand.TacVar receiverVar(TacInstruction ins) {
    if (ins.args == null || ins.args.isEmpty()) {
      return null;
    }
    return ins.args.get(0) instanceof TacOperand.TacVar receiver ? receiver : null;
  }

  // ------------------------------------------------------------------ the readers

  /**
   * Collects the literal pieces of a value.
   *
   * @param operand the value
   * @param pieces the collection to fill
   * @param depth how far down the chain the rule has walked
   * @param seen the variables already walked, so a cycle does not loop
   * @return whether the beginning and the end of the value are literals the rule read
   */
  private Ends collect(TacOperand operand, Pieces pieces, int depth, Set<TacOperand.TacVar> seen) {
    if (operand == null || depth > MAX_DEPTH) {
      return Ends.BOTH_HIDDEN;
    }
    if (operand instanceof TacOperand.Const constant) {
      String literal = ValueLevelSignals.literal(constant);
      if (literal != null) {
        pieces.literals.add(literal);
        return Ends.BOTH_VISIBLE;
      }
      return Ends.BOTH_HIDDEN;
    }
    if (!(operand instanceof TacOperand.TacVar variable)) {
      return Ends.BOTH_HIDDEN;
    }
    if (!seen.add(variable)) {
      return Ends.BOTH_HIDDEN;
    }
    TacInstruction producer = producers.get(variable);
    if (producer == null) {
      // The value comes from outside the function: the rule cannot read it.
      return Ends.BOTH_HIDDEN;
    }
    switch (producer.kind) {
      case MOVE, UNARYOP -> {
        return collect(producer.lhs1, pieces, depth + 1, seen);
      }
      case BINOP -> {
        // A concatenation: the text is the pieces, the beginning is the left side's beginning and
        // the end is the right side's end.
        Ends head = collect(producer.lhs1, pieces, depth + 1, seen);
        Ends tail = collect(producer.lhs2, pieces, depth + 1, seen);
        return new Ends(head.head, tail.tail);
      }
      case CALL, UNINTERPRETED -> {
        // The value is the result of a call: the rule cannot read the text it produced. It can
        // still notice that the call is a cookie builder, because then the decision belongs to
        // that call's options.
        String path = ValueLevelSignals.path(producer.calleeSig);
        if (isOptionsCallee(path, producer)) {
          pieces.cookieProducer = true;
        }
        return Ends.BOTH_HIDDEN;
      }
      default -> {
        // The value is not text the rule can read.
        return Ends.BOTH_HIDDEN;
      }
    }
  }

  /**
   * Whether a value is built by a chain that a cookie was created in.
   *
   * @param operand the value
   * @return true when the chain reaches a cookie
   */
  private boolean isCookieChain(TacOperand operand) {
    Set<TacOperand.TacVar> seen = new HashSet<>();
    TacOperand current = operand;
    for (int depth = 0;
        depth < MAX_DEPTH && current instanceof TacOperand.TacVar variable;
        depth++) {
      if (!seen.add(variable)) {
        return false;
      }
      TacInstruction producer = producers.get(variable);
      if (producer == null) {
        return false;
      }
      String path = ValueLevelSignals.path(producer.calleeSig);
      if (path != null && !path.isEmpty() && path.contains("cookie")) {
        return true;
      }
      current = receiverOf(producer);
    }
    return false;
  }

  /**
   * Whether a call's receiver is a cookie jar.
   *
   * <p>Python's shape is {@code response.cookies['session'].update({...})}: the receiver is the
   * cookie jar, and the rule reads it by the key the jar was reached through.
   *
   * @param operand the receiver
   * @return true when the receiver is a cookie jar
   */
  private boolean isCookieJar(TacOperand operand) {
    if (isCookieChain(operand)) {
      // The jar was built by a call that names a cookie: `SimpleCookie()`.
      return true;
    }
    Set<TacOperand.TacVar> seen = new HashSet<>();
    TacOperand current = operand;
    for (int depth = 0;
        depth < MAX_DEPTH && current instanceof TacOperand.TacVar variable;
        depth++) {
      if (!seen.add(variable)) {
        return false;
      }
      TacInstruction producer = producers.get(variable);
      if (producer == null) {
        return false;
      }
      if (producer.kind == TacInstruction.Kind.ARRAYLOAD) {
        String key = ValueLevelSignals.literal(producer.lhs2);
        if (key != null && key.toLowerCase(Locale.ROOT).contains("cookie")) {
          return true;
        }
      }
      current = receiverOf(producer);
    }
    return false;
  }

  /**
   * The cookie a value carries, when the value is a cookie.
   *
   * <p>A cookie may reach the response as itself or as its text: {@code
   * response.addHeader(HttpHeaders.SET_COOKIE, cookie.toString())}. The rule reads both, because
   * both are the same cookie leaving the program.
   *
   * @param operand the value
   * @return the cookie, or null
   */
  private TacOperand.TacVar cookieOf(TacOperand operand) {
    if (operand instanceof TacOperand.TacVar variable) {
      if (cookies.containsKey(variable)) {
        return variable;
      }
      TacInstruction producer = producers.get(variable);
      if (producer != null
          && (producer.kind == TacInstruction.Kind.CALL
              || producer.kind == TacInstruction.Kind.UNINTERPRETED)) {
        TacOperand.TacVar receiver = receiverVar(producer);
        if (receiver != null && cookies.containsKey(receiver)) {
          return receiver;
        }
      }
    }
    return null;
  }

  /**
   * The value a call was made on, or the value a move copied.
   *
   * @param producer the instruction
   * @return the receiver, or null
   */
  private static TacOperand receiverOf(TacInstruction producer) {
    switch (producer.kind) {
      case CALL, UNINTERPRETED -> {
        return producer.args == null || producer.args.isEmpty() ? null : producer.args.get(0);
      }
      case MOVE, UNARYOP, ARRAYLOAD, FIELDLOAD -> {
        return producer.lhs1;
      }
      default -> {
        return null;
      }
    }
  }

  /**
   * Whether a variable holds a cookie.
   *
   * @param variable the variable
   * @return true when the variable's type names a cookie
   */
  private static boolean isCookieTyped(TacOperand.TacVar variable) {
    String type = variable.type().displayName().toLowerCase(Locale.ROOT);
    return type.contains("cookie");
  }

  /**
   * Whether a call takes a cookie options object as its last argument.
   *
   * @param path the normalised path of the callee
   * @param ins the instruction
   * @return true when the call is one of the options-taking cookie calls
   */
  private static boolean isOptionsCallee(String path, TacInstruction ins) {
    if (path == null || path.isEmpty() || ins.args == null) {
      return false;
    }
    String last = lastSegment(path);
    // The "cookie" package's own helpers, imported by name.
    if ("stringifysetcookie".equals(last) || "serialize".equals(last)) {
      return true;
    }
    if (!"cookie".equals(last)) {
      return false;
    }
    // A response's cookie method takes its options last; PHP's cookie() helper takes nine
    // positional arguments, and its last one is a same-site policy, not an options object.
    return ins.args.size() <= 4;
  }

  /**
   * The last segment of a normalised path.
   *
   * @param path the path
   * @return the last segment, or an empty string
   */
  private static String lastSegment(String path) {
    if (path == null || path.isEmpty()) {
      return "";
    }
    int dot = path.lastIndexOf('.');
    return dot < 0 ? path : path.substring(dot + 1);
  }

  /**
   * The boolean a constant holds.
   *
   * @param operand the operand
   * @return the boolean, or null when the operand is not a boolean constant
   */
  private static Boolean booleanOf(TacOperand operand) {
    if (!(operand instanceof TacOperand.Const constant)) {
      return null;
    }
    if (constant.kind() != TacOperand.Const.Kind.BOOL) {
      return null;
    }
    Object value = constant.value();
    return value instanceof Boolean bool ? bool : null;
  }

  /**
   * The index of the argument that names the Set-Cookie header.
   *
   * @param args the arguments
   * @return the index, or -1
   */
  private static int indexOfSetCookie(List<TacOperand> args) {
    for (int i = 0; i < args.size(); i++) {
      String literal = ValueLevelSignals.literal(args.get(i));
      if (literal != null && literal.toLowerCase(Locale.ROOT).equals(SET_COOKIE)) {
        return i;
      }
    }
    return -1;
  }

  // ------------------------------------------------------------------ the reporting

  @Override
  public RuleDef ruleDef() {
    return new RuleDef(
        new RuleId(RULE_ID, "INSECURE_COOKIE"),
        "A cookie is sent to the client without the Secure flag (CWE-614)",
        RuleDef.Severity.MEDIUM,
        RuleDef.Type.SECURITY,
        List.of("CWE-614"),
        getClass().getName(),
        true,
        List.of());
  }

  private void emit(AnalysisContext ctx, TacFunction fn, TacInstruction ins, String defect) {
    PatternTrace.reportFree(
        ctx,
        fn,
        ins,
        TraceNode.Op.INSECURE_COOKIE,
        defect,
        name(),
        RULE_ID,
        "A cookie is sent without the Secure flag ("
            + defect
            + "). The cookie travels over plain HTTP, where anyone on the path can read it",
        RuleDef.Severity.MEDIUM,
        "CWE-614",
        defect);
  }

  private static final String AI_PROMPT =
      """
      RULE: A cookie without the Secure flag (CWE-614).
      This rule fires when a cookie reaches the client without
      the Secure attribute set, so the cookie may travel over
      plain HTTP.

      A finding is a TRUE POSITIVE (TP) when the cookie carries
      something a network attacker would want: a session
      identifier, a token, a credential.

      A finding is a FALSE POSITIVE (FP) when the cookie carries
      nothing sensitive, or when the program sets the flag
      somewhere the analysis did not see.

      A finding is UNKNOWN when you cannot tell from source +
      dataflow alone.
      """;

  @Override
  public String getAiPrompt(io.github.maijunsec.plumb.reporter.Finding finding) {
    return AI_PROMPT;
  }

  /** What is known about the Secure flag of one cookie. */
  private enum SecureState {
    /** The program never mentioned the flag: the cookie is sent without it. */
    ABSENT,
    /** The program turned the flag on. */
    ON,
    /** The program turned the flag off. */
    OFF,
    /** The program set the flag to a value the rule cannot read. */
    UNKNOWN
  }

  /** What the rule managed to read of a value. */
  private static final class Pieces {
    /** The literal pieces of the value. */
    private final List<String> literals = new ArrayList<>();

    /** Whether an opaque piece of the value is a cookie builder. */
    private boolean cookieProducer;
  }

  /** Whether the beginning and the end of a value are text the rule read. */
  private static final class Ends {
    /** Both ends are literals the rule read. */
    private static final Ends BOTH_VISIBLE = new Ends(true, true);

    /** Neither end is a literal the rule read. */
    private static final Ends BOTH_HIDDEN = new Ends(false, false);

    /** Whether the beginning of the value is text the rule read. */
    private final boolean head;

    /** Whether the end of the value is text the rule read. */
    private final boolean tail;

    Ends(boolean head, boolean tail) {
      this.head = head;
      this.tail = tail;
    }
  }
}
