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
/*
 * Flags cleartext socket usage: a socket that sends data without TLS
 * (CWE-319).
 *
 * <p>Detects unencrypted TCP / UDP channels ({@code new
 * Socket(...)}, {@code new DatagramSocket(...)},
 * {@code new SocketAddress(...)}, {@code new ServerSocket(...)}
 * literals) appearing in a function that also carries
 * sensitive-look data. The heuristic is intentionally loose:
 * any nearby variable whose name matches the sensitive-word
 * pattern (password / token / ssn / credit-card / cvv / ...) is
 * enough to fire. The AI dedup prompt is the primary filter.</p>
 *
 * <p><b>AST half.</b> The plumb-dfa version used a regex
 * on raw source text. The AST half uses
 * {@link com.github.javaparser.ast.expr.ObjectCreationExpr}
 * to find constructor calls of {@code Socket},
 * {@code DatagramSocket}, {@code SocketAddress} or
 * {@code ServerSocket}; it walks up to the enclosing method body
 * and scans surrounding statements for the sensitive-word
 * pattern in local variable names and string literals. This is
 * tighter than the regex (the regex could match
 * {@code // new Socket} inside a comment) and works on
 * parseable snippets.</p>
 *
 * <p><b>Migration note.</b> The AST half fires per
 * enclosing method, so two socket creations in the same
 * function produce one finding (matched on the first).
 * To split them, look up each
 * {@link ObjectCreationExpr} individually and emit on
 * each -- we trade simplicity for one-finding-per-method
 * dedup.</p>
 */
package io.github.maijunsec.plumb.style.security;

import com.github.javaparser.ast.body.MethodDeclaration;
import com.github.javaparser.ast.body.TypeDeclaration;
import com.github.javaparser.ast.expr.Expression;
import com.github.javaparser.ast.expr.MethodCallExpr;
import com.github.javaparser.ast.expr.ObjectCreationExpr;
import com.github.javaparser.ast.expr.VariableDeclarationExpr;
import com.github.javaparser.ast.stmt.ExpressionStmt;
import com.github.javaparser.ast.stmt.Statement;
import io.github.maijunsec.plumb.rules.RuleDef;
import io.github.maijunsec.plumb.rules.RuleId;
import io.github.maijunsec.plumb.style.AstChecker;
import io.github.maijunsec.plumb.style.StyleContext;
import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * CWE-319: cleartext transmission of sensitive information.
 *
 * <p>The previous DFA half (regex over the raw source file) was lenient by design: it fired on
 * every {@code new Socket(...)} anywhere in the file and then used the AI dedup prompt as the
 * primary filter. The AST half narrows to the enclosing method body and checks local variable names
 * / string literals for the sensitive-word heuristic, then dedups at one-finding-
 * per-enclosing-method.
 *
 * <p>When the enclosing method carries no sensitive text, one hop inside the same class is
 * consulted in both directions: a method that calls it, or a method it calls, whose body mentions
 * sensitive data. That is the shape of {@code bad()} handing a password to {@code badSink(data)},
 * and of {@code bad()} reading it from {@code badSource()}. Only unqualified and {@code this} calls
 * count, and only one hop: the further the sensitive data sits from the socket, the weaker the
 * evidence that this socket carries it.
 */
public final class CleartextSocketUsageCheck implements AstChecker {

  /**
   * Class-name fragments that match a cleartext socket constructor. The match is on the simple name
   * of the constructed type, so {@code java.net.Socket}, {@code javax.net.SocketFactory}
   * descendants, and the address / datagram variants all fire. We do NOT try to resolve the FQN —
   * that requires symbol resolution and adds no value here (the canonical socket APIs are either
   * {@code java.net} or {@code javax.net} and both produce the same cleartext warning).
   *
   * <p>{@code ServerSocket} is here because a listening socket is the other half of the same
   * cleartext channel: the password read off {@code listener.accept()} travelled in the clear. The
   * TLS counterpart {@code SSLServerSocket} has a different simple name and stays silent.
   */
  private static final List<String> CLEARTEXT_TYPES =
      List.of("Socket", "DatagramSocket", "SocketAddress", "ServerSocket");

  /**
   * Sensitive-var pattern. Matched case-insensitively on local variable names and string literal
   * bodies inside the same enclosing method.
   */
  private static final Pattern SENSITIVE =
      Pattern.compile(
          "(?i)\\b(password|passwd|pwd|secret|api[_-]?key|"
              + "apikey|token|credential|auth|session[_-]?key|"
              + "access[_-]?key|private[_-]?key|ssn|credit[_-]?card|"
              + "cvv|pin)\\b");

  /**
   * The same vocabulary as {@link #SENSITIVE}, spelled the way a camel-case identifier spells it.
   * {@link #SENSITIVE} needs a word boundary on both sides, so it cannot see {@code
   * PasswordAuthentication}, {@code getPassword()} or {@code credentials}; this list is matched
   * token-wise instead (see {@link #mentionsSensitive(String)}).
   */
  private static final List<String> SENSITIVE_TOKENS =
      List.of(
          "password",
          "passwd",
          "pwd",
          "secret",
          "apikey",
          "token",
          "credential",
          "auth",
          "sessionkey",
          "accesskey",
          "privatekey",
          "ssn",
          "creditcard",
          "cvv",
          "pin");

  /** Block and line comments, removed before the token match. */
  private static final Pattern COMMENTS = Pattern.compile("(?s)/\\*.*?\\*/|(?m)//[^\\n]*");

  private static final RuleDef DEFAULT_RULE =
      new RuleDef(
          new RuleId("ast-security-cleartext-socket-usage", "CLEARTEXT_SOCKET_USAGE"),
          "Cleartext socket in a function that handles sensitive data "
              + "(CWE-319); transmits over an unencrypted TCP/UDP channel",
          RuleDef.Severity.MEDIUM,
          RuleDef.Type.SECURITY,
          List.of("CWE-319"),
          "io.github.maijunsec.plumb.style.security.CleartextSocketUsageCheck",
          true,
          List.of("dfa-security-cleartext-socket", "cleartext-socket-usage"));

  @Override
  public String name() {
    return "cleartext-socket-usage";
  }

  @Override
  public void init(StyleContext ctx) {
    // stateless
  }

  @Override
  public void visit(ObjectCreationExpr n, StyleContext ctx) {
    String typeName = n.getType().getNameAsString();
    if (!CLEARTEXT_TYPES.contains(typeName)) return;

    // Walk up to the enclosing method. If we're at
    // the top level (file-level ctor like
    // `new Socket(host, 80)` in a field initializer),
    // bail — those are unusual and the DFA half
    // didn't fire on them either.
    Optional<MethodDeclaration> enclosing = n.findAncestor(MethodDeclaration.class);
    if (enclosing.isEmpty()) return;

    // Sensitive-var heuristic: scan every
    // variable-declaration expression in the method
    // body for a name or RHS literal matching the
    // SENSITIVE pattern. The DFA half used a 2000-char
    // window; this version scopes to the method body
    // (tighter, fewer FPs).
    MethodDeclaration method = enclosing.get();
    String hop = null;
    if (!containsSensitiveRef(method)) {
      // The socket and the sensitive data often sit one call apart: `bad()` holds the password and
      // hands it to `badSink(data)`, or `bad()` opens the socket and reads the password from
      // `badSource()`. One hop inside the same class, both directions, and no further.
      hop = sensitiveNeighbour(method);
      if (hop == null) return;
    }

    int line = n.getBegin().map(p -> p.line).orElse(-1);
    int col = n.getBegin().map(p -> p.column).orElse(-1);
    ctx.report(
        line,
        col,
        DEFAULT_RULE,
        "Cleartext "
            + typeName
            + " at line "
            + line
            + " in a function that also handles sensitive data "
            + "(password / token / PII)"
            + (hop == null ? "" : " -- one call away: " + hop)
            + ". The data is transmitted "
            + "over an unencrypted TCP/UDP channel (CWE-319).",
        RuleDef.Severity.MEDIUM,
        "cleartext-socket: new " + typeName + (hop == null ? "" : " (" + hop + ")"));
  }

  /**
   * One hop inside the enclosing class: a method that CALLS {@code m}, or a method {@code m} CALLS,
   * whose body mentions sensitive data. Returns a short description of the hop, or null.
   *
   * <p>Only unqualified calls and {@code this}-qualified calls count, so {@code other.sink(data)}
   * on another object is not taken for a call into this class. Only one hop: a chain of two
   * intermediates stays silent, because the further the sensitive data is from the socket, the
   * weaker the evidence that this socket carries it.
   */
  private static String sensitiveNeighbour(MethodDeclaration m) {
    Optional<TypeDeclaration> owner = m.findAncestor(TypeDeclaration.class);
    if (owner.isEmpty()) return null;
    List<MethodDeclaration> siblings = owner.get().getMethods();
    String name = m.getNameAsString();

    for (MethodDeclaration other : siblings) {
      if (other == m || !other.getBody().isPresent()) continue;
      if (!callsSelf(other, name)) continue;
      if (containsSensitiveRef(other)) return "caller " + other.getNameAsString() + "()";
    }

    if (m.getBody().isPresent()) {
      for (MethodCallExpr call : m.getBody().get().findAll(MethodCallExpr.class)) {
        if (!isSelfCall(call)) continue;
        for (MethodDeclaration other : siblings) {
          if (other == m) continue;
          if (!other.getNameAsString().equals(call.getNameAsString())) continue;
          if (containsSensitiveRef(other)) return "callee " + other.getNameAsString() + "()";
        }
      }
    }
    return null;
  }

  /** Does {@code caller} call the method called {@code name} on itself? */
  private static boolean callsSelf(MethodDeclaration caller, String name) {
    for (MethodCallExpr call : caller.getBody().get().findAll(MethodCallExpr.class)) {
      if (isSelfCall(call) && call.getNameAsString().equals(name)) return true;
    }
    return false;
  }

  private static boolean isSelfCall(MethodCallExpr call) {
    if (call.getScope().isEmpty()) return true;
    return call.getScope().get().isThisExpr();
  }

  /**
   * Look at every statement in the method body for a local variable whose name or string-literal
   * RHS mentions sensitive data.
   */
  private static boolean containsSensitiveRef(MethodDeclaration m) {
    if (!m.getBody().isPresent()) return false;
    for (Statement st : m.getBody().get().getStatements()) {
      for (VariableDeclarationExpr vde : st.findAll(VariableDeclarationExpr.class)) {
        for (var v : vde.getVariables()) {
          if (mentionsSensitive(v.getNameAsString())) {
            return true;
          }
          Expression init = v.getInitializer().orElse(null);
          if (init != null) {
            if (mentionsSensitive(init.toString())) return true;
          }
        }
      }
      // Also walk expression statements that might
      // hold a string literal with sensitive text.
      if (st instanceof ExpressionStmt) {
        if (mentionsSensitive(st.toString())) return true;
      }
    }
    return false;
  }

  /**
   * Does this text mention sensitive data? Two questions, and either one is enough.
   *
   * <p>The first is the original {@link #SENSITIVE} regex, which needs a word boundary on both
   * sides. It answers for {@code password}, {@code api_key}, {@code API-KEY} and the like.
   *
   * <p>The second is a token match, for the camel-case spellings the regex cannot see: {@code
   * PasswordAuthentication}, {@code getPassword()}, {@code credentials}, {@code sessionKey}. The
   * text is cut into words (runs of letters and digits), each word into camel / digit tokens, and a
   * sensitive word counts only when it starts on a token start and ends on a token end -- or one
   * character short of it when that character is a plural {@code s}. That is what keeps {@code
   * author} (auth + "or"), {@code ping} (pin + "g"), {@code spinning} (pin inside a token) and
   * {@code tokenizer} (token + "izer") out, while {@code credentials} and {@code passwords} come
   * in. A match never spans two words, so {@code access, key} is not {@code accessKey}. Comments
   * are removed first: a comment is not code, and a comment that happens to say "password" must not
   * decide the finding.
   */
  private static boolean mentionsSensitive(String text) {
    if (text == null || text.isEmpty()) return false;
    if (SENSITIVE.matcher(text).find()) return true;
    return tokenMentions(COMMENTS.matcher(text).replaceAll(" "));
  }

  private static boolean tokenMentions(String text) {
    int n = text.length();
    int i = 0;
    while (i < n) {
      if (!Character.isLetterOrDigit(text.charAt(i))) {
        i++;
        continue;
      }
      int from = i;
      while (i < n && Character.isLetterOrDigit(text.charAt(i))) i++;
      if (wordMentions(text, from, i)) return true;
    }
    return false;
  }

  /** One word (a run of letters and digits): does a sensitive word cover whole tokens of it? */
  private static boolean wordMentions(String text, int from, int to) {
    int len = to - from;
    char[] norm = new char[len];
    boolean[] tokenStart = new boolean[len + 1];
    boolean[] tokenEnd = new boolean[len + 1];
    for (int k = 0; k < len; k++) {
      char c = text.charAt(from + k);
      norm[k] = Character.toLowerCase(c);
      boolean boundary =
          k == 0 || tokenBoundary(text.charAt(from + k - 1), c, at(text, from + k + 1, to));
      tokenStart[k] = boundary;
      tokenEnd[k] = boundary;
    }
    tokenEnd[len] = true;
    String word = new String(norm);
    for (String sensitive : SENSITIVE_TOKENS) {
      int at = word.indexOf(sensitive);
      while (at >= 0) {
        int end = at + sensitive.length();
        if (tokenStart[at]
            && (tokenEnd[end] || (end < len && word.charAt(end) == 's' && tokenEnd[end + 1]))) {
          return true;
        }
        at = word.indexOf(sensitive, at + 1);
      }
    }
    return false;
  }

  private static char at(String text, int index, int limit) {
    return index < limit ? text.charAt(index) : '\0';
  }

  /**
   * Is there a token boundary between {@code prev} and {@code cur}? Camel humps and letter / digit
   * changes are boundaries; {@code next} is needed for the {@code SSL|Socket} split, where an
   * upper-case run is followed by a lower-case tail.
   */
  private static boolean tokenBoundary(char prev, char cur, char next) {
    boolean prevDigit = Character.isDigit(prev);
    boolean curDigit = Character.isDigit(cur);
    if (prevDigit != curDigit) return true;
    if (Character.isLowerCase(prev) && Character.isUpperCase(cur)) return true;
    return Character.isUpperCase(prev) && Character.isUpperCase(cur) && Character.isLowerCase(next);
  }
}
