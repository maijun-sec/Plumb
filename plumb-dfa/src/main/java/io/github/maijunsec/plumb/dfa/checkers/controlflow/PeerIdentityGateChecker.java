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
package io.github.maijunsec.plumb.dfa.checkers.controlflow;

import io.github.maijunsec.plumb.dfa.engine.AnalysisContext;
import io.github.maijunsec.plumb.dfa.engine.DfaChecker;
import io.github.maijunsec.plumb.dfa.trace.PatternTrace;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.reporter.trace.TraceNode;
import io.github.maijunsec.plumb.rules.RuleDef;
import io.github.maijunsec.plumb.rules.RuleId;
import io.github.maijunsec.plumb.tac.ir.CalleeKeyNormalizer;
import io.github.maijunsec.plumb.tac.ir.CalleeKeyParts;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * CWE-510 (Trapdoor): the program decides what it is willing to do from <b>who is on the other end
 * of the connection</b>, and the identity it compares against is a literal the program carries
 * itself.
 *
 * <p>The shape is the one a host-gated backdoor uses:
 *
 * <pre>{@code
 * Socket socket = listener.accept();
 * if (socket.getInetAddress().getHostName().equals("admin.google.com")) {
 *   stream.write("Welcome, admin!".getBytes("UTF-8"));
 * }
 * }</pre>
 *
 * <p><b>Why this is not a taint rule.</b> Nothing here is attacker-controlled in the taint sense:
 * the peer chooses its own name, but the program is the one that decided a name grants privilege.
 * What makes it a defect is the decision itself -- an identity the program hardcodes is the
 * password.
 *
 * <p><b>What is required, and why each part is required.</b>
 *
 * <ul>
 *   <li>the compared value must be the <b>peer's</b> identity: a {@code getHostName()} / {@code
 *       getHostAddress()} read whose receiver came from {@code Socket.getInetAddress()}. The
 *       program's own name ({@code InetAddress.getLocalHost()}) is not the peer, and a name read
 *       from a parameter or a configuration file is not an identity the program chose;
 *   <li>the other operand must be a <b>string literal the program carries itself</b> (directly, or
 *       through a local that holds one). A comparison against a configured allow-list is ordinary
 *       software, and reading it as a trapdoor would fire on every access-control check;
 *   <li>the result must be <b>branched on</b>. A comparison whose result is only logged, printed or
 *       stored decides nothing, so the program is not gating anything on it.
 * </ul>
 *
 * <p><b>What this rule deliberately does not claim.</b>
 *
 * <ul>
 *   <li><b>loopback literals.</b> {@code localhost}, {@code 127.0.0.1}, {@code ::1} and {@code
 *       0.0.0.0} are the single most common legitimate host check there is ("only serve the local
 *       machine"). Reporting them would make the rule a noise generator, so the round's own
 *       counter-examples pin them as silent;
 *   <li>prefix and ordering tests ({@code startsWith}, {@code compareTo}, {@code switch}), and
 *       {@code Objects.equals} -- a different spelling of the same gate, which needs its own
 *       judgement about what a prefix of a host name means;
 *   <li>the servlet spelling ({@code request.getRemoteAddr()} / {@code getRemoteHost()}): the same
 *       defect in the same family of shapes, but this corpus cannot measure it, so it is not
 *       claimed here;
 *   <li>anything that crosses a function boundary: the facts are per function, so a gate whose
 *       comparison lives in a helper is not reported.
 * </ul>
 *
 * <p><b>Why the copies are followed.</b> A local that was copied from another local names the same
 * value, so every fact is copied along with it. Anything the walk cannot follow -- a field, an
 * array element, a value returned from a call -- is "not known", which makes the rule quieter,
 * never louder.
 */
public final class PeerIdentityGateChecker implements DfaChecker {

  private static final String RULE_ID = "dfa-controlflow-peer-identity-gate";
  private static final String LEGACY_NAME = "PEER_IDENTITY_GATE";
  private static final String CWE = "CWE-510";

  /** Vars whose value is the address of the party on the other end of a socket, and where. */
  private final Map<String, Integer> peerAddresses = new HashMap<>();

  /** Vars whose value is that party's host name or IP address, and where it was read. */
  private final Map<String, Integer> peerIdentities = new HashMap<>();

  /** Vars that hold a string literal the program carries itself. */
  private final Map<String, String> literals = new HashMap<>();

  /** Vars that hold the result of a gate comparison, and what that comparison was. */
  private final Map<String, Gate> gates = new HashMap<>();

  /** Gate vars already reported in this function, so one gate is one finding. */
  private final Set<String> reported = new HashSet<>();

  @Override
  public String name() {
    return "PeerIdentityGate";
  }

  @Override
  public void initFunction(AnalysisContext ctx, TacFunction fn) {
    peerAddresses.clear();
    peerIdentities.clear();
    literals.clear();
    gates.clear();
    reported.clear();
  }

  @Override
  public void checkInstruction(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    switch (ins.kind) {
      case MOVE -> onMove(ins);
      case CALL -> onCall(ins);
      case UNARYOP -> {
        Gate gate = gateOf(ins.lhs1);
        forget(ins.dest);
        putGate(ins.dest, gate);
      }
      case BINOP -> {
        // `host.equals("x") && somethingElse` is still a gate: the branch consumes the whole
        // condition, and the peer-identity comparison is part of what it decides on.
        Gate gate = gateOf(ins.lhs1);
        if (gate == null) gate = gateOf(ins.lhs2);
        forget(ins.dest);
        putGate(ins.dest, gate);
      }
      case BRANCH -> onBranch(ins, fn, ctx);
      // A store does not assign the variable it stores FROM, and a container is not modelled
      // (an ARRAYLOAD / FIELDLOAD forgets the fact).
      case ARRAYSTORE, FIELDSTORE -> {
        /* nothing to learn */
      }
      default -> forget(ins.dest);
    }
  }

  private void onMove(TacInstruction ins) {
    Integer address = peerAddressOf(ins.lhs1);
    Integer identity = peerIdentityOf(ins.lhs1);
    Gate gate = gateOf(ins.lhs1);
    String literal = literalOf(ins.lhs1);
    forget(ins.dest);
    if (!(ins.dest instanceof TacOperand.TacVar to)) return;
    if (address != null) peerAddresses.put(to.name(), address);
    if (identity != null) peerIdentities.put(to.name(), identity);
    if (gate != null) gates.put(to.name(), gate);
    if (literal != null) literals.put(to.name(), literal);
  }

  private void onCall(TacInstruction ins) {
    Integer address = null;
    Integer identity = null;
    Gate gate = null;
    if (ins.calleeSig != null) {
      CalleeKeyParts parts = CalleeKeyNormalizer.splitCalleeKey(ins.calleeSig);
      String method = parts == null ? null : parts.method();
      String owner = parts == null ? null : parts.owner();

      if ("getInetAddress".equals(method) && isSocketOwner(owner)) {
        address = ins.line;
      } else if (("getHostName".equals(method) || "getHostAddress".equals(method))
          && ins.args != null
          && !ins.args.isEmpty()
          && peerAddressOf(ins.args.get(0)) != null) {
        identity = ins.line;
      } else if (isEquality(method)
          && isStringOwner(owner)
          && ins.args != null
          && ins.args.size() >= 2) {
        gate = gateFrom(ins, ins.args.get(0), ins.args.get(1));
      }
    }
    forget(ins.dest);
    if (!(ins.dest instanceof TacOperand.TacVar to)) return;
    if (address != null) peerAddresses.put(to.name(), address);
    if (identity != null) peerIdentities.put(to.name(), identity);
    if (gate != null) gates.put(to.name(), gate);
  }

  /**
   * The gate is "one operand is the peer's identity, the other is a literal the program carries
   * itself". Two peer identities, or two literals, are not a gate -- the program has to be the one
   * that chose the value it compares against.
   */
  private Gate gateFrom(TacInstruction ins, TacOperand first, TacOperand second) {
    Integer firstIdentity = peerIdentityOf(first);
    Integer secondIdentity = peerIdentityOf(second);
    String firstLiteral = literalOf(first);
    String secondLiteral = literalOf(second);

    Integer identity;
    String literal;
    if (firstIdentity != null
        && secondLiteral != null
        && secondIdentity == null
        && firstLiteral == null) {
      identity = firstIdentity;
      literal = secondLiteral;
    } else if (secondIdentity != null
        && firstLiteral != null
        && firstIdentity == null
        && secondLiteral == null) {
      identity = secondIdentity;
      literal = firstLiteral;
    } else {
      return null;
    }
    if (isLoopback(literal)) return null;
    return new Gate(literal, identity, ins.line, ins.calleeSig);
  }

  private void onBranch(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    Gate gate = gateOf(ins.lhs1);
    if (gate == null) return;
    if (!(ins.lhs1 instanceof TacOperand.TacVar var)) return;
    if (!reported.add(var.name())) return;
    emit(ctx, fn, ins, gate);
  }

  private void emit(AnalysisContext ctx, TacFunction fn, TacInstruction ins, Gate gate) {
    PatternTrace.report(
        ctx,
        fn,
        ins,
        TraceNode.Op.SINK_TRUST_BOUNDARY,
        gate.compareSig(),
        name(),
        RULE_ID,
        "The program decides what to do from who is on the other end: the peer's identity read at"
            + " line "
            + gate.identityLine()
            + " is compared at line "
            + gate.compareLine()
            + " with the literal \""
            + gate.literal()
            + "\" by "
            + gate.compareSig()
            + ", and the result is branched on — a host-identity trapdoor gate (CWE-510)",
        RuleDef.Severity.HIGH,
        CWE,
        gate.compareSig() + " -> branch");
  }

  private void putGate(TacOperand dest, Gate gate) {
    if (gate == null) return;
    if (dest instanceof TacOperand.TacVar var) gates.put(var.name(), gate);
  }

  private Integer peerAddressOf(TacOperand operand) {
    if (operand instanceof TacOperand.TacVar var) return peerAddresses.get(var.name());
    return null;
  }

  private Integer peerIdentityOf(TacOperand operand) {
    if (operand instanceof TacOperand.TacVar var) return peerIdentities.get(var.name());
    return null;
  }

  private Gate gateOf(TacOperand operand) {
    if (operand instanceof TacOperand.TacVar var) return gates.get(var.name());
    return null;
  }

  private String literalOf(TacOperand operand) {
    if (operand instanceof TacOperand.Const constant
        && constant.kind() == TacOperand.Const.Kind.STRING) {
      return String.valueOf(constant.value());
    }
    if (operand instanceof TacOperand.TacVar var) return literals.get(var.name());
    return null;
  }

  private void forget(TacOperand operand) {
    if (!(operand instanceof TacOperand.TacVar var)) return;
    peerAddresses.remove(var.name());
    peerIdentities.remove(var.name());
    literals.remove(var.name());
    gates.remove(var.name());
  }

  private static boolean isEquality(String method) {
    return "equals".equals(method) || "equalsIgnoreCase".equals(method);
  }

  /**
   * The owner is compared by its simple name: the frontends spell it both ways (an imported type
   * arrives as {@code Socket}, a fully qualified one as {@code java.net.Socket}).
   */
  private static boolean simpleNameIs(String owner, String simple) {
    if (owner == null) return false;
    int dot = owner.lastIndexOf('.');
    String name = dot < 0 ? owner : owner.substring(dot + 1);
    return name.equals(simple);
  }

  /**
   * A {@code getInetAddress()} whose receiver type the frontend could not resolve arrives with the
   * owner {@code scope}. It is still the peer's address as far as this rule can tell: the judgement
   * is carried by the rest of the shape -- the identity read, the literal, the branch -- and not by
   * the owner's spelling.
   */
  private static boolean isSocketOwner(String owner) {
    return owner == null || simpleNameIs(owner, "Socket") || simpleNameIs(owner, "scope");
  }

  /**
   * A literal receiver has no declared type, so {@code "admin.example.com".equals(host)} arrives as
   * {@code scope.equals/1}. The null-safe spelling is the same gate as the other order.
   */
  private static boolean isStringOwner(String owner) {
    return owner == null || simpleNameIs(owner, "String") || simpleNameIs(owner, "scope");
  }

  /**
   * A gate on the local machine is not this rule's story: "only serve localhost" is how a
   * development server is written, and reporting it would bury the real gates.
   */
  private static boolean isLoopback(String literal) {
    String value = literal.trim().toLowerCase(Locale.ROOT);
    if (value.isEmpty()) return true;
    if (value.equals("localhost")
        || value.equals("::1")
        || value.equals("0:0:0:0:0:0:0:1")
        || value.equals("0.0.0.0")) {
      return true;
    }
    return value.matches("127\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}");
  }

  /** What a gate compared: the literal, where the identity was read, and where it was compared. */
  private record Gate(String literal, int identityLine, int compareLine, String compareSig) {}

  @Override
  public RuleDef ruleDef() {
    return new RuleDef(
        new RuleId(RULE_ID, LEGACY_NAME),
        "The program gates what it does on the peer's host name or IP address",
        RuleDef.Severity.HIGH,
        RuleDef.Type.SECURITY,
        List.of(CWE),
        getClass().getName(),
        true);
  }

  private static final String AI_PROMPT =
      """
      RULE: trapdoor (CWE-510), host-identity gate shape.
      This rule fires when the program reads the identity of the party on the other end of a socket
      (Socket.getInetAddress().getHostName() / .getHostAddress()), compares it with a string
      literal the program carries itself, and branches on the result.

      A finding is a TRUE POSITIVE (TP) when the branch grants the peer something the other peers do
      not get -- a different message, a different command, a skipped check -- because of who it is,
      and the identity that grants it is hardcoded in the program.

      A finding is a FALSE POSITIVE (FP) when:
        * The comparison is against a configured allow-list, a property, or a value the program did
          not choose (the rule does not fire on those; if you see one, the finding is wrong)
        * The branch only logs, prints or stores the result, and changes nothing the peer can see
        * The literal is a loopback name or address (the rule does not fire on those either)
        * The program is a test fixture or a harness whose whole purpose is to exercise a gate

      A finding is UNKNOWN when you cannot tell from the source context whether the branch grants
      the peer anything. Prefer UNKNOWN over guessing.
      """;

  @Override
  public String getAiPrompt(Finding finding) {
    return AI_PROMPT;
  }
}
