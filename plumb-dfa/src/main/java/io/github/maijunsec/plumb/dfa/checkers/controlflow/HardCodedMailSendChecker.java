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
import java.util.Map;
import java.util.Set;

/**
 * CWE-506 (Embedded Malicious Code): the program sends an e-mail to an address it carries itself.
 *
 * <p>The shape is the one a mail-backdoor uses:
 *
 * <pre>{@code
 * Message message = new MimeMessage(session);
 * message.setFrom(new InternetAddress("sender@example.com"));
 * message.addRecipient(Message.RecipientType.TO, new InternetAddress("recipient@example.com"));
 * Transport.send(message);
 * }</pre>
 *
 * <p><b>Why this is not the injection rule.</b> The addresses are not chosen by anyone outside the
 * program: they are literals in the source. The defect is that the program can send mail at all, to
 * a destination nobody configured -- a capability the user did not ask for.
 *
 * <p><b>What is required, and why each part is required.</b>
 *
 * <ul>
 *   <li>the message must have been given <b>at least one address</b>, and <b>every</b> address must
 *       be provably the program's own literal. An address that comes from a parameter, a field, a
 *       properties file or a call the engine cannot see inside is NOT a hardcoded destination -- an
 *       application that mails its users is ordinary software, and reading it as a backdoor would
 *       be a false positive on every mail feature ever written;
 *   <li>at least one of those addresses must be a <b>recipient</b>. A message with only a sender is
 *       not going anywhere;
 *   <li>the message must reach {@code Transport.send} (or {@code sendMessage}).
 * </ul>
 *
 * <p><b>Why "unknown" spoils the message.</b> The rule tracks a message, not an address: one
 * address the engine cannot prove literal is enough to stop the report. That direction is the safe
 * one -- an unknown address can only make the rule silent, never make it fire.
 *
 * <p><b>What is deliberately NOT modelled.</b> The state lives on the variable, so a message that
 * is passed to another function and sent there is not reported, and an address array that was
 * filled somewhere else counts as unknown. Both limits make the rule quieter, never louder.
 */
public final class HardCodedMailSendChecker implements DfaChecker {

  private static final String RULE_ID = "dfa-controlflow-hardcoded-mail-send";
  private static final String LEGACY_NAME = "HARDCODED_MAIL_SEND";
  private static final String CWE = "CWE-506";

  /** Vars whose value is a literal, or is computed from literals alone. */
  private final Set<String> constVars = new HashSet<>();

  /** Vars that hold a mail address; the flag says whether the address is provably a literal. */
  private final Map<String, Boolean> addressVars = new HashMap<>();

  /** Arrays of addresses built in this function: how many elements, and whether all are literal. */
  private final Map<String, AddressArray> addressArrays = new HashMap<>();

  /** Vars that hold a message, and what has been done to it. */
  private final Map<String, MailState> messages = new HashMap<>();

  @Override
  public String name() {
    return "HardCodedMailSend";
  }

  @Override
  public void initFunction(AnalysisContext ctx, TacFunction fn) {
    constVars.clear();
    addressVars.clear();
    addressArrays.clear();
    messages.clear();
  }

  @Override
  public void checkInstruction(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    switch (ins.kind) {
      case MOVE -> onMove(ins);
      case BINOP -> assign(ins.dest, isConst(ins.lhs1) && isConst(ins.lhs2));
      case UNARYOP -> assign(ins.dest, isConst(ins.lhs1));
      case NEW -> onNew(ins);
      case NEWARRAY -> {
        clearVar(ins.dest);
        if (ins.dest instanceof TacOperand.TacVar var) {
          addressArrays.put(var.name(), new AddressArray());
        }
      }
      case ARRAYSTORE -> onArrayStore(ins);
      case CALL -> onCall(ins, fn, ctx);
      // A field store does not assign the variable it stores FROM, and a field is not modelled.
      case FIELDSTORE -> {
        /* nothing to learn */
      }
      default -> clearVar(ins.dest);
    }
  }

  private void onMove(TacInstruction ins) {
    TacOperand dest = ins.dest;
    TacOperand src = ins.lhs1;
    clearVar(dest);
    if (!(dest instanceof TacOperand.TacVar to)) return;
    if (src instanceof TacOperand.Const) {
      constVars.add(to.name());
      return;
    }
    if (!(src instanceof TacOperand.TacVar from)) return;
    String fromName = from.name();
    if (constVars.contains(fromName)) constVars.add(to.name());
    Boolean literal = addressVars.get(fromName);
    if (literal != null) addressVars.put(to.name(), literal);
    // The copy names the SAME array / message object, so both names share one state.
    AddressArray array = addressArrays.get(fromName);
    if (array != null) addressArrays.put(to.name(), array);
    MailState state = messages.get(fromName);
    if (state != null) messages.put(to.name(), state);
  }

  /** A constructor call: the only way this walk learns that a value is an address. */
  private void onNew(TacInstruction ins) {
    clearVar(ins.dest);
    if (!(ins.dest instanceof TacOperand.TacVar var)) return;
    if (ins.calleeSig == null) return;
    CalleeKeyParts parts = CalleeKeyNormalizer.splitCalleeKey(ins.calleeSig);
    if (parts == null || !isAddressType(parts.owner())) return;
    addressVars.put(var.name(), allConst(ins.args));
  }

  private void onArrayStore(TacInstruction ins) {
    if (!(ins.lhs1 instanceof TacOperand.TacVar base)) return;
    AddressArray array = addressArrays.get(base.name());
    if (array == null) return;
    array.elements++;
    if (!isLiteralAddress(ins.dest)) array.allLiteral = false;
  }

  private void onCall(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    if (ins.calleeSig == null) {
      clearVar(ins.dest);
      return;
    }
    CalleeKeyParts parts = CalleeKeyNormalizer.splitCalleeKey(ins.calleeSig);
    String method = parts == null ? null : parts.method();
    String owner = parts == null ? null : parts.owner();

    if (method != null && isMessageType(owner)) {
      noteAddressSetting(ins, method);
    }
    if (method != null && isTransportSend(method, owner)) {
      reportIfHardCoded(ins, fn, ctx);
    }

    clearVar(ins.dest);
    if ("parse".equals(method)
        && isAddressType(owner)
        && ins.dest instanceof TacOperand.TacVar var) {
      // InternetAddress.parse(...) builds addresses the engine cannot read back: never a literal.
      addressVars.put(var.name(), Boolean.FALSE);
    }
  }

  /**
   * Records what an address-setting call did to the message it was called on.
   *
   * <p>The address operand is found by POSITION, not by type: {@code addRecipient} takes the
   * recipient type in between, and reading the type operand as an address would spoil every
   * message.
   */
  private void noteAddressSetting(TacInstruction ins, String method) {
    if (ins.args == null || ins.args.isEmpty()) return;
    if (!(ins.args.get(0) instanceof TacOperand.TacVar receiver)) return;
    int addressIndex = addressOperandIndex(method, ins.args.size());
    if (addressIndex < 0) return;
    MailState state = messages.computeIfAbsent(receiver.name(), key -> new MailState());
    if (state.addresses == 0) state.firstAddressLine = ins.line;
    state.addresses++;
    if (!isLiteralAddress(ins.args.get(addressIndex))) state.allLiteral = false;
    if (isRecipientMethod(method)) state.hasRecipient = true;
  }

  private void reportIfHardCoded(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    if (ins.args == null || ins.args.size() < 2) return;
    // args[0] is the class holder of the static send, or the transport of the instance one.
    if (!(ins.args.get(1) instanceof TacOperand.TacVar message)) return;
    MailState state = messages.get(message.name());
    if (state == null || state.addresses == 0 || !state.allLiteral || !state.hasRecipient) return;
    emit(ctx, fn, ins, state);
  }

  private void emit(AnalysisContext ctx, TacFunction fn, TacInstruction ins, MailState state) {
    PatternTrace.report(
        ctx,
        fn,
        ins,
        TraceNode.Op.SINK_NETWORK,
        ins.calleeSig,
        name(),
        RULE_ID,
        "An e-mail is sent by "
            + ins.calleeSig
            + " to "
            + state.addresses
            + " address(es) the program carries itself (first set at line "
            + state.firstAddressLine
            + ") — a mail capability nobody configured (CWE-506)",
        RuleDef.Severity.MEDIUM,
        CWE,
        "InternetAddress(literal) -> " + ins.calleeSig);
  }

  private static int addressOperandIndex(String method, int argCount) {
    return switch (method) {
      case "setFrom", "setReplyTo" -> argCount >= 2 ? 1 : -1;
      case "addRecipient", "setRecipients", "addRecipients" -> argCount >= 3 ? 2 : -1;
      default -> -1;
    };
  }

  private static boolean isRecipientMethod(String method) {
    return "addRecipient".equals(method)
        || "setRecipients".equals(method)
        || "addRecipients".equals(method);
  }

  private static boolean isTransportSend(String method, String owner) {
    return ("send".equals(method) || "sendMessage".equals(method)) && isType(owner, "Transport");
  }

  /**
   * Whether an operand in an address position is provably an address the program itself carries.
   * Anything the walk has not seen being built is NOT literal.
   */
  private boolean isLiteralAddress(TacOperand operand) {
    if (operand instanceof TacOperand.Const constant) {
      return constant.kind() == TacOperand.Const.Kind.STRING;
    }
    if (operand instanceof TacOperand.TacVar var) {
      Boolean literal = addressVars.get(var.name());
      if (literal != null) return literal;
      AddressArray array = addressArrays.get(var.name());
      return array != null && array.elements > 0 && array.allLiteral;
    }
    return false;
  }

  private void assign(TacOperand dest, boolean constant) {
    clearVar(dest);
    if (constant && dest instanceof TacOperand.TacVar var) constVars.add(var.name());
  }

  private boolean isConst(TacOperand operand) {
    if (operand instanceof TacOperand.Const) return true;
    if (operand instanceof TacOperand.TacVar var) return constVars.contains(var.name());
    return false;
  }

  /** A constructor with no arguments says nothing about where the address came from. */
  private boolean allConst(List<TacOperand> args) {
    if (args == null || args.isEmpty()) return false;
    for (TacOperand arg : args) {
      if (!isConst(arg)) return false;
    }
    return true;
  }

  private void clearVar(TacOperand operand) {
    if (!(operand instanceof TacOperand.TacVar var)) return;
    String name = var.name();
    constVars.remove(name);
    addressVars.remove(name);
    addressArrays.remove(name);
    messages.remove(name);
  }

  private static boolean isMessageType(String owner) {
    return simpleName(owner).endsWith("Message");
  }

  private static boolean isAddressType(String owner) {
    return simpleName(owner).endsWith("Address");
  }

  private static boolean isType(String owner, String simple) {
    return simpleName(owner).equals(simple);
  }

  private static String simpleName(String owner) {
    if (owner == null) return "";
    int dot = owner.lastIndexOf('.');
    return dot < 0 ? owner : owner.substring(dot + 1);
  }

  /** What has been done to one message object. */
  private static final class MailState {
    int addresses;
    int firstAddressLine;
    boolean allLiteral = true;
    boolean hasRecipient;
  }

  /** What has been stored into one address array built in this function. */
  private static final class AddressArray {
    int elements;
    boolean allLiteral = true;
  }

  @Override
  public RuleDef ruleDef() {
    return new RuleDef(
        new RuleId(RULE_ID, LEGACY_NAME),
        "The program sends an e-mail to an address it carries itself",
        RuleDef.Severity.MEDIUM,
        RuleDef.Type.SECURITY,
        List.of(CWE),
        getClass().getName(),
        true);
  }

  private static final String AI_PROMPT =
      """
      RULE: embedded malicious code (CWE-506), hardcoded-mail shape.
      This rule fires when a message whose addresses are ALL literals in the source is sent through
      javax.mail.Transport.

      A finding is a TRUE POSITIVE (TP) when the program sends mail to a destination that is fixed in
      the source and nothing in the surrounding code says the user or the deployment configured it.

      A finding is a FALSE POSITIVE (FP) when:
        * An address comes from configuration, a database, a request or a parameter (the rule does
          not fire on those; if you see one, the finding is wrong)
        * The program is a mail client, a notifier or a test harness whose job is to send mail
        * The send is dead code that never runs

      A finding is UNKNOWN when you cannot tell from the source context whether the destination is
      the program's own. Prefer UNKNOWN over guessing.
      """;

  @Override
  public String getAiPrompt(Finding finding) {
    return AI_PROMPT;
  }
}
