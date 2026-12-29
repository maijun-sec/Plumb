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
import io.github.maijunsec.plumb.dfa.summary.FunctionSummary;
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
 * CWE-506 (Embedded Malicious Code): a payload the program carries in an ENCODED form is decoded
 * and then run as a command.
 *
 * <p>The shape is the one a backdoor uses to hide what it runs:
 *
 * <pre>{@code
 * String encodedPayload = "Y2FsYy5leGU=";          // the command, base64
 * Runtime.getRuntime().exec(new String(Base64.decodeBase64(encodedPayload), "UTF-8"));
 * }</pre>
 *
 * <p><b>Why this is not the command-injection rule.</b> Nothing outside the program reaches that
 * sink: the payload is a literal the program itself carries. The taint rules answer "can the
 * attacker choose this command?", and here the answer is no -- the defect is that the program chose
 * it, and hid the choice. That is what makes it embedded malicious code rather than injection.
 *
 * <p><b>What is required, and why each part is required.</b>
 *
 * <ul>
 *   <li>the value handed to the decoder must be <b>provably constant</b> -- every operand that
 *       reaches it is a literal or is computed from literals alone. A decoder whose input is a
 *       parameter, a field, or the result of a call the engine cannot see inside is NOT a hardcoded
 *       payload, and reading it as one would report command injection as embedded code;
 *   <li>the decoder must be one that <b>hides</b> its input (base64, hex, a cipher);
 *   <li>the decoded value must reach a call that <b>runs a program</b>.
 * </ul>
 *
 * <p><b>Why "provably constant" is a lattice and not a flag.</b> A variable that holds a literal is
 * constant; so is a variable computed from constant variables only. Anything the engine cannot see
 * through -- a parameter, a field read, an unmodelled call -- is NOT constant, and a variable that
 * mixes a constant with an unknown one is not constant either. That direction is the safe one: an
 * unknown value can only make the rule silent, never make it fire.
 *
 * <p><b>Scope.</b> The facts are per function, so a payload that is decoded in one function and
 * executed in another is not reported. That is a deliberate limit of this round: the shapes this
 * rule was written against keep the decode and the execution in one method, and a cross-function
 * version would need the summary machinery rather than a second copy of this walk.
 */
public final class EmbeddedPayloadExecChecker implements DfaChecker {

  private static final String RULE_ID = "dfa-controlflow-embedded-payload-exec";
  private static final String LEGACY_NAME = "EMBEDDED_PAYLOAD_EXEC";
  private static final String CWE = "CWE-506";

  /** The sink family the catalogue uses for "this call runs a program". */
  private static final String SINK_FAMILY = "command.sinks";

  /**
   * The methods that turn an encoded blob back into the bytes it hides. The name alone is enough
   * for the two base64 spellings -- no other API is called that -- while {@code decode} and {@code
   * doFinal} are common enough that the OWNER has to say which one it is.
   */
  private static final Set<String> DECODER_METHODS = Set.of("decodeBase64", "parseBase64Binary");

  /** Owner-qualified decoders: the method name is too common to stand alone. */
  private static final Set<String> BASE64_OWNER_METHODS = Set.of("decode");

  private static final Set<String> CIPHER_OWNER_METHODS = Set.of("doFinal");

  /**
   * The calls that only reshape a value: the result is decided by the arguments alone, so a
   * constant argument makes a constant result. A call that is NOT on this list is opaque -- its
   * result is unknown, which is the safe answer.
   */
  private static final Set<String> PASSTHROUGH_METHODS =
      Set.of(
          "getBytes",
          "toCharArray",
          "charAt",
          "substring",
          "trim",
          "concat",
          "toString",
          "valueOf",
          "length",
          "digit",
          "toLowerCase",
          "toUpperCase",
          "intern",
          "replace");

  /** Vars whose value is decided by literals alone. */
  private final Set<String> constVars = new HashSet<>();

  /** Vars holding the output of a decoder; the value is the decoder that produced it. */
  private final Map<String, String> decodedVars = new HashMap<>();

  /** The line the decoder call that produced a decoded var sits on. */
  private final Map<String, Integer> decodedLine = new HashMap<>();

  @Override
  public String name() {
    return "EmbeddedPayloadExec";
  }

  @Override
  public void initFunction(AnalysisContext ctx, TacFunction fn) {
    constVars.clear();
    decodedVars.clear();
    decodedLine.clear();
  }

  @Override
  public void checkInstruction(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    switch (ins.kind) {
      case MOVE -> {
        String decoded = decodedLabelOf(ins.lhs1);
        assign(ins.dest, isConst(ins.lhs1), decoded, ins.line);
      }
      case BINOP -> {
        boolean constant = isConst(ins.lhs1) && isConst(ins.lhs2);
        String decoded = decodedLabelOf(ins.lhs1);
        if (decoded == null) decoded = decodedLabelOf(ins.lhs2);
        assign(ins.dest, constant, decoded, ins.line);
      }
      case UNARYOP -> assign(ins.dest, isConst(ins.lhs1), decodedLabelOf(ins.lhs1), ins.line);
      case NEW -> assign(ins.dest, allConst(ins.args, 0), firstDecoded(ins.args), ins.line);
      case NEWARRAY -> assign(ins.dest, isConst(ins.lhs1), null, ins.line);
      case ARRAYLOAD -> assign(ins.dest, isConst(ins.lhs1), decodedLabelOf(ins.lhs1), ins.line);
      case ARRAYSTORE -> onArrayStore(ins);
      case CALL -> onCall(ins, fn, ctx);
      default -> {
        /* nothing to learn from a branch, a label or a jump */
      }
    }
  }

  @Override
  public FunctionSummary summarizeFunction(AnalysisContext ctx, TacFunction fn) {
    return FunctionSummary.empty();
  }

  /**
   * A stored element can only take the array's constant fact AWAY: an array whose element is
   * unknown no longer holds only constants. An array that was never known to be constant is not
   * promoted by a constant element -- the other elements are unknown, and this walk does not model
   * per-element state.
   */
  private void onArrayStore(TacInstruction ins) {
    if (!(ins.lhs1 instanceof TacOperand.TacVar base)) return;
    if (isConst(ins.dest)) return;
    constVars.remove(base.name());
    decodedVars.remove(base.name());
    decodedLine.remove(base.name());
  }

  private void onCall(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    if (ins.calleeSig == null) return;
    checkSink(ins, fn, ctx);

    CalleeKeyParts parts = CalleeKeyNormalizer.splitCalleeKey(ins.calleeSig);
    String method = parts == null ? null : parts.method();
    String owner = parts == null ? null : parts.owner();

    if (method != null && isDecoder(method, owner) && decodesAConstant(ins.args)) {
      assign(ins.dest, false, method, ins.line);
      return;
    }
    if (method != null && PASSTHROUGH_METHODS.contains(method)) {
      assign(ins.dest, allConst(ins.args, 0), firstDecoded(ins.args), ins.line);
      return;
    }
    // The engine cannot see inside this call, so its result is unknown.
    assign(ins.dest, false, null, ins.line);
  }

  /**
   * Whether the decoder was handed something the program itself carries.
   *
   * <p>The first argument is the receiver (an instance call) or the class holder (a static call),
   * so it says nothing about the payload; every argument after it must be constant. A decoder
   * called with a variable the engine cannot prove constant is not a hardcoded payload.
   */
  private boolean decodesAConstant(List<TacOperand> args) {
    if (args == null || args.size() < 2) return false;
    for (int i = 1; i < args.size(); i++) {
      if (!isConst(args.get(i))) return false;
    }
    return true;
  }

  private boolean isDecoder(String method, String owner) {
    if (DECODER_METHODS.contains(method)) return true;
    // The owner is read WHOLE: a decoder reached through a nested type (`java.util.Base64$Decoder`)
    // spells its owner with the outer type in it, and a rule that cut the name at the last dot
    // would read that owner as `Decoder` and stop recognising it.
    String qualified = owner == null ? "" : owner;
    if (BASE64_OWNER_METHODS.contains(method)) return qualified.contains("Base64");
    if (CIPHER_OWNER_METHODS.contains(method)) return qualified.contains("Cipher");
    return false;
  }

  private void checkSink(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    if (ins.kind != TacInstruction.Kind.CALL && ins.kind != TacInstruction.Kind.NEW) return;
    boolean runsAProgram =
        ctx.config().sinkFamilies().lookupAll(ins.calleeSig, fn.sourceLanguage()).stream()
            .anyMatch(family -> SINK_FAMILY.equals(family.name()));
    if (!runsAProgram) return;
    if (!startsAProcess(ins.calleeSig)) return;
    if (ins.args == null) return;
    for (TacOperand arg : ins.args) {
      String decoder = decodedLabelOf(arg);
      if (decoder != null) {
        emit(ctx, fn, ins, decoder, arg);
        return;
      }
    }
  }

  /**
   * The family also names calls that merely carry a command (a stream write). This rule reports the
   * program RUNNING the payload, so the callee has to be one of the calls that starts a process.
   */
  private static boolean startsAProcess(String calleeSig) {
    CalleeKeyParts parts = CalleeKeyNormalizer.splitCalleeKey(calleeSig);
    if (parts == null) return false;
    String method = parts.method();
    String owner = parts.owner() == null ? "" : parts.owner();
    if ("exec".equals(method) && owner.endsWith("Runtime")) return true;
    if ("command".equals(method) && owner.endsWith("ProcessBuilder")) return true;
    return "<init>".equals(method) && owner.endsWith("ProcessBuilder");
  }

  private void emit(
      AnalysisContext ctx, TacFunction fn, TacInstruction ins, String decoder, TacOperand arg) {
    String var = arg instanceof TacOperand.TacVar v ? v.name() : arg.toString();
    Integer decoderLine = decodedLine.get(var);
    String where = decoderLine == null ? "in this function" : "at line " + decoderLine;
    PatternTrace.report(
        ctx,
        fn,
        ins,
        TraceNode.Op.SINK_SHELL,
        ins.calleeSig,
        name(),
        RULE_ID,
        "A payload the program carries in an encoded form is decoded by "
            + decoder
            + " "
            + where
            + " and the decoded value is executed as a command"
            + " — embedded malicious code (CWE-506)",
        RuleDef.Severity.HIGH,
        CWE,
        "payload -> " + decoder + " -> " + ins.calleeSig);
  }

  private void assign(TacOperand dest, boolean constant, String decoded, int line) {
    if (!(dest instanceof TacOperand.TacVar var)) return;
    constVars.remove(var.name());
    decodedVars.remove(var.name());
    decodedLine.remove(var.name());
    if (decoded != null) {
      decodedVars.put(var.name(), decoded);
      decodedLine.put(var.name(), line);
      return;
    }
    if (constant) constVars.add(var.name());
  }

  private boolean isConst(TacOperand operand) {
    if (operand instanceof TacOperand.Const) return true;
    if (operand instanceof TacOperand.TacVar var) return constVars.contains(var.name());
    return false;
  }

  private String decodedLabelOf(TacOperand operand) {
    if (operand instanceof TacOperand.TacVar var) return decodedVars.get(var.name());
    return null;
  }

  private boolean allConst(List<TacOperand> args, int from) {
    if (args == null) return false;
    for (int i = from; i < args.size(); i++) {
      if (!isConst(args.get(i))) return false;
    }
    return true;
  }

  private String firstDecoded(List<TacOperand> args) {
    if (args == null) return null;
    for (TacOperand arg : args) {
      String label = decodedLabelOf(arg);
      if (label != null) return label;
    }
    return null;
  }

  private static String simpleName(String owner) {
    if (owner == null) return "";
    int dot = owner.lastIndexOf('.');
    return dot < 0 ? owner : owner.substring(dot + 1);
  }

  @Override
  public RuleDef ruleDef() {
    return new RuleDef(
        new RuleId(RULE_ID, LEGACY_NAME),
        "A payload the program carries in an encoded form is decoded and executed as a command",
        RuleDef.Severity.HIGH,
        RuleDef.Type.SECURITY,
        List.of(CWE),
        getClass().getName(),
        true);
  }

  private static final String AI_PROMPT =
      """
      RULE: embedded malicious code (CWE-506).
      This rule fires when a value the program itself carries in an encoded or encrypted form is
      decoded and the decoded value is executed as a command.

      A finding is a TRUE POSITIVE (TP) when the payload really is embedded in the program: the
      value handed to the decoder is a literal or is computed from literals alone.

      A finding is a FALSE POSITIVE (FP) when:
        * The decoded value is not executed -- it is only logged, compared or stored
        * The "decoder" is a routine that does not hide its input (a plain string builder)
        * The payload is a documented, intentional bootstrap step (a launcher that runs an
          installed binary by name)

      A finding is UNKNOWN when you cannot tell from the source context whether the payload is
      embedded. Prefer UNKNOWN over guessing.
      """;

  @Override
  public String getAiPrompt(Finding finding) {
    return AI_PROMPT;
  }
}
