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
import java.util.List;
import java.util.Map;

/**
 * CWE-506 (Embedded Malicious Code): the program captures the screen and writes the picture out.
 *
 * <p>The shape is the one a screenshot backdoor uses:
 *
 * <pre>{@code
 * Robot robot = new Robot();
 * BufferedImage shot = robot.createScreenCapture(new Rectangle(100, 100));
 * ImageIO.write(shot, "jpg", new File("C:/screen.jpg"));
 * }</pre>
 *
 * <p><b>Why this is not a taint rule.</b> Nothing outside the program chooses anything here: the
 * rectangle, the format and the destination are all the program's own. The taint rules answer "can
 * the attacker choose this?", and the answer is no. What makes it a defect is that the program
 * carries a capability nobody asked for -- it can see what the user sees and put it somewhere else.
 *
 * <p><b>What is required.</b> A value that came out of {@code Robot.createScreenCapture} has to
 * reach an {@code ImageIO.write} call. Both halves matter: a capture that is only compared or
 * displayed is not the capability, and an image written out that was built in memory is ordinary
 * image handling.
 *
 * <p><b>What is deliberately NOT modelled.</b> The fact lives on the variable, so a capture that is
 * stored in a field or an array element and read back is no longer known to be a capture -- the
 * engine has no per-element or per-field state in this walk. The same holds across a call boundary:
 * a capture taken in one function and written in another is not reported. Both limits make the rule
 * quieter, never louder.
 */
public final class ScreenCaptureToDiskChecker implements DfaChecker {

  private static final String RULE_ID = "dfa-controlflow-screen-capture-to-disk";
  private static final String LEGACY_NAME = "SCREEN_CAPTURE_TO_DISK";
  private static final String CWE = "CWE-506";

  /** Vars whose value is a screen capture; the value is the line the capture was taken on. */
  private final Map<String, Integer> captures = new HashMap<>();

  @Override
  public String name() {
    return "ScreenCaptureToDisk";
  }

  @Override
  public void initFunction(AnalysisContext ctx, TacFunction fn) {
    captures.clear();
  }

  @Override
  public void checkInstruction(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    switch (ins.kind) {
      case MOVE -> copy(ins.dest, ins.lhs1);
      case CALL -> onCall(ins, fn, ctx);
      // A store does not assign the variable it stores FROM: the value keeps its fact, and the
      // container is not modelled at all (an ARRAYLOAD / FIELDLOAD forgets the fact).
      case ARRAYSTORE, FIELDSTORE -> {
        /* nothing to learn */
      }
      default -> forget(ins.dest);
    }
  }

  private void onCall(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    if (ins.calleeSig == null) {
      forget(ins.dest);
      return;
    }
    CalleeKeyParts parts = CalleeKeyNormalizer.splitCalleeKey(ins.calleeSig);
    String method = parts == null ? null : parts.method();
    String owner = parts == null ? null : parts.owner();

    if ("write".equals(method) && isType(owner, "ImageIO")) {
      reportIfCaptureWritten(ins, fn, ctx);
    }

    forget(ins.dest);
    if ("createScreenCapture".equals(method)
        && isType(owner, "Robot")
        && ins.dest instanceof TacOperand.TacVar var) {
      captures.put(var.name(), ins.line);
    }
  }

  /**
   * The first argument of a static call is the class holder (an instance call: the receiver), so
   * the image is looked for behind it.
   */
  private void reportIfCaptureWritten(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    if (ins.args == null) return;
    for (int i = 1; i < ins.args.size(); i++) {
      if (!(ins.args.get(i) instanceof TacOperand.TacVar var)) continue;
      Integer captureLine = captures.get(var.name());
      if (captureLine == null) continue;
      emit(ctx, fn, ins, captureLine);
      return;
    }
  }

  private void emit(AnalysisContext ctx, TacFunction fn, TacInstruction ins, int captureLine) {
    PatternTrace.report(
        ctx,
        fn,
        ins,
        TraceNode.Op.SINK_FILE,
        ins.calleeSig,
        name(),
        RULE_ID,
        "A screen capture taken at line "
            + captureLine
            + " is encoded and written out by "
            + ins.calleeSig
            + " — a screen-capture capability the program carries (CWE-506)",
        RuleDef.Severity.HIGH,
        CWE,
        "Robot.createScreenCapture -> " + ins.calleeSig);
  }

  private void copy(TacOperand dest, TacOperand src) {
    forget(dest);
    if (!(dest instanceof TacOperand.TacVar var)) return;
    Integer captureLine = captureLineOf(src);
    if (captureLine != null) captures.put(var.name(), captureLine);
  }

  private Integer captureLineOf(TacOperand operand) {
    if (operand instanceof TacOperand.TacVar var) return captures.get(var.name());
    return null;
  }

  private void forget(TacOperand operand) {
    if (operand instanceof TacOperand.TacVar var) captures.remove(var.name());
  }

  /**
   * The owner is compared by its simple name: the frontends spell it both ways (an imported type
   * arrives as {@code Robot}, a fully qualified one as {@code java.awt.Robot}).
   */
  private static boolean isType(String owner, String simpleName) {
    if (owner == null) return false;
    int dot = owner.lastIndexOf('.');
    String simple = dot < 0 ? owner : owner.substring(dot + 1);
    return simple.equals(simpleName);
  }

  @Override
  public RuleDef ruleDef() {
    return new RuleDef(
        new RuleId(RULE_ID, LEGACY_NAME),
        "The program captures the screen and writes the picture out",
        RuleDef.Severity.HIGH,
        RuleDef.Type.SECURITY,
        List.of(CWE),
        getClass().getName(),
        true);
  }

  private static final String AI_PROMPT =
      """
      RULE: embedded malicious code (CWE-506), screen-capture shape.
      This rule fires when a value produced by java.awt.Robot.createScreenCapture reaches an
      ImageIO.write call.

      A finding is a TRUE POSITIVE (TP) when the program really takes a picture of the user's screen
      and encodes it for storage or transmission, and nothing in the surrounding code says the user
      asked for it (a screenshot feature, a screen-recording tool, a remote-desktop client).

      A finding is a FALSE POSITIVE (FP) when:
        * The image is not a screen capture (it was built in memory or loaded from a file)
        * The capture is a documented feature of the program (a screenshot button, a recorder)
        * The written value is only a region of a test fixture, not the live screen

      A finding is UNKNOWN when you cannot tell from the source context whether the capture is a
      feature. Prefer UNKNOWN over guessing.
      """;

  @Override
  public String getAiPrompt(Finding finding) {
    return AI_PROMPT;
  }
}
