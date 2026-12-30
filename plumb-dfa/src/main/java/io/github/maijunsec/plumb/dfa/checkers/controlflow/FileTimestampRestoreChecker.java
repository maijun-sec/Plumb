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
 * CWE-506 (Embedded Malicious Code): the program reads a file's last-modified time and writes a
 * time derived from it back, so that whatever it did to the file does not show up in the timestamp.
 *
 * <p>The shape is the one a timestomping backdoor uses:
 *
 * <pre>{@code
 * File file = new File(path);
 * long lastModified = file.lastModified();
 * stream.write("...".getBytes("UTF-8"));
 * file.setLastModified(lastModified - 10000L);
 * }</pre>
 *
 * <p><b>Why this is not a taint rule.</b> No value comes from outside the program: the time is read
 * from the file and written back to it. What makes it a defect is the intent it encodes -- hide the
 * modification from whoever looks at the file next.
 *
 * <p><b>What is required, and why each part is required.</b>
 *
 * <ul>
 *   <li>the value handed to {@code setLastModified} must be <b>derived from a {@code
 *       lastModified()} read</b>. A program that stamps the current time ({@code
 *       System.currentTimeMillis()}) or a literal is doing something else, and reporting it would
 *       fire on every "touch" helper;
 *   <li>the read and the write must be about the <b>same file</b>. Restoring the timestamp of one
 *       file onto another is a different (and much rarer) story, and this rule does not claim it.
 * </ul>
 *
 * <p><b>Why the receiver is compared through its copies.</b> A local that was copied from another
 * local names the same object, so the comparison follows {@code MOVE} aliases to a root. Anything
 * the walk cannot follow -- a field, an array element, a value returned from a call -- is not the
 * same file as far as this rule knows, which makes the rule quieter, never louder.
 */
public final class FileTimestampRestoreChecker implements DfaChecker {

  private static final String RULE_ID = "dfa-controlflow-file-timestamp-restore";
  private static final String LEGACY_NAME = "FILE_TIMESTAMP_RESTORE";
  private static final String CWE = "CWE-506";

  /** Vars whose value is a file's last-modified time, and which file it was read from. */
  private final Map<String, Mtime> mtimes = new HashMap<>();

  /** Locals that were copied from another local: the name they were copied from. */
  private final Map<String, String> aliases = new HashMap<>();

  @Override
  public String name() {
    return "FileTimestampRestore";
  }

  @Override
  public void initFunction(AnalysisContext ctx, TacFunction fn) {
    mtimes.clear();
    aliases.clear();
  }

  @Override
  public void checkInstruction(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    switch (ins.kind) {
      case MOVE -> onMove(ins);
      case BINOP -> {
        Mtime origin = originOf(ins.lhs1);
        if (origin == null) origin = originOf(ins.lhs2);
        assign(ins.dest, origin);
      }
      case UNARYOP -> assign(ins.dest, originOf(ins.lhs1));
      case CALL -> onCall(ins, fn, ctx);
      // A store does not assign the variable it stores FROM, and a container is not modelled
      // (an ARRAYLOAD / FIELDLOAD forgets the fact).
      case ARRAYSTORE, FIELDSTORE -> {
        /* nothing to learn */
      }
      default -> assign(ins.dest, null);
    }
  }

  private void onMove(TacInstruction ins) {
    assign(ins.dest, originOf(ins.lhs1));
    if (ins.dest instanceof TacOperand.TacVar to) {
      if (ins.lhs1 instanceof TacOperand.TacVar from) {
        aliases.put(to.name(), from.name());
      } else {
        aliases.remove(to.name());
      }
    }
  }

  private void onCall(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    Mtime produced = null;
    if (ins.calleeSig != null) {
      CalleeKeyParts parts = CalleeKeyNormalizer.splitCalleeKey(ins.calleeSig);
      String method = parts == null ? null : parts.method();
      String owner = parts == null ? null : parts.owner();

      if ("setLastModified".equals(method) && isFileType(owner)) {
        reportIfRestored(ins, fn, ctx);
      }
      if ("lastModified".equals(method)
          && isFileType(owner)
          && ins.args != null
          && !ins.args.isEmpty()) {
        String receiver = rootOf(ins.args.get(0));
        if (receiver != null) produced = new Mtime(receiver, ins.line);
      }
    }
    assign(ins.dest, produced);
  }

  private void reportIfRestored(TacInstruction ins, TacFunction fn, AnalysisContext ctx) {
    if (ins.args == null || ins.args.size() < 2) return;
    Mtime origin = originOf(ins.args.get(1));
    if (origin == null) return;
    String receiver = rootOf(ins.args.get(0));
    if (receiver == null || !receiver.equals(origin.receiver())) return;
    emit(ctx, fn, ins, origin);
  }

  private void emit(AnalysisContext ctx, TacFunction fn, TacInstruction ins, Mtime origin) {
    PatternTrace.report(
        ctx,
        fn,
        ins,
        TraceNode.Op.SINK_FILE,
        ins.calleeSig,
        name(),
        RULE_ID,
        "The last-modified time read from the file at line "
            + origin.line()
            + " is written back by "
            + ins.calleeSig
            + " — the program hides when it changed the file (CWE-506)",
        RuleDef.Severity.MEDIUM,
        CWE,
        "java.io.File.lastModified -> " + ins.calleeSig);
  }

  private void assign(TacOperand dest, Mtime origin) {
    clearVar(dest);
    if (dest instanceof TacOperand.TacVar var && origin != null) {
      mtimes.put(var.name(), origin);
    }
  }

  private Mtime originOf(TacOperand operand) {
    if (operand instanceof TacOperand.TacVar var) return mtimes.get(var.name());
    return null;
  }

  /**
   * The local a name was copied from, following copies. The walk is bounded: an alias chain longer
   * than the bound is treated as "not known", which can only silence the rule.
   */
  private String rootOf(TacOperand operand) {
    if (!(operand instanceof TacOperand.TacVar var)) return null;
    String name = var.name();
    for (int hop = 0; hop < 8 && aliases.containsKey(name); hop++) {
      name = aliases.get(name);
    }
    return name;
  }

  private void clearVar(TacOperand operand) {
    if (!(operand instanceof TacOperand.TacVar var)) return;
    mtimes.remove(var.name());
    aliases.remove(var.name());
  }

  /**
   * The owner is compared by its simple name: the frontends spell it both ways (an imported type
   * arrives as {@code File}, a fully qualified one as {@code java.io.File}).
   */
  private static boolean isFileType(String owner) {
    if (owner == null) return false;
    int dot = owner.lastIndexOf('.');
    String simple = dot < 0 ? owner : owner.substring(dot + 1);
    return simple.equals("File");
  }

  /** Which file a last-modified time was read from, and where. */
  private record Mtime(String receiver, int line) {}

  @Override
  public RuleDef ruleDef() {
    return new RuleDef(
        new RuleId(RULE_ID, LEGACY_NAME),
        "The program restores a file's last-modified time after changing it",
        RuleDef.Severity.MEDIUM,
        RuleDef.Type.SECURITY,
        List.of(CWE),
        getClass().getName(),
        true);
  }

  private static final String AI_PROMPT =
      """
      RULE: embedded malicious code (CWE-506), timestamp-restore shape.
      This rule fires when the value handed to java.io.File.setLastModified is derived from a
      lastModified() read of the SAME file.

      A finding is a TRUE POSITIVE (TP) when the program writes to a file and then puts back a
      timestamp derived from the one it read, so that the modification does not show up in the
      file's metadata.

      A finding is a FALSE POSITIVE (FP) when:
        * The value is the current time or a literal (the rule does not fire on those; if you see
          one, the finding is wrong)
        * The program is a backup / sync / archive tool whose documented job is to preserve
          timestamps, and the surrounding code says so
        * The write never happens, so there is nothing to hide

      A finding is UNKNOWN when you cannot tell from the source context whether preserving the
      timestamp is the program's purpose. Prefer UNKNOWN over guessing.
      """;

  @Override
  public String getAiPrompt(Finding finding) {
    return AI_PROMPT;
  }
}
