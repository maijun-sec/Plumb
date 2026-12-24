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

import static org.assertj.core.api.Assertions.assertThat;

import io.github.maijunsec.plumb.dfa.checkers.taint.CommandInjectionChecker;
import io.github.maijunsec.plumb.dfa.checkers.taint.DivByZeroChecker;
import io.github.maijunsec.plumb.dfa.config.ConfigLoader;
import io.github.maijunsec.plumb.dfa.config.EngineConfig;
import io.github.maijunsec.plumb.dfa.engine.DfaChecker;
import io.github.maijunsec.plumb.dfa.engine.DfaEngine;
import io.github.maijunsec.plumb.dfa.engine.FindingReporter;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.tac.ir.IrPrecision;
import io.github.maijunsec.plumb.tac.ir.SourceLanguage;
import io.github.maijunsec.plumb.tac.ir.SourceOrigin;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import io.github.maijunsec.plumb.tac.ir.TacProgram;
import io.github.maijunsec.plumb.tac.ir.TacType;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * A numeric parser hands back a NUMBER, and a number that came from outside the program is still
 * the client's number.
 *
 * <p><b>Why this needed its own test.</b> {@code int(os.environ.get("N"))} lost the taint at the
 * call, and three separate tables each closed that door on purpose: the argument-passthrough table
 * leaves the numeric conversions out (a number is not its argument's text), the semantics table
 * calls {@code int} DISSOCIATES for the same reason, and {@code int} is not an input-source pattern
 * (a parser is not a source). The result was clean, and the division that follows it -- the CWE-789
 * / CWE-190 / CWE-191 shape -- was never reported.
 *
 * <p><b>Why the domain is lowered.</b> The taint crosses the call in the NUMERIC domain, so it
 * reaches the rules that ask about numbers and NOT the rules that ask about strings. A number
 * cannot carry a payload into a command line, so the command-injection control below has to stay
 * silent. That control is what makes the first test mean something: a fix that widened the taint
 * instead of lowering it would report a command injection that cannot happen.
 *
 * <p><b>Why the instructions are written out by hand.</b> The point of these tests is the ENGINE's
 * answer, not the engine's input shape. The TAC below is the one the Python side car produces for
 * the corresponding Python source.
 */
@DisplayName("Taint: a numeric parser hands back a tainted number")
class PythonNumericParseTaintTest {

  /** The numeric rule: a divisor that may be zero. */
  private static final String DIVIDE_RULE = "dfa-taint-divide-by-zero";

  /** The string rule: a tainted value in a command line. */
  private static final String COMMAND_RULE = "dfa-taint-command-injection";

  @Test
  @DisplayName("a tainted number reaches the division that may fail")
  void aTaintedNumberReachesTheDivisionThatMayFail() {
    List<Finding> findings = scan(pythonDividesByAParsedEnvironmentValue(), DIVIDE_RULE);

    assertThat(hasRule(findings, DIVIDE_RULE))
        .as(
            "n = int(os.environ.get('N')); a % n -- the divisor is the client's number, and it can"
                + " be zero, so the division can fail")
        .isTrue();
  }

  @Test
  @DisplayName("a parsed number does not become a command injection")
  void aParsedNumberDoesNotBecomeACommandInjection() {
    List<Finding> findings = scan(pythonRunsACommandWithAParsedEnvironmentValue(), COMMAND_RULE);

    assertThat(hasRule(findings, COMMAND_RULE))
        .as(
            "n = int(os.environ.get('N')); os.system('echo ' + n) -- a number cannot carry a"
                + " payload into a command line, so the taint must stay in the numeric domain and"
                + " the string rule must not see it")
        .isFalse();
  }

  @Test
  @DisplayName("a number parsed from a constant is not tainted")
  void aNumberParsedFromAConstantIsNotTainted() {
    List<Finding> findings = scan(pythonDividesByAParsedConstant(), DIVIDE_RULE);

    assertThat(hasRule(findings, DIVIDE_RULE))
        .as(
            "n = int('42'); a % n -- the argument is the program's own constant, so the parsed"
                + " number is clean and there is nothing to report")
        .isFalse();
  }

  @Test
  @DisplayName("the Java spelling of the parser still hands back a tainted number")
  void theJavaSpellingOfTheParserStillHandsBackATaintedNumber() {
    List<Finding> findings = scan(javaDividesByAParsedEnvironmentValue(), DIVIDE_RULE);

    assertThat(hasRule(findings, DIVIDE_RULE))
        .as(
            "Integer.parseInt(request) -- the engine's numeric handling is shared by every"
                + " language, so the Java spelling must keep working")
        .isTrue();
  }

  // ---- the programs ---------------------------------------------------------------------------

  /**
   * {@code n = int(os.environ.get('N')); return a % n}
   *
   * <p>The environment value is the source; {@code int} is the parser; the modulo is the sink.
   */
  private static TacFunction pythonDividesByAParsedEnvironmentValue() {
    List<TacInstruction> out = new ArrayList<>();
    TacOperand.TacVar env = temp("t_env");
    TacOperand.TacVar parsed = temp("t_parsed");
    TacOperand.TacVar divisor = var("n");
    TacOperand.TacVar dividend = var("a");
    out.add(call("os.environ.get/1", env, List.of(str("os.environ"), str("N")), 10));
    out.add(call("builtins.int/1", parsed, List.of(env), 10));
    out.add(move(divisor, parsed, 10));
    out.add(modulo(dividend, divisor, 11));
    return pythonFunction("app.py_numeric_parse(any):any", out, divisor, dividend);
  }

  /** {@code n = int('42'); return a % n} */
  private static TacFunction pythonDividesByAParsedConstant() {
    List<TacInstruction> out = new ArrayList<>();
    TacOperand.TacVar parsed = temp("t_parsed");
    TacOperand.TacVar divisor = var("n");
    TacOperand.TacVar dividend = var("a");
    out.add(call("builtins.int/1", parsed, List.of(str("42")), 10));
    out.add(move(divisor, parsed, 10));
    out.add(modulo(dividend, divisor, 11));
    return pythonFunction("app.py_numeric_parse_constant(any):any", out, divisor, dividend);
  }

  /** {@code n = int(os.environ.get('N')); os.system('echo ' + n)} */
  private static TacFunction pythonRunsACommandWithAParsedEnvironmentValue() {
    List<TacInstruction> out = new ArrayList<>();
    TacOperand.TacVar env = temp("t_env");
    TacOperand.TacVar parsed = temp("t_parsed");
    TacOperand.TacVar number = var("n");
    out.add(call("os.environ.get/1", env, List.of(str("os.environ"), str("N")), 10));
    out.add(call("builtins.int/1", parsed, List.of(env), 10));
    out.add(move(number, parsed, 10));
    out.add(command("os.system/1", number, 11));
    return pythonFunction("app.py_numeric_parse_command(any):any", out, number);
  }

  /** {@code int n = Integer.parseInt(request); return a % n} */
  private static TacFunction javaDividesByAParsedEnvironmentValue() {
    List<TacInstruction> out = new ArrayList<>();
    TacOperand.TacVar request = var("request");
    TacOperand.TacVar parsed = temp("t_parsed");
    TacOperand.TacVar divisor = var("n");
    TacOperand.TacVar dividend = var("a");
    out.add(call("java.lang.Integer.parseInt/1", parsed, List.of(request), 10));
    out.add(move(divisor, parsed, 10));
    out.add(modulo(dividend, divisor, 11));
    return function(
        out,
        SourceLanguage.JAVA,
        List.of(request),
        List.of(divisor, dividend),
        "app.java_numeric_parse(any):any");
  }

  // ---- the harness ---------------------------------------------------------------------------

  private static TacFunction pythonFunction(
      String signature, List<TacInstruction> out, TacOperand.TacVar... locals) {
    List<TacOperand.TacVar> vars = new ArrayList<>();
    for (TacOperand.TacVar v : locals) {
      vars.add(v);
    }
    return function(out, SourceLanguage.PYTHON3, List.of(vars.get(0)), vars, signature);
  }

  private static TacFunction function(
      List<TacInstruction> out,
      SourceLanguage language,
      List<TacOperand.TacVar> params,
      List<TacOperand.TacVar> locals,
      String signature) {
    return new TacFunction(
        "handle",
        // The signature is part of the OBJECT LABEL the points-to solver hands out, and the keyed
        // taint store is keyed by that label. Two programs in the same JVM that allocate the same
        // type at the same site under the same signature therefore share the store's keys -- so a
        // test that reuses a common signature can be broken by a test that ran before it. These
        // name themselves.
        signature,
        TacType.UNKNOWN,
        params,
        locals,
        out,
        List.of(),
        List.of(),
        Map.of(),
        Map.of(),
        null,
        SourceOrigin.SOURCE,
        List.of(),
        language,
        IrPrecision.SOURCE_FULL);
  }

  private static List<Finding> scan(TacFunction function, String ruleId) {
    TacProgram program = new TacProgram(Path.of("app.py"), "app");
    program.addFunction(function);
    EngineConfig config = ConfigLoader.loadFromClasspath();
    List<DfaChecker> checkers = new ArrayList<>();
    if (DIVIDE_RULE.equals(ruleId)) {
      checkers.add(new DivByZeroChecker());
    } else {
      checkers.add(new CommandInjectionChecker());
    }
    FindingReporter reporter =
        new DfaEngine(config, checkers, "global", null).runWithGlobalStore(List.of(program), 0);
    List<Finding> out = new ArrayList<>();
    for (Finding f : reporter.all()) {
      if (f.ruleId().startsWith("dfa-taint-")) out.add(f);
    }
    return out;
  }

  private static boolean hasRule(List<Finding> findings, String ruleId) {
    for (Finding f : findings) {
      if (f.ruleId().equals(ruleId)) return true;
    }
    return false;
  }

  // ---- the instruction builders ----------------------------------------------------------------

  private static TacOperand.TacVar var(String name) {
    return new TacOperand.TacVar(name, TacType.UNKNOWN, false);
  }

  private static TacOperand.TacVar temp(String name) {
    return new TacOperand.TacVar(name, TacType.UNKNOWN, true);
  }

  private static TacOperand.Const str(String value) {
    return TacOperand.Const.ofString(value);
  }

  private static TacInstruction call(
      String callee, TacOperand dest, List<TacOperand> args, int line) {
    return TacInstruction.builder(TacInstruction.Kind.CALL)
        .calleeSig(callee)
        .dest(dest)
        .args(args)
        .line(line)
        .column(1)
        .build();
  }

  /** The command sink: the receiver slot holds the module, the value is the first argument. */
  private static TacInstruction command(String callee, TacOperand value, int line) {
    return call(callee, temp("t_result"), List.of(str("os"), value), line);
  }

  /** The modulo: the divisor is the right-hand side. */
  private static TacInstruction modulo(TacOperand dividend, TacOperand divisor, int line) {
    return TacInstruction.builder(TacInstruction.Kind.BINOP)
        .binop(io.github.maijunsec.plumb.tac.ir.BinaryOperator.MOD)
        .dest(temp("t_mod"))
        .lhs1(dividend)
        .lhs2(divisor)
        .line(line)
        .column(1)
        .build();
  }

  private static TacInstruction move(TacOperand dest, TacOperand src, int line) {
    return TacInstruction.builder(TacInstruction.Kind.MOVE)
        .dest(dest)
        .lhs1(src)
        .line(line)
        .column(1)
        .build();
  }
}
