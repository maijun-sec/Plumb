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
package io.github.maijunsec.plumb.dfa.checkers.taint;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.maijunsec.plumb.tac.ir.IrPrecision;
import io.github.maijunsec.plumb.tac.ir.SourceLanguage;
import io.github.maijunsec.plumb.tac.ir.SourceOrigin;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import io.github.maijunsec.plumb.tac.ir.TacType;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * A self-call in a module whose name holds a slash is still recursion.
 *
 * <p><b>Why this claim lives here.</b> The recursion checker reads the callee signature to learn
 * which method the call names: the method name, the arity, and the class it belongs to. The IR
 * spells a callee as {@code "<qualified name>/<arity>"}, and the arity is appended at the end -- so
 * the separator is the LAST slash. The script front ends spell a module as the file's path under
 * the scan root, so a file in a subdirectory has a module name that holds a slash of its own
 * ({@code "ts/Helper"}), and its call signature {@code "ts/Helper.run/1"} holds TWO slashes. A
 * parser that cuts at the first one reads the name as {@code "ts"} and answers about a method the
 * program never wrote.
 *
 * <p><b>What the case claims.</b> The call is a self-call, so the checker must report it --
 * whatever the module's name looks like. The controls say the opposite for a call that is NOT a
 * self-call, so a reader that answers "yes" to everything is not what is being claimed.
 */
@DisplayName("A self-call is recognised under an owner that holds a slash")
class UncontrolledRecursionSlashTest {

  @Test
  @DisplayName("a self-call in a module that holds a slash is still recursion")
  void aSelfCallInAModuleThatHoldsASlashIsStillRecursion() {
    TacFunction function = function("run", "ts/Helper.run/1", 1);
    TacInstruction call = call("ts/Helper.run/1");

    assertThat(UncontrolledRecursionChecker.isSelfRecursion(call, function))
        .as("the call names the enclosing method, and the module's path is not the method's name")
        .isTrue();
  }

  @Test
  @DisplayName("a self-call in a Go package whose path holds a slash is still recursion")
  void aSelfCallInAGoPackageWhosePathHoldsASlashIsStillRecursion() {
    // A Go type is named "import/path.Name", so a method of *sql.DB is called
    // "database/sql.DB.Query/1" -- TWO slashes, and the first one is not the arity separator.
    TacFunction function =
        function("database/sql.DB.Query", "database/sql.DB.Query(string):void", 1);
    TacInstruction call = call("database/sql.DB.Query/1");

    assertThat(UncontrolledRecursionChecker.isSelfRecursion(call, function))
        .as("the package path is not the method's name")
        .isTrue();
  }

  @Test
  @DisplayName("a call to another method is not recursion, whoever owns it")
  void aCallToAnotherMethodIsNotRecursion() {
    TacFunction function = function("run", "ts/Helper.run/1", 1);
    TacInstruction call = call("ts/Helper.other/1");

    assertThat(UncontrolledRecursionChecker.isSelfRecursion(call, function))
        .as("the call names another method, so it leaves the enclosing one")
        .isFalse();
  }

  @Test
  @DisplayName("a self-call whose owner holds no slash is read the way it always was")
  void aSelfCallWhoseOwnerHoldsNoSlashIsUnchanged() {
    TacFunction function = function("run", "Helper.run/1", 1);
    TacInstruction call = call("Helper.run/1");

    assertThat(UncontrolledRecursionChecker.isSelfRecursion(call, function))
        .as("an owner without a slash is not affected")
        .isTrue();
  }

  /** A call with no receiver: the IR records a receiver only for a scoped call. */
  private static TacInstruction call(String calleeSig) {
    return TacInstruction.builder(TacInstruction.Kind.CALL)
        .calleeSig(calleeSig)
        .args(List.of())
        .line(7)
        .column(1)
        .build();
  }

  /** A function with the given name, signature and parameter count. */
  private static TacFunction function(String name, String signature, int parameters) {
    List<TacOperand.TacVar> params = new java.util.ArrayList<>();
    for (int i = 0; i < parameters; i++) {
      params.add(new TacOperand.TacVar("$stack" + i + ":java.lang.String", TacType.STRING, false));
    }
    return new TacFunction(
        name,
        signature,
        TacType.VOID,
        params,
        List.of(),
        List.of(),
        List.of(),
        List.of(),
        java.util.Map.of(),
        java.util.Map.of(),
        null,
        SourceOrigin.SOURCE,
        List.of(),
        SourceLanguage.JAVA,
        IrPrecision.SOURCE_FULL);
  }
}
