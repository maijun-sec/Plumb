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

import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The taint engine and the guard tracker read the owner of a callee the same way.
 *
 * <p><b>Why this claim lives here.</b> Two contracts read the owner of a callee, each with its own
 * copy of the cut: the taint engine asks "is this a method named {@code trim}?" and the guard
 * tracker asks "is this the Python module's own matcher?". Both answers are about the LAST segment
 * of the qualified name, whatever qualified it -- a namespace, a package, a scope.
 *
 * <p><b>Why the separators are a parameter and not a constant.</b> The owner separator is a dot in
 * most languages, a backslash in PHP, and a double colon in a PHP method. A reader that hard-codes
 * one of them answers the wrong question on the other two, and the wrong answer is a MISSED finding
 * rather than a crash.
 *
 * <p><b>What the cases claim.</b> The double colon separates a PHP method from its class, the
 * backslash separates a name from its namespace, and a double colon that ENDS the qualified name is
 * the method's name -- Scala spells its collection operators {@code owner.::}, and there the double
 * colon is what the call is.
 */
@DisplayName("The taint engine and the guard tracker read the owner of a callee the same way")
class OwnerSeparatorFamilyTest {

  @Test
  @DisplayName("a PHP method's name is what follows the double colon")
  void aPhpMethodsNameIsWhatFollowsTheDoubleColon() {
    assertThat(TaintedCheckerBase.methodNameOf("\\PDO::query/1")).isEqualTo("query");
    assertThat(TaintedCheckerBase.methodNameOf("\\ArrayObject::getIterator/0"))
        .isEqualTo("getIterator");
  }

  @Test
  @DisplayName("a PHP namespace is cut at the backslash")
  void aPhpNamespaceIsCutAtTheBackslash() {
    assertThat(TaintedCheckerBase.methodNameOf("App\\Support\\sanitize/1")).isEqualTo("sanitize");
  }

  @Test
  @DisplayName("a double colon that ends the qualified name is the name")
  void aDoubleColonThatEndsTheQualifiedNameIsTheName() {
    assertThat(TaintedCheckerBase.methodNameOf("owner.::")).isEqualTo("::");
    assertThat(TaintedCheckerBase.methodNameOf("owner.::/1")).isEqualTo("::");
  }

  @Test
  @DisplayName("an ordinary owner is still cut at the dot")
  void anOrdinaryOwnerIsStillCutAtTheDot() {
    assertThat(TaintedCheckerBase.methodNameOf("pkg.Class.run/1")).isEqualTo("run");
    assertThat(TaintedCheckerBase.methodNameOf("pkg.Class.run")).isEqualTo("run");
  }

  @Test
  @DisplayName("no signature names no method")
  void noSignatureNamesNoMethod() {
    assertThat(TaintedCheckerBase.methodNameOf(null)).isEmpty();
    assertThat(TaintedCheckerBase.methodNameOf("")).isEmpty();
  }

  @Test
  @DisplayName("the guard tracker reads the owner of a Python matcher")
  void theGuardTrackerReadsTheOwnerOfAPythonMatcher() {
    assertThat(RegexGuardTracker.guardMatchOf(pythonMatcher("re.fullmatch/2"))).isNotNull();
    assertThat(RegexGuardTracker.guardMatchOf(pythonMatcher("regex.fullmatch/2"))).isNull();
  }

  @Test
  @DisplayName("the guard tracker reads a PHP matcher behind a backslash")
  void theGuardTrackerReadsAPhpMatcherBehindABackslash() {
    assertThat(RegexGuardTracker.guardMatchOf(phpMatcher("\\preg_match/2"))).isNotNull();
    assertThat(RegexGuardTracker.guardMatchOf(phpMatcher("\\preg_replace/2"))).isNull();
  }

  /** A Python matcher: the receiver slot, the pattern, then the value. */
  private static TacInstruction pythonMatcher(String calleeSig) {
    return TacInstruction.builder(TacInstruction.Kind.CALL)
        .calleeSig(calleeSig)
        .args(
            List.of(
                TacOperand.Const.ofString("^(asc|desc)$"),
                TacOperand.Const.ofString("^(asc|desc)$"),
                new TacOperand.TacVar("value", null, false)))
        .dest(new TacOperand.TacVar("matched", null, true))
        .build();
  }

  /** A PHP matcher: the receiver slot, the pattern, then the value. */
  private static TacInstruction phpMatcher(String calleeSig) {
    return pythonMatcher(calleeSig);
  }
}
