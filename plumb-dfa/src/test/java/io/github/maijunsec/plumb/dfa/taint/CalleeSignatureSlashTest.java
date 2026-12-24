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

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * A callee signature is read at its LAST slash.
 *
 * <p><b>Why this claim lives here.</b> The IR spells a callee as {@code "<qualified
 * name>/<arity>"}, and the arity is a number appended at the end -- so the separator is the last
 * slash. The script front ends spell a module as the file's path under the scan root, so a file in
 * a subdirectory has a module name that holds a slash of its own ({@code "ts/Helper"}). The
 * qualified name of a function in that file is {@code "ts/Helper.run"}, and its call signature
 * {@code "ts/Helper.run/1"} holds TWO slashes. A parser that cuts at the first one reads the name
 * as {@code "ts"} and answers about a method the program never wrote.
 *
 * <p><b>Why each of these four matters.</b> They are four different contracts, and they read the
 * signature in four different files:
 *
 * <ul>
 *   <li>the throwable-message recognition -- without it a tainted exception message is dropped;
 *   <li>the method-name extraction -- without it the string operations are not recorded;
 *   <li>the accumulator catalogue -- without it a container does not collect what it is given, and
 *       the value it hands back reads clean;
 *   <li>the numeric-parser catalogue -- without it a parsed number stays an untyped value, and a
 *       value that flows into every rule is a rule that reports everything.
 * </ul>
 *
 * <p><b>What the cases claim.</b> Each contract answers the same about a signature whose owner
 * holds a slash as it does about one whose owner does not -- and still says no for a name it does
 * not own, so a reader that answers "yes" to everything is not what is being claimed.
 */
@DisplayName("A callee signature is read at its last slash")
class CalleeSignatureSlashTest {

  @Test
  @DisplayName("an exception message is recognised under an owner that holds a slash")
  void throwableMessageIsRecognisedUnderASlashHoldingOwner() {
    assertThat(TaintedCheckerBase.isThrowableMessageMethod("ts/Helper.getMessage/0")).isTrue();
    assertThat(TaintedCheckerBase.isThrowableMessageMethod("ts/Helper.getCause/0")).isTrue();
    // The control: a name the family does not own is still refused.
    assertThat(TaintedCheckerBase.isThrowableMessageMethod("ts/Helper.getDetails/0")).isFalse();
  }

  @Test
  @DisplayName("the method name is found under an owner that holds a slash")
  void methodNameIsFoundUnderASlashHoldingOwner() {
    assertThat(TaintedCheckerBase.extractMethodName("ts/Helper.run/1")).isEqualTo("run");
    // A JVM internal owner is spelled with slashes of its own.
    assertThat(TaintedCheckerBase.extractMethodName("java/lang/String.getBytes/1"))
        .isEqualTo("getBytes");
    // The control: a name without an owner is read the way it always was.
    assertThat(TaintedCheckerBase.extractMethodName("run/1")).isEqualTo("run");
  }

  @Test
  @DisplayName("a container is recognised under an owner that holds a slash")
  void containerIsRecognisedUnderASlashHoldingOwner() {
    // "ts/Helper.MyList" is a container: the owner's last segment ends in "list".
    assertThat(AccumulatorCatalog.isMutator("ts/Helper.MyList.add/1")).isTrue();
    assertThat(AccumulatorCatalog.isAccumulatorRead("ts/Helper.MyList.get/1")).isTrue();
    // The control: a class that is not a container is still not one.
    assertThat(AccumulatorCatalog.isMutator("ts/Helper.Plain.add/1")).isFalse();
  }

  @Test
  @DisplayName("a numeric parser is recognised under an owner that holds a slash")
  void numericParserIsRecognisedUnderASlashHoldingOwner() {
    assertThat(NumericParsers.isNumericParser("ts/Helper.parseInt/1")).isTrue();
    // The control: a name the catalogue does not name is still not a parser.
    assertThat(NumericParsers.isNumericParser("ts/Helper.parseColour/1")).isFalse();
  }
}
