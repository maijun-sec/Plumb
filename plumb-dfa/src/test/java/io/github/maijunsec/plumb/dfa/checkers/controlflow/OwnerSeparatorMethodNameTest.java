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

import static org.assertj.core.api.Assertions.assertThat;

import io.github.maijunsec.plumb.tac.ir.CalleeKeyNormalizer;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The five control-flow checkers read the method name of a callee the same way.
 *
 * <p><b>Why this claim lives here.</b> Five checkers each carried their own copy of the read: cut
 * at the last dot or the last hash, then cut the arity off the tail. The copies agreed, which is
 * why nobody noticed them -- and a copy that agrees today can drift tomorrow, with nothing to say
 * so. They now go through the one reader, and this says what it answers.
 *
 * <p><b>What the case claims.</b> Every checker answers the same thing, and the answer is the
 * method name. The module path stays with the owner, so a callee inside a module is not read as a
 * method called after the module.
 */
@DisplayName("The five control-flow checkers read the method name of a callee the same way")
class OwnerSeparatorMethodNameTest {

  private static final List<String> SIGNATURES =
      List.of(
          "pkg.Class.run/1",
          "pkg.Class#run/1",
          "run/1",
          "ts/Helper.run/1",
          "database/sql.DB.Close/0",
          "modA/UserStore/1",
          "a.b.Outer.Inner.run/1");

  @Test
  @DisplayName("every checker answers the method name")
  void everyCheckerAnswersTheMethodName() {
    assertThat(CollectionSelfReferenceChecker.methodName("pkg.Class.run/1")).isEqualTo("run");
    assertThat(IteratorConcurrentModificationChecker.methodName("pkg.Class.run/1"))
        .isEqualTo("run");
    assertThat(OffByOneChecker.methodName("pkg.Class.run/1")).isEqualTo("run");
    assertThat(XxeChecker.methodName("pkg.Class.run/1")).isEqualTo("run");
  }

  @Test
  @DisplayName("every checker reads the hash spelling the same way")
  void everyCheckerReadsTheHashSpellingTheSameWay() {
    assertThat(CollectionSelfReferenceChecker.methodName("pkg.Class#run/1")).isEqualTo("run");
    assertThat(IteratorConcurrentModificationChecker.methodName("pkg.Class#run/1"))
        .isEqualTo("run");
    assertThat(OffByOneChecker.methodName("pkg.Class#run/1")).isEqualTo("run");
    assertThat(XxeChecker.methodName("pkg.Class#run/1")).isEqualTo("run");
  }

  @Test
  @DisplayName("every checker reads a name that owns nothing the same way")
  void everyCheckerReadsANameThatOwnsNothingTheSameWay() {
    assertThat(CollectionSelfReferenceChecker.methodName("run/1")).isEqualTo("run");
    assertThat(IteratorConcurrentModificationChecker.methodName("run/1")).isEqualTo("run");
    assertThat(OffByOneChecker.methodName("run/1")).isEqualTo("run");
    assertThat(XxeChecker.methodName("run/1")).isEqualTo("run");
  }

  @Test
  @DisplayName("every checker keeps a module path with the owner")
  void everyCheckerKeepsAModulePathWithTheOwner() {
    assertThat(CollectionSelfReferenceChecker.methodName("ts/Helper.run/1")).isEqualTo("run");
    assertThat(IteratorConcurrentModificationChecker.methodName("ts/Helper.run/1"))
        .isEqualTo("run");
    assertThat(OffByOneChecker.methodName("ts/Helper.run/1")).isEqualTo("run");
    assertThat(XxeChecker.methodName("ts/Helper.run/1")).isEqualTo("run");
    assertThat(OffByOneChecker.methodName("database/sql.DB.Close/0")).isEqualTo("Close");
  }

  @Test
  @DisplayName("every checker reads a nested class the same way")
  void everyCheckerReadsANestedClassTheSameWay() {
    assertThat(CollectionSelfReferenceChecker.methodName("a.b.Outer.Inner.run/1")).isEqualTo("run");
    assertThat(IteratorConcurrentModificationChecker.methodName("a.b.Outer.Inner.run/1"))
        .isEqualTo("run");
    assertThat(OffByOneChecker.methodName("a.b.Outer.Inner.run/1")).isEqualTo("run");
    assertThat(XxeChecker.methodName("a.b.Outer.Inner.run/1")).isEqualTo("run");
  }

  @Test
  @DisplayName("every checker agrees with the one reader")
  void everyCheckerAgreesWithTheOneReader() {
    for (String sig : SIGNATURES) {
      String expected = CalleeKeyNormalizer.methodNameOf(sig, ".", "#");

      assertThat(CollectionSelfReferenceChecker.methodName(sig)).isEqualTo(expected);
      assertThat(IteratorConcurrentModificationChecker.methodName(sig)).isEqualTo(expected);
      assertThat(OffByOneChecker.methodName(sig)).isEqualTo(expected);
      assertThat(XxeChecker.methodName(sig)).isEqualTo(expected);
    }
  }

  @Test
  @DisplayName("the equals check reads the method name the same way")
  void theEqualsCheckReadsTheMethodNameTheSameWay() {
    assertThat(EqualsCalledOnNullChecker.isEqualsCall("pkg.Class.equals/1")).isTrue();
    assertThat(EqualsCalledOnNullChecker.isEqualsCall("pkg.Class#equals/1")).isTrue();
    assertThat(EqualsCalledOnNullChecker.isEqualsCall("ts/Helper.equals/1")).isTrue();
    assertThat(EqualsCalledOnNullChecker.isEqualsCall("pkg.Class.run/1")).isFalse();
    assertThat(EqualsCalledOnNullChecker.isEqualsCall(null)).isFalse();
  }
}
