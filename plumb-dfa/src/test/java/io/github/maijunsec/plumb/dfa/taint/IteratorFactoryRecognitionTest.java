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
 * The engine recognises an iterator factory by the name the LANGUAGE spells the protocol with.
 *
 * <p><b>Why the spellings differ.</b> IR-P requires a protocol's callee name to be a real method
 * name, so each front end writes the name its own language uses: {@code iterator} in Java, C# and
 * Go, {@code __iter__} in Python, {@code GetEnumerator} in C#, {@code getIterator} in PHP, and the
 * computed {@code Symbol.iterator} in TypeScript and ArkTS. A list that knew only one language's
 * spelling would recognise nothing in the others, and the rule that consults it would doubt the one
 * value in a loop that cannot be absent.
 *
 * <p><b>Why the keys are written out in full.</b> The reader that turns a callee key into a method
 * name cuts at the LAST separator and then at the LAST slash, so the key's SHAPE decides the
 * answer. A key written in the wrong shape would read as a method nobody wrote, and the case would
 * pass for the wrong reason -- or fail for one. Each key here is the one its own front end emits.
 */
@DisplayName("The engine recognises an iterator factory in every language's spelling")
class IteratorFactoryRecognitionTest {

  @Test
  @DisplayName("a Java iterator is an iterator factory")
  void javaIteratorIsAnIteratorFactory() {
    assertThat(TaintedCheckerBase.isIteratorFactory("java/util/List.iterator/0")).isTrue();
  }

  @Test
  @DisplayName("a Python __iter__ is an iterator factory")
  void pythonDunderIterIsAnIteratorFactory() {
    assertThat(TaintedCheckerBase.isIteratorFactory("<unknown>.__iter__/0")).isTrue();
  }

  @Test
  @DisplayName("a C# enumerator is an iterator factory")
  void csharpEnumeratorIsAnIteratorFactory() {
    assertThat(TaintedCheckerBase.isIteratorFactory("System.Collections.GetEnumerator/0")).isTrue();
  }

  @Test
  @DisplayName("a PHP getIterator is an iterator factory")
  void phpGetIteratorIsAnIteratorFactory() {
    assertThat(TaintedCheckerBase.isIteratorFactory("\\IteratorAggregate::getIterator/0")).isTrue();
  }

  @Test
  @DisplayName("a TypeScript computed Symbol.iterator is an iterator factory")
  void typescriptComputedSymbolIteratorIsAnIteratorFactory() {
    assertThat(TaintedCheckerBase.isIteratorFactory("Owner[Symbol.iterator]/1")).isTrue();
  }

  @Test
  @DisplayName("an ordinary call is not an iterator factory")
  void anOrdinaryCallIsNotAnIteratorFactory() {
    assertThat(TaintedCheckerBase.isIteratorFactory("java/util/List.size/0")).isFalse();
    assertThat(TaintedCheckerBase.isIteratorFactory("<unknown>.__next__/0")).isFalse();
    assertThat(TaintedCheckerBase.isIteratorFactory(null)).isFalse();
    assertThat(TaintedCheckerBase.isIteratorFactory("")).isFalse();
  }
}
