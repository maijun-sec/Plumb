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
package io.github.maijunsec.plumb.tac.ir;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * A key that spells the class and the method with a double colon names a class.
 *
 * <p><b>Why this is worth pinning.</b> A front end that writes {@code Class::method} produces a key
 * with no dot in it, and the key algebra cut the owner at the last dot. So the key named no class
 * at all -- and a key that names no class addresses every method of that name in every class: the
 * catalogue cannot claim it and the summary cache cannot resolve it. The PHP front end writes its
 * method keys that way, so the whole of PHP's class dispatch was out of reach.
 *
 * <p>The rule is the same one the normaliser already applies to the Jimple-style {@code G#use}
 * spelling: when the key carries no dot, the separator inside it is the owner separator.
 */
@DisplayName("A key that spells the class and the method with a double colon names a class")
class CalleeKeyNormalizerDoubleColonTest {

  @Test
  @DisplayName("the double colon is the owner separator")
  void theDoubleColonIsTheOwnerSeparator() {
    assertThat(CalleeKeyNormalizer.canonicalCalleeKey("\\Child::run/0"))
        .as("the class is the part before the double colon, and the method is the part after it")
        .isEqualTo("\\Child.run/0");
  }

  @Test
  @DisplayName("the arity survives the cut")
  void theAritySurvivesTheCut() {
    assertThat(CalleeKeyNormalizer.canonicalCalleeKey("\\Child::run/2"))
        .as("the arity is the number of the callee's own parameters, and the cut does not touch it")
        .isEqualTo("\\Child.run/2");
  }

  @Test
  @DisplayName("the bare key of such a key is the method")
  void theBareKeyOfSuchAKeyIsTheMethod() {
    String canonical = CalleeKeyNormalizer.canonicalCalleeKey("\\Child::run/0");

    assertThat(CalleeKeyNormalizer.bareCalleeKey(canonical))
        .as("the bare key is what addresses every class that has a method of that name")
        .isEqualTo("run/0");
  }

  @Test
  @DisplayName("a key with no class in it still names no class")
  void aKeyWithNoClassInItStillNamesNoClass() {
    assertThat(CalleeKeyNormalizer.canonicalCalleeKey("run/0"))
        .as("there is nothing to cut, so the key stays what it was")
        .isEqualTo("run/0");
  }

  @Test
  @DisplayName("a dotted key is not touched by the rule")
  void aDottedKeyIsNotTouchedByTheRule() {
    assertThat(CalleeKeyNormalizer.canonicalCalleeKey("demo.JavaSink.run/1"))
        .as("a key that already names its class is cut at the dot, and only at the dot")
        .isEqualTo("demo.JavaSink.run/1");
  }
}
