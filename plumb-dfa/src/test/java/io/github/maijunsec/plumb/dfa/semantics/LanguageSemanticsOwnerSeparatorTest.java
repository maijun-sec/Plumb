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
package io.github.maijunsec.plumb.dfa.semantics;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The semantics table reads the name of a global function.
 *
 * <p><b>Why this claim lives here.</b> The table's entries are the operations a language's standard
 * library exposes as GLOBAL FUNCTIONS, and a global function's name is the WHOLE qualified name --
 * {@code trim}, {@code strtolower}, {@code substr}. So the reader cuts a qualified name at the last
 * dot or the last backslash, and it does NOT cut at a double colon: {@code \PDO::trim/1} is a
 * METHOD that happens to be called trim, and it must not inherit the semantics of the global
 * function with the same name.
 *
 * <p><b>Why that looks like a disagreement with the taint engine.</b> It is one, and it is
 * deliberate. The taint engine asks "is this a method named trim?", and there the answer is about
 * the last segment of the key whatever qualified it. The table asks "is this the global function
 * trim?", and there the answer is about the whole name.
 *
 * <p><b>Why the reader is shared and not copied.</b> The cut is the same cut the taint engine and
 * the guard tracker make, and only the SEPARATORS differ. A copy of the cut is a place where the
 * qualified name can be cut at the wrong place, and nothing says so when it happens.
 */
@DisplayName("The semantics table reads the name of a global function")
class LanguageSemanticsOwnerSeparatorTest {

  @Test
  @DisplayName("a qualified name is cut at the last dot")
  void aQualifiedNameIsCutAtTheLastDot() {
    assertThat(LanguageSemantics.methodNameOf("java.lang.String.trim/1")).isEqualTo("trim");
    assertThat(LanguageSemantics.methodNameOf("re.fullmatch/2")).isEqualTo("fullmatch");
  }

  @Test
  @DisplayName("a namespace is cut at the last backslash")
  void aNamespaceIsCutAtTheLastBackslash() {
    assertThat(LanguageSemantics.methodNameOf("App\\Support\\sanitize/1")).isEqualTo("sanitize");
  }

  @Test
  @DisplayName("a double colon is not a separator here, on purpose")
  void aDoubleColonIsNotASeparatorHere() {
    assertThat(LanguageSemantics.methodNameOf("\\PDO::query/1")).isEqualTo("PDO::query");
  }

  @Test
  @DisplayName("no signature names no function")
  void noSignatureNamesNoFunction() {
    assertThat(LanguageSemantics.methodNameOf(null)).isEmpty();
    assertThat(LanguageSemantics.methodNameOf("")).isEmpty();
  }
}
