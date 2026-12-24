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
 * The method name of a callee signature is read at its last slash.
 *
 * <p><b>Why this claim lives here.</b> The semantics table answers "what does this callee do" from
 * the callee's name, and the name is read out of the signature: the IR spells a callee as {@code
 * "<qualified name>/<arity>"}, the arity is appended at the end, so the separator is the LAST
 * slash. The script front ends spell a module as the file's path under the scan root, so a file in
 * a subdirectory has a module name that holds a slash of its own ({@code "ts/Helper"}) and its call
 * signature {@code "ts/Helper.run/1"} holds TWO slashes. A reader that cuts at the first one
 * answers {@code "ts"} -- a name the program never wrote.
 *
 * <p><b>What the case claims.</b> The method name is the same whatever the owner's path looks like.
 * The controls say that an owner without a slash, and a name without an owner, are read the way
 * they always were.
 */
@DisplayName("The method name of a callee is read at its last slash")
class LanguageSemanticsSlashTest {

  @Test
  @DisplayName("the method name is found under an owner that holds a slash")
  void theMethodNameIsFoundUnderAnOwnerThatHoldsASlash() {
    assertThat(LanguageSemantics.methodNameOf("ts/Helper.run/1")).isEqualTo("run");
  }

  @Test
  @DisplayName("the method name is found under a Go package path")
  void theMethodNameIsFoundUnderAGoPackagePath() {
    // A Go type is named "import/path.Name", so a method of *sql.DB is called
    // "database/sql.DB.Close/0" -- TWO slashes, and the first one is not the arity separator.
    assertThat(LanguageSemantics.methodNameOf("database/sql.DB.Close/0")).isEqualTo("Close");
  }

  @Test
  @DisplayName("an owner that holds no slash is read the way it always was")
  void anOwnerThatHoldsNoSlashIsUnchanged() {
    assertThat(LanguageSemantics.methodNameOf("Helper.run/1")).isEqualTo("run");
    assertThat(LanguageSemantics.methodNameOf("run/1")).isEqualTo("run");
  }

  @Test
  @DisplayName("a signature that names nothing is read the way it always was")
  void aSignatureThatNamesNothingIsUnchanged() {
    assertThat(LanguageSemantics.methodNameOf("")).isEmpty();
    assertThat(LanguageSemantics.methodNameOf(null)).isEmpty();
  }
}
