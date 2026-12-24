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
package io.github.maijunsec.plumb.dfa.engine;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The arity separator of a callee signature is the LAST slash.
 *
 * <p><b>Why this claim lives here.</b> The IR spells a callee as {@code "<qualified
 * name>/<arity>"}, and the arity is a number appended at the end -- so the separator is the last
 * slash. A script language's MODULE name is the file's path under the scan root, so a file in a
 * subdirectory has a module name that holds a slash itself ({@code "ts/Helper"}). Cutting at the
 * first slash then splits the module name, and every call site in such a file resolves to nothing.
 *
 * <p><b>Why the consequence is so large.</b> A call site that does not resolve is invisible to the
 * contracts that depend on one: the parameter-cleanliness contract ("every call site passes a
 * provably clean value"), the content contract, and the parameter-origin map. All three then answer
 * "unknown", the parameter stays a trust boundary, and a member holding a constant is reported as
 * tainted.
 *
 * <p><b>What the cases claim.</b> The two parsers that read a callee signature must agree on the
 * separator, for a name whose owner holds a slash as well as for one that does not.
 */
@DisplayName("The arity separator of a callee signature is the last slash")
class CalleeAritySeparatorTest {

  @Test
  @DisplayName("a module name that holds a slash still yields the method name and the arity")
  void moduleNameWithSlashYieldsTheBareName() {
    // "ts/Helper.run/1": the owner is "ts/Helper", the method is "run", the arity is 1.
    assertThat(DfaEngine.nameArityOfCall("ts/Helper.run/1")).isEqualTo("run/1");
  }

  @Test
  @DisplayName("a module name that holds a slash still yields the owner")
  void moduleNameWithSlashYieldsTheOwner() {
    assertThat(DfaEngine.qualifierOf("ts/Helper.run/1")).isEqualTo("ts/Helper");
  }

  @Test
  @DisplayName("a name without a slash is read the way it always was")
  void plainNameIsUnchanged() {
    assertThat(DfaEngine.nameArityOfCall("Helper.run/1")).isEqualTo("run/1");
    assertThat(DfaEngine.qualifierOf("Helper.run/1")).isEqualTo("Helper");
    assertThat(DfaEngine.nameArityOfCall("run/1")).isEqualTo("run/1");
    assertThat(DfaEngine.qualifierOf("run/1")).isNull();
  }

  @Test
  @DisplayName("a JVM internal owner is read by its last segment")
  void jvmInternalOwnerIsReadByItsLastSegment() {
    // "java/lang/String.getBytes/1": the owner is spelled with slashes of its own.
    assertThat(DfaEngine.nameArityOfCall("java/lang/String.getBytes/1")).isEqualTo("getBytes/1");
    assertThat(DfaEngine.qualifierOf("java/lang/String.getBytes/1")).isEqualTo("java/lang/String");
  }

  @Test
  @DisplayName("a merged key still names the function it belongs to")
  void mergedKeyStillNamesItsFunction() {
    // The " :: " prefix is the merged key's own separator, and it comes before the name.
    assertThat(DfaEngine.nameArityOfCall("ts/Helper :: ts/Helper.run/1")).isEqualTo("run/1");
    assertThat(DfaEngine.qualifierOf("ts/Helper :: ts/Helper.run/1")).isEqualTo("ts/Helper");
  }
}
