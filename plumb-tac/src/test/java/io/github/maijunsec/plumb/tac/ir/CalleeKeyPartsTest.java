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
 * A callee signature is cut at its LAST slash, and its owner may hold a slash of its own.
 *
 * <p><b>Why this claim lives here.</b> The IR spells a callee as {@code "<qualified
 * name>/<arity>"}, and the arity is a number appended at the end -- so the separator is the last
 * slash. The script front ends spell a module as the file's path under the scan root, so a file in
 * a subdirectory has a module name that holds a slash of its own ({@code "ts/Helper"}), and its
 * call signature {@code "ts/Helper.run/1"} holds TWO slashes.
 *
 * <p><b>Why the cut has to be ONE place.</b> Many contracts read a callee signature: the call
 * graph, the summary lookup, the parameter-cleanliness contract, the accumulator catalogue, the
 * numeric-parser catalogue, the literal-context tracker, the throwable-message recognition, the
 * file-permission rule. When each of them cuts the signature itself, they can cut it differently,
 * and one of them will eventually cut it at the wrong place -- and a signature cut at the wrong
 * place answers about a name the program never wrote. So the parts are cut here, once, and every
 * contract reads the same answer.
 *
 * <p><b>What the cases claim.</b> The cut is at the last slash; the qualified name is cut at its
 * last dot; an owner that holds a slash survives the cut; the name is carried as the signature
 * spells it, even when the cut would lose text; and a signature that names no owner, or carries no
 * arity, is read the way it always was.
 */
@DisplayName("A callee signature is cut at its last slash")
class CalleeKeyPartsTest {

  @Test
  @DisplayName("a signature is cut into its owner, its method and its arity")
  void aSignatureIsCutIntoItsParts() {
    CalleeKeyParts parts = CalleeKeyNormalizer.splitCalleeKey("java.io.File.setReadable/2");

    assertThat(parts.owner()).isEqualTo("java.io.File");
    assertThat(parts.method()).isEqualTo("setReadable");
    assertThat(parts.arity()).isEqualTo("2");
    assertThat(parts.hasArity()).isTrue();
    assertThat(parts.hasOwner()).isTrue();
    assertThat(parts.qualified()).isEqualTo("java.io.File.setReadable");
  }

  @Test
  @DisplayName("an owner that holds a slash of its own survives the cut")
  void anOwnerThatHoldsASlashSurvivesTheCut() {
    // "ts/Helper.run/1" holds two slashes, and only the last one separates the name
    // from the arity. A first-slash cut would read the module name as the method name.
    CalleeKeyParts parts = CalleeKeyNormalizer.splitCalleeKey("ts/Helper.run/1");

    assertThat(parts.owner())
        .as("the owner is the module's path, and the path holds a slash of its own")
        .isEqualTo("ts/Helper");
    assertThat(parts.method()).isEqualTo("run");
    assertThat(parts.arity()).isEqualTo("1");
    assertThat(parts.qualified()).isEqualTo("ts/Helper.run");
  }

  @Test
  @DisplayName("a JVM internal owner is read by its last segment")
  void aJvmInternalOwnerIsReadByItsLastSegment() {
    // "java/lang/String.getBytes/1": the owner is spelled with slashes of its own.
    CalleeKeyParts parts = CalleeKeyNormalizer.splitCalleeKey("java/lang/String.getBytes/1");

    assertThat(parts.owner()).isEqualTo("java/lang/String");
    assertThat(parts.method()).isEqualTo("getBytes");
    assertThat(parts.arity()).isEqualTo("1");
  }

  @Test
  @DisplayName("a signature that names no owner is read the way it always was")
  void aSignatureWithoutAnOwnerIsUnchanged() {
    CalleeKeyParts parts = CalleeKeyNormalizer.splitCalleeKey("run/1");

    assertThat(parts.owner()).isEmpty();
    assertThat(parts.method()).isEqualTo("run");
    assertThat(parts.arity()).isEqualTo("1");
    assertThat(parts.methodAndArity()).isEqualTo("run/1");
    assertThat(parts.qualified()).isEqualTo("run");
    assertThat(parts.hasOwner()).as("the name holds no dot at all, so it names no owner").isFalse();
  }

  @Test
  @DisplayName("a signature that carries no arity carries no arity")
  void aSignatureWithoutAnArityHasNoArity() {
    CalleeKeyParts parts = CalleeKeyNormalizer.splitCalleeKey("run");

    assertThat(parts.owner()).isEmpty();
    assertThat(parts.method()).isEqualTo("run");
    assertThat(parts.arity()).isNull();
    assertThat(parts.hasArity()).isFalse();
    assertThat(parts.methodAndArity()).isEqualTo("run");
  }

  @Test
  @DisplayName("an empty signature has no parts")
  void anEmptySignatureHasNoParts() {
    assertThat(CalleeKeyNormalizer.splitCalleeKey(null)).isNull();
    assertThat(CalleeKeyNormalizer.splitCalleeKey("")).isNull();
  }

  @Test
  @DisplayName("the qualified name and the bare key are the two keys the callers compare")
  void theTwoKeysAreTheOnesTheCallersCompare() {
    CalleeKeyParts parts = CalleeKeyNormalizer.splitCalleeKey("ts/Helper.run/1");

    assertThat(parts.qualified())
        .as("the qualified name, without the arity")
        .isEqualTo("ts/Helper.run");
    assertThat(parts.methodAndArity()).as("the bare key, without the owner").isEqualTo("run/1");
  }

  @Test
  @DisplayName("a name whose dot comes first keeps the dot and answers both owner questions")
  void aNameWhoseDotComesFirstKeepsTheDot() {
    // ".run" names a method whose owner is empty, but the name DOES hold a dot -- so
    // "the owner is empty" and "the name holds no dot" are two different questions.
    // A contract that guards on the second must not be told "the owner is empty".
    CalleeKeyParts parts = CalleeKeyNormalizer.splitCalleeKey(".run/1");

    assertThat(parts.owner()).isEmpty();
    assertThat(parts.method()).isEqualTo("run");
    assertThat(parts.qualified())
        .as("the name is carried as the signature spells it")
        .isEqualTo(".run");
    assertThat(parts.hasOwner()).as("the name holds a dot, so there is an owner to cut").isTrue();
  }

  @Test
  @DisplayName("an arity that is not a number is carried as it is spelled")
  void anArityThatIsNotANumberIsCarriedAsItIsSpelled() {
    CalleeKeyParts parts = CalleeKeyNormalizer.splitCalleeKey("demo.run/x");

    assertThat(parts.arity()).isEqualTo("x");
    assertThat(parts.hasArity())
        .as("the signature carries an arity, even when the arity is not a number")
        .isTrue();
    assertThat(parts.methodAndArity()).isEqualTo("run/x");
  }
}
