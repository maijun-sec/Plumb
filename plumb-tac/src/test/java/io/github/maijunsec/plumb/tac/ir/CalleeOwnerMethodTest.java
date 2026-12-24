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
 * The owner and the method name of a callee signature.
 *
 * <p><b>Why this claim lives here.</b> The arity separator is the LAST slash, and a module path
 * holds slashes of its own -- a script front end names the class behind the directory the file
 * lives in, and a Go type is named {@code import/path.Name}. So the owner ends at the LAST owner
 * separator of the qualified name, and the qualified name ends at the LAST slash of the signature.
 * A reader that cuts the other way reads the module name as the method name, and then the contract
 * it feeds asks about a method the program never wrote.
 *
 * <p><b>Why the separator is a parameter.</b> The owner separator is not always a dot: the bytecode
 * front end writes {@code pkg.Class#run}, and a contract that only accepts the dot reads that as
 * the method name {@code Class#run}. So the reader is asked for the separators the language uses,
 * and the case below says what happens when it is asked for fewer.
 */
@DisplayName("The owner and the method name of a callee signature")
class CalleeOwnerMethodTest {

  private static final String DOT = ".";
  private static final String HASH = "#";
  private static final String BACKSLASH = "\\";
  private static final String SCOPE = "::";

  @Test
  @DisplayName("a dot owner is cut at the dot")
  void aDotOwnerIsCutAtTheDot() {
    CalleeOwnerMethod split = CalleeKeyNormalizer.splitOwnerMethod("pkg.Class.run/1", DOT);

    assertThat(split.owner()).isEqualTo("pkg.Class");
    assertThat(split.method()).isEqualTo("run");
  }

  @Test
  @DisplayName("a hash owner is cut at the hash")
  void aHashOwnerIsCutAtTheHash() {
    CalleeOwnerMethod split = CalleeKeyNormalizer.splitOwnerMethod("pkg.Class#run/1", DOT, HASH);

    assertThat(split.owner()).isEqualTo("pkg.Class");
    assertThat(split.method()).isEqualTo("run");
  }

  @Test
  @DisplayName("a name that owns nothing has an empty owner")
  void aNameThatOwnsNothingHasAnEmptyOwner() {
    CalleeOwnerMethod split = CalleeKeyNormalizer.splitOwnerMethod("run/1", DOT, HASH);

    assertThat(split.owner()).isEmpty();
    assertThat(split.method()).isEqualTo("run");
  }

  @Test
  @DisplayName("a module path stays with the owner")
  void aModulePathStaysWithTheOwner() {
    CalleeOwnerMethod split = CalleeKeyNormalizer.splitOwnerMethod("ts/Helper.run/1", DOT, HASH);

    assertThat(split.owner()).isEqualTo("ts/Helper");
    assertThat(split.method()).isEqualTo("run");
  }

  @Test
  @DisplayName("a Go package path stays with the owner")
  void aGoPackagePathStaysWithTheOwner() {
    CalleeOwnerMethod split =
        CalleeKeyNormalizer.splitOwnerMethod("database/sql.DB.Close/0", DOT, HASH);

    assertThat(split.owner()).isEqualTo("database/sql.DB");
    assertThat(split.method()).isEqualTo("Close");
  }

  @Test
  @DisplayName("the separators the reader is given are the separators it cuts at")
  void theSeparatorsTheReaderIsGivenAreTheSeparatorsItCutsAt() {
    CalleeOwnerMethod split = CalleeKeyNormalizer.splitOwnerMethod("pkg.Class#run/1", DOT);

    assertThat(split.owner()).isEqualTo("pkg");
    assertThat(split.method()).isEqualTo("Class#run");
  }

  @Test
  @DisplayName("the arity is cut at the last slash")
  void theArityIsCutAtTheLastSlash() {
    CalleeOwnerMethod split = CalleeKeyNormalizer.splitOwnerMethod("modA/UserStore/1", DOT, HASH);

    assertThat(split.owner()).isEmpty();
    assertThat(split.method())
        .as("the module path is not the method's name, and the arity is the last segment")
        .isEqualTo("modA/UserStore");
  }

  @Test
  @DisplayName("a nested class keeps the whole owner")
  void aNestedClassKeepsTheWholeOwner() {
    CalleeOwnerMethod split =
        CalleeKeyNormalizer.splitOwnerMethod("a.b.Outer.Inner.run/1", DOT, HASH);

    assertThat(split.owner()).isEqualTo("a.b.Outer.Inner");
    assertThat(split.method()).isEqualTo("run");
  }

  @Test
  @DisplayName("a signature without an arity is read the same way")
  void aSignatureWithoutAnArityIsReadTheSameWay() {
    CalleeOwnerMethod split = CalleeKeyNormalizer.splitOwnerMethod("pkg.Class.run", DOT, HASH);

    assertThat(split.owner()).isEqualTo("pkg.Class");
    assertThat(split.method()).isEqualTo("run");
  }

  @Test
  @DisplayName("a signature that names nothing names no method")
  void aSignatureThatNamesNothingNamesNoMethod() {
    assertThat(CalleeKeyNormalizer.methodNameOf("", DOT, HASH)).isEmpty();
    assertThat(CalleeKeyNormalizer.methodNameOf(null, DOT, HASH)).isNull();
  }

  @Test
  @DisplayName("a double colon that ends the qualified name is the name")
  void aDoubleColonThatEndsTheQualifiedNameIsTheName() {
    // Scala spells its collection operators `owner.::`, and there the double colon IS
    // the method's name -- there is no name behind it.
    CalleeOwnerMethod split =
        CalleeKeyNormalizer.splitOwnerMethod("owner.::", DOT, BACKSLASH, SCOPE);

    assertThat(split.owner()).isEqualTo("owner");
    assertThat(split.method()).isEqualTo("::");
  }

  @Test
  @DisplayName("a PHP method is cut at the double colon")
  void aPhpMethodIsCutAtTheDoubleColon() {
    CalleeOwnerMethod split =
        CalleeKeyNormalizer.splitOwnerMethod("\\PDO::query/1", DOT, BACKSLASH, SCOPE);

    assertThat(split.owner()).isEqualTo("\\PDO");
    assertThat(split.method()).isEqualTo("query");
  }

  @Test
  @DisplayName("a PHP namespace is cut at the backslash")
  void aPhpNamespaceIsCutAtTheBackslash() {
    CalleeOwnerMethod split =
        CalleeKeyNormalizer.splitOwnerMethod("App\\Support\\sanitize/1", DOT, BACKSLASH, SCOPE);

    assertThat(split.owner()).isEqualTo("App\\Support");
    assertThat(split.method()).isEqualTo("sanitize");
  }

  /**
   * The reader that knows EVERY front end's spelling.
   *
   * <p><b>Why this exists.</b> The separators are a parameter because each reader asks its own
   * question. A reader that has to recognise a call in any language has no such luxury: it needs
   * the dot, the hash, the namespace backslash and the double colon. The ORM rules are such a
   * reader -- they ask "is this an ORM accessor" of a call that may come from any front end -- and
   * before this they passed only the dot and the hash, so a PHP call was never readable.
   *
   * <p><b>Why the other languages are in the list.</b> The reader is shared. A change that fixed
   * PHP and moved a JVM, Go or Scala name would pass a PHP-only test, so every other spelling is
   * pinned here too -- including Scala's {@code owner.::}, where the double colon IS the method's
   * name and the multi-character rule has to keep holding.
   */
  @Test
  @DisplayName("every front end's spelling is read by the reader that knows them all")
  void everyFrontEndsSpellingIsReadByTheReaderThatKnowsThemAll() {
    CalleeOwnerMethod jvm = CalleeKeyNormalizer.splitOwnerMethodAll("pkg.Class.run/1");
    assertThat(jvm.owner()).isEqualTo("pkg.Class");
    assertThat(jvm.method()).isEqualTo("run");

    CalleeOwnerMethod bytecode = CalleeKeyNormalizer.splitOwnerMethodAll("pkg.Class#run/1");
    assertThat(bytecode.owner()).isEqualTo("pkg.Class");
    assertThat(bytecode.method()).isEqualTo("run");

    CalleeOwnerMethod phpMethod = CalleeKeyNormalizer.splitOwnerMethodAll("\\PDO::query/1");
    assertThat(phpMethod.owner()).isEqualTo("\\PDO");
    assertThat(phpMethod.method()).isEqualTo("query");

    CalleeOwnerMethod phpRepository =
        CalleeKeyNormalizer.splitOwnerMethodAll("App\\Repository\\UserRepository::findById/1");
    assertThat(phpRepository.owner()).isEqualTo("App\\Repository\\UserRepository");
    assertThat(phpRepository.method()).isEqualTo("findById");

    CalleeOwnerMethod go = CalleeKeyNormalizer.splitOwnerMethodAll("database/sql.DB.Close/0");
    assertThat(go.owner()).isEqualTo("database/sql.DB");
    assertThat(go.method()).isEqualTo("Close");

    // Scala spells its collection operators `owner.::`, and there the double colon IS
    // the method's name -- the multi-character rule still holds.
    CalleeOwnerMethod scala = CalleeKeyNormalizer.splitOwnerMethodAll("scala.collection.List.::/1");
    assertThat(scala.owner()).isEqualTo("scala.collection.List");
    assertThat(scala.method()).isEqualTo("::");
  }
}
