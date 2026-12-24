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

import io.github.maijunsec.plumb.dfa.semantics.LanguageSemantics.TaintBehaviour;
import io.github.maijunsec.plumb.tac.ir.SourceLanguage;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The library semantics must be data, and the data must be per language.
 *
 * <p><b>What this pins.</b> The taint engine used to decide "does this call carry its argument's
 * taint through?" by writing {@code "java.lang.String.trim/"} inline, across 19 files. That made
 * three things impossible:
 *
 * <ol>
 *   <li>Adding a language. A Kotlin frontend had no way to say that {@code
 *       kotlin.text.StringsKt.trim/1} behaves like {@code String.trim}, except by editing
 *       Java-centric checks in the engine.
 *   <li>Seeing the whole catalogue. The set of prefixes was the real knowledge, and it was smeared
 *       across whichever file happened to need it.
 *   <li>Testing it. There was no single place to assert "trim preserves, parseInt does not".
 * </ol>
 */
class LanguageSemanticsTest {

  /**
   * Java's table must classify the calls the engine depends on.
   *
   * <p>These are the calls whose behaviour the taint engine's correctness rests on. If {@code trim}
   * were classified as dissociating, a tainted string would stop being tainted at the trim and a
   * downstream sink would report clean.
   */
  @Test
  @DisplayName("Java's table classifies the calls the taint engine depends on")
  void javaTableClassifiesTheCallsThatMatter() {
    LanguageSemantics java = LanguageSemanticsRegistry.javaSemantics();

    // Preserves: the result is derived from the input.
    assertThat(java.behaviourOf("java.lang.String.trim/1")).isEqualTo(TaintBehaviour.PRESERVES);
    assertThat(java.behaviourOf("java.lang.String.substring/2"))
        .isEqualTo(TaintBehaviour.PRESERVES);
    assertThat(java.behaviourOf("java.lang.String.concat/1")).isEqualTo(TaintBehaviour.PRESERVES);
    assertThat(java.behaviourOf("java.lang.String.format/2")).isEqualTo(TaintBehaviour.PRESERVES);
    assertThat(java.behaviourOf("java.lang.String.join/2")).isEqualTo(TaintBehaviour.PRESERVES);
    assertThat(java.behaviourOf("java.lang.Throwable.getMessage/0"))
        .isEqualTo(TaintBehaviour.PRESERVES);

    // Dissociates: the result is not the input.
    assertThat(java.behaviourOf("java.lang.Integer.parseInt/1"))
        .isEqualTo(TaintBehaviour.DISSOCIATES);
    assertThat(java.behaviourOf("java.lang.Long.parseLong/1"))
        .isEqualTo(TaintBehaviour.DISSOCIATES);
    assertThat(java.behaviourOf("java.lang.String.getBytes/1"))
        .isEqualTo(TaintBehaviour.DISSOCIATES);
  }

  /**
   * An unknown callee must be assumed to preserve taint.
   *
   * <p>This is the load-bearing default. A call the engine has not learned about is a hole in the
   * analysis; assuming it does <em>not</em> pass taint through drops the taint at every unknown API
   * boundary, and a dropped taint is a missed vulnerability. Assuming it does pass taint through
   * costs a possible false positive on an unmodelled API -- a visible, fixable cost.
   */
  @Test
  @DisplayName("an unknown callee is assumed to preserve taint")
  void unknownCalleesPreserveTaint() {
    LanguageSemantics java = LanguageSemanticsRegistry.javaSemantics();

    assertThat(java.behaviourOf("com.example.Something.unknown/1"))
        .isEqualTo(TaintBehaviour.UNKNOWN);
    assertThat(java.preservesTaint("com.example.Something.unknown/1"))
        .as("an unmodelled call must not drop the taint")
        .isTrue();
  }

  /**
   * The table must be per language.
   *
   * <p>Kotlin's stdlib has its own names for the same behaviour. A Kotlin function that calls
   * {@code trim} must be recognised just like a Java one -- and that only works if the table is
   * selected by the function's language.
   */
  @Test
  @DisplayName("the table is selected by language")
  void theTableIsSelectedByLanguage() {
    LanguageSemanticsRegistry registry = LanguageSemanticsRegistry.withDefaults();

    assertThat(registry.forLanguage(SourceLanguage.JAVA).behaviourOf("java.lang.String.trim/1"))
        .isEqualTo(TaintBehaviour.PRESERVES);
    assertThat(
            registry.forLanguage(SourceLanguage.KOTLIN).behaviourOf("kotlin.text.StringsKt.trim/1"))
        .as("Kotlin's stdlib name must be recognised")
        .isEqualTo(TaintBehaviour.PRESERVES);
  }

  /**
   * A language with no table must still answer.
   *
   * <p>Every language Plumb can analyse has a table now, but the mechanism for a language that has
   * none must keep working: the empty table makes every callee unknown, and the conservative
   * default applies. This is what a newly added language gets before its semantics are written
   * down.
   */
  @Test
  @DisplayName("a language with no table gets the conservative default")
  void aLanguageWithNoTableGetsTheDefault() {
    LanguageSemanticsRegistry registry = new LanguageSemanticsRegistry();

    LanguageSemantics unknown = registry.forLanguage(SourceLanguage.SCALA);
    assertThat(unknown.entries()).isEmpty();
    assertThat(unknown.behaviourOf("scala.Predef.println/1")).isEqualTo(TaintBehaviour.UNKNOWN);
    assertThat(unknown.preservesTaint("scala.Predef.println/1"))
        .as("an unwritten table must not drop taint")
        .isTrue();
  }

  /**
   * Scala's table must classify the calls the taint engine depends on.
   *
   * <p><b>Every owner here was MEASURED</b> by running the Scala frontend over a probe of the
   * standard library's String operations, not inferred from the source text. The measurement
   * matters because a Scala {@code String} is a {@code java.lang.String}: {@code s.trim} resolves
   * to {@code java.lang.String.trim}, while {@code s.take} resolves to {@code
   * scala.collection.StringOps.take}. A table written from the source text alone would have named
   * owners that never appear in the IR, and every entry would have been dead.
   */
  @Test
  @DisplayName("Scala's table classifies the measured Scala owners")
  void scalaTableClassifiesTheMeasuredOwners() {
    LanguageSemantics scala = LanguageSemanticsRegistry.scalaSemantics();

    // A Scala String IS a java.lang.String: these resolve to java.lang.String.
    assertThat(scala.behaviourOf("java.lang.String.trim/0")).isEqualTo(TaintBehaviour.PRESERVES);
    assertThat(scala.behaviourOf("java.lang.String.substring/1"))
        .isEqualTo(TaintBehaviour.PRESERVES);
    assertThat(scala.behaviourOf("java.lang.String.concat/1")).isEqualTo(TaintBehaviour.PRESERVES);
    assertThat(scala.behaviourOf("java.lang.String.split/1")).isEqualTo(TaintBehaviour.PRESERVES);
    assertThat(scala.behaviourOf("java.lang.String.toLowerCase/0"))
        .isEqualTo(TaintBehaviour.PRESERVES);
    assertThat(scala.behaviourOf("java.lang.String.replace/2")).isEqualTo(TaintBehaviour.PRESERVES);

    // These resolve to java.lang.String too, and they REMOVE the taint.
    assertThat(scala.behaviourOf("java.lang.String.length/0"))
        .isEqualTo(TaintBehaviour.DISSOCIATES);
    assertThat(scala.behaviourOf("java.lang.String.hashCode/0"))
        .isEqualTo(TaintBehaviour.DISSOCIATES);
    assertThat(scala.behaviourOf("java.lang.String.isEmpty/0"))
        .isEqualTo(TaintBehaviour.DISSOCIATES);
    assertThat(scala.behaviourOf("java.lang.String.getBytes/0"))
        .isEqualTo(TaintBehaviour.DISSOCIATES);

    // The StringOps-only operations resolve to scala.collection.StringOps.
    assertThat(scala.behaviourOf("scala.collection.StringOps.take/1"))
        .isEqualTo(TaintBehaviour.PRESERVES);
    assertThat(scala.behaviourOf("scala.collection.StringOps.drop/1"))
        .isEqualTo(TaintBehaviour.PRESERVES);
    assertThat(scala.behaviourOf("scala.collection.StringOps.stripPrefix/1"))
        .isEqualTo(TaintBehaviour.PRESERVES);

    // The implicit conversion that wraps a String into a StringOps.
    assertThat(scala.behaviourOf("scala.Predef$.augmentString/1"))
        .isEqualTo(TaintBehaviour.PRESERVES);

    // An interpolated string carries the interpolated parts.
    assertThat(scala.behaviourOf("scala.StringContext.s/1")).isEqualTo(TaintBehaviour.PRESERVES);
  }

  /**
   * The Scala table must not name owners the frontend never emits.
   *
   * <p>Scala 3 emits these operations as static extension methods ({@code toInt$extension}), but
   * the frontend resolves them to the instance method the compiler ultimately calls, so the emitted
   * key carries no {@code $extension} suffix. A table written against the library's own method
   * names would match nothing: every entry would be dead, and the table would look populated while
   * changing no behaviour.
   *
   * <p>This test is the guard against that: it asserts the table does NOT contain the extension
   * spelling, and that the operation it DOES contain is reachable.
   */
  @Test
  @DisplayName("the Scala table names the resolved owner, not the library's extension spelling")
  void scalaTableNamesTheResolvedOwner() {
    LanguageSemantics scala = LanguageSemanticsRegistry.scalaSemantics();

    assertThat(scala.behaviourOf("scala.collection.StringOps.toInt$extension/0"))
        .as("the frontend never emits the $extension spelling")
        .isEqualTo(TaintBehaviour.UNKNOWN);
    assertThat(scala.behaviourOf("scala.collection.StringOps.take$extension/1"))
        .as("the frontend never emits the $extension spelling")
        .isEqualTo(TaintBehaviour.UNKNOWN);
    assertThat(scala.behaviourOf("scala.collection.StringOps.take/1"))
        .as("the operation the frontend CAN lower is classified")
        .isEqualTo(TaintBehaviour.PRESERVES);
  }

  /**
   * The registry must carry a Scala table.
   *
   * <p>Before the Scala table existed, every Scala callee was {@link TaintBehaviour#UNKNOWN}, and
   * the engine's conservative default made every Scala call taint-preserving -- including {@code
   * s.length} and {@code s.hashCode}, whose whole purpose is to remove taint.
   */
  @Test
  @DisplayName("the registry carries a Scala table")
  void theRegistryCarriesAScalaTable() {
    LanguageSemanticsRegistry registry = LanguageSemanticsRegistry.withDefaults();

    assertThat(registry.languages()).contains(SourceLanguage.SCALA);
    assertThat(registry.forLanguage(SourceLanguage.SCALA).entries()).isNotEmpty();
    assertThat(registry.forLanguage(SourceLanguage.SCALA).behaviourOf("java.lang.String.length/0"))
        .as("a Scala call to length must not be treated as taint-preserving")
        .isEqualTo(TaintBehaviour.DISSOCIATES);
  }

  /**
   * C#'s table must classify the calls the taint engine depends on.
   *
   * <p><b>Every key here was MEASURED</b> by running the C# frontend over a probe of the .NET
   * string and IO operations, not inferred from the source text. The measurement matters because
   * .NET spells several operations differently from the source text suggests:
   *
   * <ul>
   *   <li>A <b>property</b> is a method call: {@code s.Length} resolves to {@code
   *       System.String.get_Length/0}, not to a {@code Length} member.
   *   <li>The <b>{@code +} operator</b> lowers to {@code System.String.Concat/2}.
   * </ul>
   *
   * <p>A table written from the source text alone would have named keys that never appear in the
   * IR, and every entry would have been dead.
   */
  @Test
  @DisplayName("C#'s table classifies the measured .NET callee keys")
  void csharpTableClassifiesTheMeasuredKeys() {
    LanguageSemantics csharp = LanguageSemanticsRegistry.csharpSemantics();

    // Preserves: the result is derived from the input.
    assertThat(csharp.behaviourOf("System.String.Trim/0")).isEqualTo(TaintBehaviour.PRESERVES);
    assertThat(csharp.behaviourOf("System.String.Substring/1")).isEqualTo(TaintBehaviour.PRESERVES);
    assertThat(csharp.behaviourOf("System.String.Replace/2")).isEqualTo(TaintBehaviour.PRESERVES);
    assertThat(csharp.behaviourOf("System.String.Split/2")).isEqualTo(TaintBehaviour.PRESERVES);
    assertThat(csharp.behaviourOf("System.String.ToUpper/0")).isEqualTo(TaintBehaviour.PRESERVES);
    assertThat(csharp.behaviourOf("System.String.ToLowerInvariant/0"))
        .isEqualTo(TaintBehaviour.PRESERVES);
    assertThat(csharp.behaviourOf("System.String.Format/2")).isEqualTo(TaintBehaviour.PRESERVES);

    // The + operator on strings is a call to String.Concat.
    assertThat(csharp.behaviourOf("System.String.Concat/2")).isEqualTo(TaintBehaviour.PRESERVES);

    // A builder carries what was appended to it.
    assertThat(csharp.behaviourOf("System.Text.StringBuilder.Append/1"))
        .isEqualTo(TaintBehaviour.PRESERVES);
    assertThat(csharp.behaviourOf("System.Text.StringBuilder.ToString/0"))
        .isEqualTo(TaintBehaviour.PRESERVES);

    // Dissociates: the result is not the input.
    // A property is a method: s.Length is System.String.get_Length/0.
    assertThat(csharp.behaviourOf("System.String.get_Length/0"))
        .isEqualTo(TaintBehaviour.DISSOCIATES);
    assertThat(csharp.behaviourOf("System.String.GetHashCode/0"))
        .isEqualTo(TaintBehaviour.DISSOCIATES);
    assertThat(csharp.behaviourOf("System.String.CompareTo/1"))
        .isEqualTo(TaintBehaviour.DISSOCIATES);
    assertThat(csharp.behaviourOf("System.String.Equals/1")).isEqualTo(TaintBehaviour.DISSOCIATES);
    assertThat(csharp.behaviourOf("System.String.Contains/1"))
        .isEqualTo(TaintBehaviour.DISSOCIATES);
    assertThat(csharp.behaviourOf("System.String.GetBytes/0"))
        .isEqualTo(TaintBehaviour.DISSOCIATES);
    assertThat(csharp.behaviourOf("System.String.ToCharArray/0"))
        .isEqualTo(TaintBehaviour.DISSOCIATES);

    // Numeric parsing: the result is a number, not the input text.
    assertThat(csharp.behaviourOf("System.Int32.Parse/1")).isEqualTo(TaintBehaviour.DISSOCIATES);
    assertThat(csharp.behaviourOf("System.Double.Parse/1")).isEqualTo(TaintBehaviour.DISSOCIATES);
  }

  /**
   * The C# table must not name the property spelling.
   *
   * <p>This is the guard against a table that <em>looks</em> populated while changing no behaviour:
   * {@code System.String.Length} is not a callee key the frontend ever emits, because a C# property
   * is lowered to a {@code get_} accessor call. An entry written against the property name would
   * match nothing.
   */
  @Test
  @DisplayName("the C# table names the accessor, not the property")
  void csharpTableNamesTheAccessorNotTheProperty() {
    LanguageSemantics csharp = LanguageSemanticsRegistry.csharpSemantics();

    assertThat(csharp.behaviourOf("System.String.Length/0"))
        .as("the frontend never emits the property spelling")
        .isEqualTo(TaintBehaviour.UNKNOWN);
    assertThat(csharp.behaviourOf("System.String.get_Length/0"))
        .as("the accessor the frontend CAN lower is classified")
        .isEqualTo(TaintBehaviour.DISSOCIATES);
  }

  /**
   * The registry must carry a C# table.
   *
   * <p>Before the C# table existed, {@code SourceLanguage.CSHARP} appeared nowhere in the engine's
   * production code: every C# callee was {@link TaintBehaviour#UNKNOWN}, and the engine's
   * conservative default made every C# call taint-preserving -- including {@code s.Length} and
   * {@code s.GetHashCode()}, whose whole purpose is to remove taint.
   */
  @Test
  @DisplayName("the registry carries a C# table")
  void theRegistryCarriesACsharpTable() {
    LanguageSemanticsRegistry registry = LanguageSemanticsRegistry.withDefaults();

    assertThat(registry.languages()).contains(SourceLanguage.CSHARP);
    assertThat(registry.forLanguage(SourceLanguage.CSHARP).entries()).isNotEmpty();
    assertThat(
            registry.forLanguage(SourceLanguage.CSHARP).behaviourOf("System.String.get_Length/0"))
        .as("a C# call to Length must not be treated as taint-preserving")
        .isEqualTo(TaintBehaviour.DISSOCIATES);
  }

  /**
   * Go's table classifies the measured Go callee keys.
   *
   * <p>The keys below were MEASURED: the Go front end was run over a probe program that calls each
   * of them, and the callee signature it produced was read back out of the TAC. A table entry
   * written from the Go documentation alone would name {@code fmt.Sprintf} where the front end
   * emits {@code fmt.Sprintf/2}, and the entry would match nothing.
   */
  @Test
  @DisplayName("Go's table classifies the measured Go callee keys")
  void goTableClassifiesTheMeasuredKeys() {
    LanguageSemantics go = LanguageSemanticsRegistry.goSemantics();

    // Preserves: the result is built from the input.
    assertThat(go.behaviourOf("strings.TrimSpace/1")).isEqualTo(TaintBehaviour.PRESERVES);
    assertThat(go.behaviourOf("strings.Replace/3")).isEqualTo(TaintBehaviour.PRESERVES);
    assertThat(go.behaviourOf("strings.Join/2")).isEqualTo(TaintBehaviour.PRESERVES);
    assertThat(go.behaviourOf("path/filepath.Join/2")).isEqualTo(TaintBehaviour.PRESERVES);
    assertThat(go.behaviourOf("net/url.QueryEscape/1")).isEqualTo(TaintBehaviour.PRESERVES);

    // The format functions. Without these the taint stops AT the call: the
    // formatted result would look clean, and every sink downstream of it
    // would be blind.
    assertThat(go.behaviourOf("fmt.Sprintf/2")).isEqualTo(TaintBehaviour.PRESERVES);
    assertThat(go.behaviourOf("fmt.Sprint/1")).isEqualTo(TaintBehaviour.PRESERVES);
    assertThat(go.behaviourOf("fmt.Errorf/2")).isEqualTo(TaintBehaviour.PRESERVES);

    // A reader or a buffer built over tainted bytes carries that taint.
    assertThat(go.behaviourOf("io.ReadAll/1")).isEqualTo(TaintBehaviour.PRESERVES);
    assertThat(go.behaviourOf("strings.NewReader/1")).isEqualTo(TaintBehaviour.PRESERVES);
    assertThat(go.behaviourOf("bytes.NewBufferString/1")).isEqualTo(TaintBehaviour.PRESERVES);

    // Dissociates: the result is not the input.
    // `fmt.Fprintf` returns the number of bytes written, which carries
    // nothing -- the WRITE is the sink, and the sink table names it.
    assertThat(go.behaviourOf("fmt.Fprintf/2")).isEqualTo(TaintBehaviour.DISSOCIATES);
    assertThat(go.behaviourOf("crypto/sha256.Sum256/1")).isEqualTo(TaintBehaviour.DISSOCIATES);
    assertThat(go.behaviourOf("strconv.Atoi/1")).isEqualTo(TaintBehaviour.DISSOCIATES);
    assertThat(go.behaviourOf("strconv.FormatInt/2")).isEqualTo(TaintBehaviour.DISSOCIATES);
  }

  /**
   * The registry must carry a Go table.
   *
   * <p>Without one, every Go callee was {@link TaintBehaviour#UNKNOWN}, and the engine's
   * conservative default made every Go call taint-preserving -- including {@code strconv.Atoi},
   * whose whole purpose is to turn text into a number.
   */
  @Test
  @DisplayName("the registry carries a Go table")
  void theRegistryCarriesAGoTable() {
    LanguageSemanticsRegistry registry = LanguageSemanticsRegistry.withDefaults();

    assertThat(registry.languages()).contains(SourceLanguage.GO);
    assertThat(registry.forLanguage(SourceLanguage.GO).entries()).isNotEmpty();
    assertThat(registry.forLanguage(SourceLanguage.GO).behaviourOf("strconv.Atoi/1"))
        .as("a Go call to Atoi must not be treated as taint-preserving")
        .isEqualTo(TaintBehaviour.DISSOCIATES);
  }

  /**
   * A black-box call must be distinguishable.
   *
   * <p>The engine uses this to decide whether to emit an {@code UNINTERPRETED} instruction: "I
   * could not see inside this call" must be a fact in the IR, not an absence of a summary.
   */
  @Test
  @DisplayName("a black-box call is distinguishable from an unknown one")
  void blackBoxIsDistinguishable() {
    LanguageSemantics custom =
        LanguageSemantics.of(SourceLanguage.JAVA, "com.example.Opaque/1", TaintBehaviour.BLACK_BOX);

    assertThat(custom.isBlackBox("com.example.Opaque/1")).isTrue();
    assertThat(custom.isBlackBox("com.example.Other/1")).isFalse();
    assertThat(custom.behaviourOf("com.example.Other/1")).isEqualTo(TaintBehaviour.UNKNOWN);
  }

  /**
   * PHP's table names the GLOBAL FUNCTION, and a method must not inherit one.
   *
   * <p><b>Why this needs its own test.</b> A PHP method is written {@code owner::member}, and the
   * side car emits it that way -- {@code \PDO::trim/1} is a method called trim. The taint engine
   * reads the method's name out of such a key, because it asks "is this a method named trim?". The
   * table asks a different question: "is this the GLOBAL function trim?", and its entries are the
   * operations PHP's standard library exposes as global functions.
   *
   * <p><b>Why the difference matters in BOTH directions.</b> A method that happens to be called
   * {@code intval} must not be read as the global function {@code intval}, or the taint would be
   * dropped at the call -- a false negative on a program that does nothing of the sort. And a
   * method that happens to be called {@code trim} must not be read as the global function {@code
   * trim} either, or the table would claim a behaviour it knows nothing about.
   *
   * <p><b>Why the conservative default still holds.</b> An unmodelled call preserves the taint, so
   * a method the table has no entry for does not lose the taint -- it simply has no claim.
   */
  @Test
  @DisplayName("PHP's table names the global function, not a method that shares its name")
  void phpTableNamesTheGlobalFunctionNotAMethodThatSharesItsName() {
    LanguageSemantics php = LanguageSemanticsRegistry.phpSemantics();

    // The global functions. PHP writes a global function with a leading backslash.
    assertThat(php.behaviourOf("\\trim/1")).isEqualTo(TaintBehaviour.PRESERVES);
    assertThat(php.behaviourOf("\\intval/1")).isEqualTo(TaintBehaviour.DISSOCIATES);

    // The METHOD that happens to carry the same name. Neither claim is the table's to make.
    assertThat(php.behaviourOf("\\PDO::trim/1"))
        .as("a method must not inherit the global function's PRESERVES claim")
        .isEqualTo(TaintBehaviour.UNKNOWN);
    assertThat(php.behaviourOf("\\PDO::intval/1"))
        .as("a method must not inherit the global function's DISSOCIATES claim either")
        .isEqualTo(TaintBehaviour.UNKNOWN);
  }

  /**
   * The table's reader ends the name where the GLOBAL function's name ends.
   *
   * <p>This is the other half of the change, and it is a claim about the reader itself: the table
   * reads the WHOLE qualified name of a PHP key, so a method's name never matches a global
   * function's entry. The taint engine's reader does the opposite -- it ends the name after the
   * double colon -- because it asks about METHODS. The two readers deliberately disagree, and this
   * is the pin on the disagreement.
   */
  @Test
  @DisplayName("the table's reader ends a PHP name at the global function's name")
  void theTablesReaderEndsAPhpNameAtTheGlobalFunctionsName() {
    assertThat(LanguageSemantics.methodNameOf("\\trim/1")).isEqualTo("trim");
    assertThat(LanguageSemantics.methodNameOf("\\App\\Support\\sanitize/1")).isEqualTo("sanitize");
    assertThat(LanguageSemantics.methodNameOf("\\PDO::trim/1"))
        .as("a method's key is read whole, so the name is not the method's name")
        .isEqualTo("PDO::trim");
    assertThat(LanguageSemantics.methodNameOf("\\PDO::query/1")).isEqualTo("PDO::query");
  }

  /** A malformed table must be rejected rather than silently half-built. */
  @Test
  @DisplayName("a malformed table is rejected")
  void aMalformedTableIsRejected() {
    org.junit.jupiter.api.Assertions.assertThrows(
        IllegalArgumentException.class,
        () -> LanguageSemantics.of(SourceLanguage.JAVA, "only-a-prefix"));
  }
}
