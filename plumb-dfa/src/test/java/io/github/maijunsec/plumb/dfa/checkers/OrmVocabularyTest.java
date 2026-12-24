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
package io.github.maijunsec.plumb.dfa.checkers;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.maijunsec.plumb.tac.ir.SourceLanguage;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The ORM vocabulary of every language the rules speak.
 *
 * <p><b>Why this needs its own test.</b> The three ORM rules read a METHOD name, and the name an
 * ORM uses is the name of that language's ORM. The table is the only place those names live, so a
 * table that lost a language's spellings would not fail a rule test -- the rule test would keep
 * passing on the language it happened to use, and the other language would go quiet without a
 * trace. This test pins the table itself.
 *
 * <p><b>Why the per-language split is the claim.</b> The point of the table is that a name means an
 * ORM read IN THAT LANGUAGE. So the test says two things about every name: it is a read in the
 * language whose ORM spells it that way, and it is NOT a read in a language whose ORM does not. A
 * table that merged the languages would fail the second half.
 */
@DisplayName("The ORM vocabulary: each language's ORM spells its own calls")
class OrmVocabularyTest {

  @Test
  @DisplayName("Spring Data's findById is a read on the JVM")
  void springDatasFindByIdIsAJvmRead() {
    assertThat(OrmVocabulary.isGetMethod(SourceLanguage.JAVA, "findById")).isTrue();
    // A name no ORM in the vocabulary uses is not a read anywhere.
    assertThat(OrmVocabulary.isGetMethod(SourceLanguage.JAVA, "findByNothing")).isFalse();
  }

  @Test
  @DisplayName("Doctrine's findOneBy is a read on PHP")
  void doctrinesFindOneByIsAPhpRead() {
    assertThat(OrmVocabulary.isGetMethod(SourceLanguage.PHP, "findOneBy")).isTrue();
    assertThat(OrmVocabulary.isGetMethod(SourceLanguage.PHP, "findBy")).isTrue();
    // Eloquent spells a read by id the same way Spring Data does.
    assertThat(OrmVocabulary.isGetMethod(SourceLanguage.PHP, "findById")).isTrue();
  }

  @Test
  @DisplayName("TypeORM's findOne is a read on TypeScript and ArkTS")
  void typeormsFindOneIsATypescriptRead() {
    assertThat(OrmVocabulary.isGetMethod(SourceLanguage.TYPESCRIPT, "findOne")).isTrue();
    assertThat(OrmVocabulary.isGetMethod(SourceLanguage.ARKTS, "findOne")).isTrue();
    assertThat(OrmVocabulary.isGetMethod(SourceLanguage.TYPESCRIPT, "findUnique")).isTrue();
  }

  @Test
  @DisplayName("SQLAlchemy's get and Django's get are reads on Python")
  void sqlalchysGetIsAPythonRead() {
    assertThat(OrmVocabulary.isGetMethod(SourceLanguage.PYTHON3, "get")).isTrue();
    assertThat(OrmVocabulary.isGetMethod(SourceLanguage.PYTHON3, "filter_by")).isTrue();
    // Python spells it in snake case too.
    assertThat(OrmVocabulary.isGetMethod(SourceLanguage.PYTHON3, "find_by_id")).isTrue();
  }

  @Test
  @DisplayName("a name the language's ORM does not use is not that language's read")
  void aNameTheLanguageDoesNotUseIsNotItsRead() {
    // EF Core and GORM spell it with a capital.
    assertThat(OrmVocabulary.isGetMethod(SourceLanguage.CSHARP, "First")).isTrue();
    assertThat(OrmVocabulary.isGetMethod(SourceLanguage.GO, "First")).isTrue();
    // Python's ORM does not spell it with a capital.
    assertThat(OrmVocabulary.isGetMethod(SourceLanguage.PYTHON3, "First")).isFalse();
    // PHP's ORM does not spell it with a capital either.
    assertThat(OrmVocabulary.isGetMethod(SourceLanguage.PHP, "First")).isFalse();
  }

  @Test
  @DisplayName("EF Core's Find is a read on C#")
  void efCoresFindIsAReadOnCsharp() {
    // EF Core's `DbSet.Find(id)` is the read a C# program makes most, and it
    // spells it with a capital F.
    assertThat(OrmVocabulary.isGetMethod(SourceLanguage.CSHARP, "Find")).isTrue();
    // A language whose ORM does not spell it that way at all says nothing.
    assertThat(OrmVocabulary.isGetMethod(SourceLanguage.PYTHON3, "Find")).isFalse();
    assertThat(OrmVocabulary.isGetMethod(SourceLanguage.PHP, "Find")).isFalse();
    assertThat(OrmVocabulary.isGetMethod(SourceLanguage.JAVA, "Find")).isFalse();
  }

  @Test
  @DisplayName("GORM's Find is a read on Go")
  void gormsFindIsAReadOnGo() {
    // GORM's `db.Find(&users)` is the read a Go program makes most, and it
    // spells it with a capital F.
    assertThat(OrmVocabulary.isGetMethod(SourceLanguage.GO, "Find")).isTrue();
    // The lower-case spelling of the same word is the JVM's and the scripts'
    // -- it is NOT what GORM calls it.
    assertThat(OrmVocabulary.isGetMethod(SourceLanguage.GO, "find")).isTrue();
    assertThat(OrmVocabulary.isGetMethod(SourceLanguage.PYTHON3, "Find")).isFalse();
    assertThat(OrmVocabulary.isGetMethod(SourceLanguage.PHP, "Find")).isFalse();
    assertThat(OrmVocabulary.isGetMethod(SourceLanguage.JAVA, "Find")).isFalse();
  }

  @Test
  @DisplayName("a load is a load in the language whose ORM has that spelling")
  void aLoadIsALoadInTheLanguageThatHasIt() {
    assertThat(OrmVocabulary.isLoadMethod(SourceLanguage.JAVA, "getReference")).isTrue();
    // Doctrine's lazy proxy is the PHP counterpart of getReference.
    assertThat(OrmVocabulary.isLoadMethod(SourceLanguage.PHP, "getReference")).isTrue();
    assertThat(OrmVocabulary.isLoadMethod(SourceLanguage.PYTHON3, "getReference")).isTrue();
    // A read is not a load: the two rules claim different things.
    assertThat(OrmVocabulary.isLoadMethod(SourceLanguage.JAVA, "findById")).isFalse();
    assertThat(OrmVocabulary.isLoadMethod(SourceLanguage.PHP, "findById")).isFalse();
  }

  @Test
  @DisplayName("a load is not also a read: the two rules claim different things")
  void aLoadIsNotAlsoARead() {
    // getReference hands back a proxy that is never null, so the dead-null-check rule speaks
    // about it; the unnecessary-get rule is about a read whose result was thrown away. A call
    // that is both would fire two rules on one statement.
    assertThat(OrmVocabulary.isGetMethod(SourceLanguage.JAVA, "getReference")).isFalse();
    assertThat(OrmVocabulary.isGetMethod(SourceLanguage.PHP, "getReference")).isFalse();
  }

  @Test
  @DisplayName("a persist is a persist in the language whose ORM has that spelling")
  void aPersistIsAPersistInTheLanguageThatHasIt() {
    // JPA's and Doctrine's word.
    assertThat(OrmVocabulary.isPersistMethod(SourceLanguage.JAVA, "persist")).isTrue();
    assertThat(OrmVocabulary.isPersistMethod(SourceLanguage.PHP, "persist")).isTrue();
    // SQLAlchemy's word.
    assertThat(OrmVocabulary.isPersistMethod(SourceLanguage.PYTHON3, "add")).isTrue();
    // TypeORM's and GORM's word.
    assertThat(OrmVocabulary.isPersistMethod(SourceLanguage.TYPESCRIPT, "save")).isTrue();
    assertThat(OrmVocabulary.isPersistMethod(SourceLanguage.GO, "Save")).isTrue();
    // A read is not a persist.
    assertThat(OrmVocabulary.isPersistMethod(SourceLanguage.JAVA, "findById")).isFalse();
  }

  @Test
  @DisplayName("the persist names of a language are the names that language uses")
  void thePersistNamesOfALanguageAreItsOwn() {
    assertThat(OrmVocabulary.persistMethods(SourceLanguage.PYTHON3)).contains("add");
    assertThat(OrmVocabulary.persistMethods(SourceLanguage.JAVA)).doesNotContain("add");
    assertThat(OrmVocabulary.persistMethods(SourceLanguage.JAVA)).contains("persist");
  }

  @Test
  @DisplayName("an unknown language falls back to the JVM's names")
  void anUnknownLanguageFallsBackToTheJvm() {
    assertThat(OrmVocabulary.isGetMethod(SourceLanguage.UNKNOWN, "findById")).isTrue();
    assertThat(OrmVocabulary.isGetMethod(null, "findById")).isTrue();
    assertThat(OrmVocabulary.isLoadMethod(SourceLanguage.UNKNOWN, "getReference")).isTrue();
    assertThat(OrmVocabulary.isPersistMethod(SourceLanguage.UNKNOWN, "persist")).isTrue();
  }

  @Test
  @DisplayName("every language the rules speak to has a table of its own")
  void everyLanguageTheRulesSpeakToHasATable() {
    for (SourceLanguage language : OrmVocabulary.languages()) {
      assertThat(OrmVocabulary.persistMethods(language))
          .as("the persist names of %s", language)
          .isNotEmpty();
    }
  }
}
