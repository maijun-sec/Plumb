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

import io.github.maijunsec.plumb.tac.ir.SourceLanguage;
import java.util.EnumMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The ORM vocabulary of every language the rules speak.
 *
 * <p><b>Why this exists.</b> The three ORM rules match on the METHOD name of a callee, and the
 * names an ORM uses are the names of the ORM. A Spring Data repository says {@code findById}; a
 * Doctrine repository says {@code findOneBy}; a TypeORM repository says {@code findOne}; a
 * SQLAlchemy session says {@code get}. Those are four spellings of one idea, and the rules used to
 * know only the first one -- so on every other language they said nothing, while the CODE they were
 * written for was right there.
 *
 * <p><b>Why the table is per language and not one big table.</b> A name like {@code find} is not an
 * ORM name on its own: a {@code List} has a {@code find}, a {@code Map} has a {@code get}. What
 * makes the call an ORM call is the pair -- the name AND the owner -- and the owner is read
 * separately by {@link OrmEvidence}. Splitting the names per language keeps each table to the
 * spellings that language's ORMs actually use, which is what makes the pair meaningful: on a PHP
 * program {@code find} means Doctrine, and on a Java program it means Spring Data.
 *
 * <p><b>What a language's table does NOT say.</b> It does not say the call IS an ORM call. A PHP
 * {@code find} on a class called {@code UserRepository} is an ORM call; the same {@code find} on a
 * class called {@code TextFinder} is not, and the evidence says so.
 *
 * <p><b>The unknown language.</b> A program whose language the front end did not record falls back
 * to the JVM table, because that is the one the rules were written against and the one that keeps
 * the behaviour of an unlabelled program predictable.
 */
public final class OrmVocabulary {

  /** The method names that read one entity, per language. */
  private static final Map<SourceLanguage, Set<String>> GET_METHODS = getTable();

  /** The method names that load one entity, per language. */
  private static final Map<SourceLanguage, Set<String>> LOAD_METHODS = loadTable();

  /**
   * The method names that persist one entity, per language.
   *
   * <p><b>Why this table is per language too.</b> {@code save} is Spring Data's and TypeORM's and
   * GORM's word; {@code add} is SQLAlchemy's; {@code persist} is JPA's and Doctrine's. A language's
   * own ORM word is the one that names the entity, and the rule that fires on a persist call is a
   * rule about the ENTITY -- so the name has to be the one that language uses for it.
   */
  private static final Map<SourceLanguage, Set<String>> PERSIST_METHODS = persistTable();

  /** The table the unknown language falls back to. */
  private static final SourceLanguage FALLBACK = SourceLanguage.JAVA;

  private OrmVocabulary() {}

  /**
   * Is this method name one of the language's "read one entity" names?
   *
   * @param language the language of the program being analysed
   * @param method the method name the callee key ends with
   * @return whether the name is a read
   */
  public static boolean isGetMethod(SourceLanguage language, String method) {
    return method != null && tableFor(GET_METHODS, language).contains(method);
  }

  /**
   * Is this method name one of the language's "load one entity" names?
   *
   * @param language the language of the program being analysed
   * @param method the method name the callee key ends with
   * @return whether the name is a load
   */
  public static boolean isLoadMethod(SourceLanguage language, String method) {
    return method != null && tableFor(LOAD_METHODS, language).contains(method);
  }

  /**
   * Is this method name one of the language's "persist one entity" names?
   *
   * @param language the language of the program being analysed
   * @param method the method name the callee key ends with
   * @return whether the name is a persist
   */
  public static boolean isPersistMethod(SourceLanguage language, String method) {
    return method != null && tableFor(PERSIST_METHODS, language).contains(method);
  }

  /**
   * The persist names of one language.
   *
   * @param language the language of the program being analysed
   * @return the names that language's ORM uses to persist an entity
   */
  public static Set<String> persistMethods(SourceLanguage language) {
    return tableFor(PERSIST_METHODS, language);
  }

  /**
   * The method names of one table, for the language that is being analysed.
   *
   * @param table the table to read
   * @param language the language of the program being analysed
   * @return the names that apply to that language
   */
  private static Set<String> tableFor(Map<SourceLanguage, Set<String>> table, SourceLanguage lang) {
    SourceLanguage key = lang == null ? FALLBACK : lang;
    Set<String> names = table.get(key);
    return names == null ? table.get(FALLBACK) : names;
  }

  /**
   * The languages this vocabulary has a table for.
   *
   * @return the languages with their own names
   */
  public static List<SourceLanguage> languages() {
    return List.of(
        SourceLanguage.JAVA,
        SourceLanguage.KOTLIN,
        SourceLanguage.SCALA,
        SourceLanguage.GROOVY,
        SourceLanguage.PHP,
        SourceLanguage.PYTHON3,
        SourceLanguage.TYPESCRIPT,
        SourceLanguage.ARKTS,
        SourceLanguage.JAVASCRIPT,
        SourceLanguage.CSHARP,
        SourceLanguage.GO);
  }

  /**
   * The table of "read one entity" names.
   *
   * @return the names, per language
   */
  private static Map<SourceLanguage, Set<String>> getTable() {
    Map<SourceLanguage, Set<String>> table = new EnumMap<>(SourceLanguage.class);
    // The JVM's Spring Data and Hibernate spellings.
    table.put(
        SourceLanguage.JAVA,
        names("get", "find", "findById", "getById", "read", "findOne", "findOneBy"));
    table.put(
        SourceLanguage.KOTLIN,
        names("get", "find", "findById", "getById", "read", "findOne", "findOneBy"));
    table.put(
        SourceLanguage.SCALA,
        names("get", "find", "findById", "getById", "read", "findOne", "findOneBy"));
    table.put(
        SourceLanguage.GROOVY,
        names("get", "find", "findById", "getById", "read", "findOne", "findOneBy"));
    // Doctrine spells it findOneBy / findBy; Eloquent spells it find / findById.
    table.put(
        SourceLanguage.PHP,
        names("get", "find", "findById", "findOne", "findOneBy", "findBy", "first", "firstOrFail"));
    // SQLAlchemy's Session.get, Django's QuerySet.get, Tortoise's get.
    table.put(
        SourceLanguage.PYTHON3,
        names(
            "get",
            "find",
            "find_by_id",
            "find_one_by",
            "findById",
            "findOneBy",
            "get_by_id",
            "first",
            "one",
            "one_or_none",
            "filter_by")); // TypeORM's findOne / find; Prisma's findUnique.
    table.put(
        SourceLanguage.TYPESCRIPT,
        names(
            "get",
            "find",
            "findById",
            "findOne",
            "findOneBy",
            "findBy",
            "findUnique",
            "first",
            "firstOrFail"));
    table.put(
        SourceLanguage.ARKTS,
        names(
            "get",
            "find",
            "findById",
            "findOne",
            "findOneBy",
            "findBy",
            "findUnique",
            "first",
            "firstOrFail"));
    table.put(
        SourceLanguage.JAVASCRIPT,
        names("get", "find", "findById", "findOne", "findOneBy", "findBy", "findUnique", "first"));
    // EF Core's DbSet.Find / GORM's First / Take.
    //
    // <p><b>Why the capital Find is here and not in the JVM's table.</b> EF Core spells its read
    // `Find` and GORM spells its own `Find`, with a capital F, while the JVM's ORMs spell it in
    // lower case (`find`, `findById`). The table is per language precisely so that a name means
    // the ORM of THAT language: on a C# program `Find` is EF Core's read, and on a Java program it
    // is nothing at all.
    table.put(
        SourceLanguage.CSHARP,
        names("get", "find", "findById", "findBy", "First", "FirstOrDefault", "Find", "Single"));
    table.put(
        SourceLanguage.GO,
        names(
            "get",
            "find",
            "findById",
            "findBy",
            "First",
            "FirstOrDefault",
            "Find",
            "Take",
            "Last",
            "LastOrDefault"));
    return table;
  }

  /**
   * The table of "load one entity" names.
   *
   * @return the names, per language
   */
  private static Map<SourceLanguage, Set<String>> loadTable() {
    Map<SourceLanguage, Set<String>> table = new EnumMap<>(SourceLanguage.class);
    table.put(SourceLanguage.JAVA, names("load", "getReference", "loadById", "getOne"));
    table.put(SourceLanguage.KOTLIN, names("load", "getReference", "loadById", "getOne"));
    table.put(SourceLanguage.SCALA, names("load", "getReference", "loadById", "getOne"));
    table.put(SourceLanguage.GROOVY, names("load", "getReference", "loadById", "getOne"));
    // Doctrine's getReference is the lazy proxy -- the PHP counterpart of getReference.
    table.put(
        SourceLanguage.PHP, names("load", "getReference", "getReferenceById", "findReference"));
    table.put(SourceLanguage.PYTHON3, names("load", "getReference", "getReferenceById"));
    table.put(SourceLanguage.TYPESCRIPT, names("load", "getReference", "getReferenceById"));
    table.put(SourceLanguage.ARKTS, names("load", "getReference", "getReferenceById"));
    table.put(SourceLanguage.JAVASCRIPT, names("load", "getReference", "getReferenceById"));
    table.put(SourceLanguage.CSHARP, names("load", "getReference", "loadById"));
    table.put(SourceLanguage.GO, names("load", "getReference", "loadById"));
    return table;
  }

  /**
   * The table of "persist one entity" names.
   *
   * @return the names, per language
   */
  private static Map<SourceLanguage, Set<String>> persistTable() {
    Map<SourceLanguage, Set<String>> table = new EnumMap<>(SourceLanguage.class);
    Set<String> jvm =
        names("persist", "save", "merge", "update", "saveOrUpdate", "saveOrUpdateCopy", "store");
    table.put(SourceLanguage.JAVA, jvm);
    table.put(SourceLanguage.KOTLIN, jvm);
    table.put(SourceLanguage.SCALA, jvm);
    table.put(SourceLanguage.GROOVY, jvm);
    // Doctrine's persist; Eloquent's save.
    table.put(
        SourceLanguage.PHP,
        names("persist", "save", "saveOrFail", "merge", "update", "store", "flushEntity"));
    // SQLAlchemy's Session.add; Django's Model.save.
    table.put(
        SourceLanguage.PYTHON3, names("add", "save", "merge", "persist", "update", "bulk_save"));
    table.put(
        SourceLanguage.TYPESCRIPT,
        names("save", "insert", "upsert", "persist", "update", "create"));
    table.put(
        SourceLanguage.ARKTS, names("save", "insert", "upsert", "persist", "update", "create"));
    table.put(
        SourceLanguage.JAVASCRIPT,
        names("save", "insert", "upsert", "persist", "update", "create"));
    table.put(
        SourceLanguage.CSHARP, names("Save", "SaveChanges", "Add", "AddAsync", "Update", "Attach"));
    table.put(SourceLanguage.GO, names("Save", "Create", "Updates", "UpdateColumn"));
    return table;
  }

  /**
   * A set of names.
   *
   * @param values the names
   * @return the set
   */
  private static Set<String> names(String... values) {
    return new LinkedHashSet<>(List.of(values));
  }
}
