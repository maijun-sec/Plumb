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

import io.github.maijunsec.plumb.dfa.engine.AnalysisContext;
import io.github.maijunsec.plumb.tac.ir.CalleeKeyNormalizer;
import io.github.maijunsec.plumb.tac.ir.SourceLanguage;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import io.github.maijunsec.plumb.tac.ir.TacProgram;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The ORM evidence the DFA layer can compute on its own.
 *
 * <p><b>Why this exists.</b> The three ORM rules match on the METHOD name of a callee -- {@code
 * get}/{@code find} for an unnecessary get, {@code load} for a dead null check, {@code
 * persist}/{@code save} for a lost update. A method name on its own says nothing about whether the
 * callee is an ORM at all: {@code Map.get}, {@code List.get} and {@code InputStream.read} carry the
 * same names as a repository's {@code find} and {@code read}. The rules never had to answer that
 * question because they never fired at all -- they read a callee shape that no front end emits.
 * Giving them the shape they were written for turned them into a false-positive machine, and the
 * method name was all they had to go on.
 *
 * <p><b>What the DFA layer can see.</b> Two things, and neither of them is an annotation:
 *
 * <ul>
 *   <li>The OWNER of the call -- a type. A repository that extends {@code JpaRepository} is one
 *       because the program's class hierarchy says so; {@code java.util.Map} is not.
 *   <li>The program's OWN persistence calls. A type the program persists somewhere is a type the
 *       program keeps as a record, and "this one was never persisted" is a statement about such a
 *       type.
 * </ul>
 *
 * <p><b>Why a filter and not a score.</b> The AST layer has the real answer -- an {@code @Entity}
 * annotation -- and the AST rules use it. This class is the DFA layer's weaker substitute, so it is
 * used as a gate: a rule that cannot tell an ORM from a collection stays silent rather than
 * guessing. That trades recall for precision on purpose; the alternative -- firing on every {@code
 * Map.get} whose result is unused -- is not a finding, it is noise.
 *
 * <p><b>What it does not see.</b> An entity declared in another module, a repository that does not
 * extend a known ORM type, and a class whose name does not end in a repository suffix are all
 * invisible here. The rules stay silent on those, and that limit is stated in the data-flow
 * document rather than hidden.
 */
public final class OrmEvidence {

  /**
   * The ORM accessor types, by qualified name.
   *
   * <p>The qualified form is the strong one: a type named {@code Session} is common enough that the
   * simple name alone is not evidence.
   *
   * <p>The list spans the ORM ecosystems of the languages the rules speak to, because the owner of
   * a framework call is the framework's own type: Doctrine's {@code EntityManager}, TypeORM's
   * {@code EntityManager}, SQLAlchemy's {@code Session}, EF Core's {@code DbContext}. Without them
   * the rules would speak about an application's OWN repository classes and stay silent about the
   * ORM that application actually queries.
   */
  private static final Set<String> ORM_ACCESSOR_TYPES =
      Set.of(
          "javax.persistence.EntityManager",
          "jakarta.persistence.EntityManager",
          "org.hibernate.Session",
          "org.springframework.data.repository.CrudRepository",
          "org.springframework.data.repository.JpaRepository",
          "org.springframework.data.repository.ListCrudRepository",
          "org.springframework.data.repository.ListPagingAndSortingRepository",
          "org.springframework.data.repository.MongoRepository",
          "org.springframework.data.repository.PagingAndSortingRepository",
          "org.springframework.data.repository.SimpleJpaRepository",
          "Doctrine\\ORM\\EntityManager",
          "Doctrine\\ORM\\EntityManagerInterface",
          "Doctrine\\ORM\\EntityRepository",
          "Illuminate\\Database\\Eloquent\\Model",
          "typeorm.EntityManager",
          "typeorm.Repository",
          "typeorm.DataSource",
          "typeorm.EntityRepository",
          "sqlalchemy.orm.Session",
          "sqlalchemy.orm.session.Session",
          "sqlalchemy.ext.asyncio.AsyncSession",
          "Microsoft.EntityFrameworkCore.DbContext",
          "Microsoft.EntityFrameworkCore.DbSet",
          "gorm.io/gorm.DB");

  /**
   * The simple names that mark an ORM accessor.
   *
   * <p>{@code Session} is deliberately NOT here: too many programs have a class of that name that
   * has nothing to do with an ORM. It is recognised by its qualified name only -- and, in the
   * language whose ORM spells it that way, by the language's own list.
   */
  private static final Set<String> ORM_ACCESSOR_SIMPLE_NAMES =
      Set.of(
          "EntityManager",
          "EntityManagerInterface",
          "CrudRepository",
          "JpaRepository",
          "ListCrudRepository",
          "ListPagingAndSortingRepository",
          "MongoRepository",
          "PagingAndSortingRepository",
          "SimpleJpaRepository",
          "EntityRepository",
          "DbContext",
          "DbSet");

  /**
   * The simple names that mark an ORM accessor in ONE language only.
   *
   * <p><b>Why a name can belong to one language and not to another.</b> {@code Session} is
   * SQLAlchemy's session in Python, and in Python it is almost always that: the ORM of the
   * language. In PHP it is Laravel's and Symfony's HTTP session, and in Java it is a web session as
   * often as it is Hibernate's -- and neither of those is an ORM accessor. A name that means "the
   * ORM" in one language and "the HTTP session" in another cannot sit in one shared list.
   *
   * <p><b>Why Python needs it at all.</b> The Python front end records the owner of a call as the
   * bare class name: a session imported from {@code sqlalchemy.orm} is written {@code Session},
   * with no module in front of it. The qualified name is therefore never available, and the
   * language's own list is the only way the ORM's session can be recognised.
   */
  private static final Map<SourceLanguage, Set<String>> LANGUAGE_ACCESSOR_SIMPLE_NAMES =
      Map.of(SourceLanguage.PYTHON3, Set.of("Session"));

  /** The owner name endings that mark a repository by convention. */
  private static final List<String> REPOSITORY_SUFFIXES = List.of("Repository", "Dao", "DAO");

  /**
   * The package prefixes whose types are never an ORM accessor.
   *
   * <p>The list spans the standard libraries of the languages the rules speak to, because the
   * collection types are the ones whose method names collide with the ORM's: a {@code Map.get}, a
   * {@code dict.get}, a {@code list.find}. A platform type is never an ORM accessor, whatever its
   * name.
   */
  private static final List<String> PLATFORM_PREFIXES =
      List.of(
          "java.",
          "javax.",
          "jdk.",
          "sun.",
          "com.sun.",
          "kotlin.",
          "scala.",
          "System.",
          "Microsoft.",
          "mscorlib.",
          "collections.",
          "typing.",
          "builtins.",
          "abc.",
          "datetime.",
          "json.",
          "re.",
          "os.",
          "sys.",
          "itertools.",
          "functools.");

  /**
   * The field annotations that mark a class as a mapped entity.
   *
   * <p>A JPA entity with field access carries at least one of these on its fields. It is the
   * strongest entity signal the IR keeps, because the translator records the annotations of every
   * declared field on the program.
   */
  private static final Set<String> ENTITY_FIELD_ANNOTATIONS =
      Set.of(
          "Id",
          "EmbeddedId",
          "Entity",
          "Column",
          "ManyToOne",
          "OneToMany",
          "OneToOne",
          "ManyToMany",
          "JoinColumn",
          "JoinTable",
          "GeneratedValue",
          "GeneratedId",
          "Embeddable",
          "Embedded",
          "Version",
          "Enumerated",
          "Lob",
          "Temporal",
          "MappedSuperclass",
          "Basic",
          "Table");

  /**
   * The methods that persist an entity.
   *
   * <p>The names are the ones the LANGUAGE's ORM uses, and the shared vocabulary holds them per
   * language: {@code persist} is JPA's and Doctrine's, {@code save} is Spring Data's and TypeORM's,
   * {@code add} is SQLAlchemy's. The evidence is about the language being analysed, so it reads
   * that language's names.
   */
  private Set<String> persistMethods() {
    return OrmVocabulary.persistMethods(ctx.language());
  }

  /** The analysis context this evidence was computed against. */
  private final AnalysisContext ctx;

  /** The types the program persists somewhere; computed on first use. */
  private volatile Set<String> persistedTypes;

  public OrmEvidence(AnalysisContext ctx) {
    this.ctx = ctx;
  }

  public AnalysisContext context() {
    return ctx;
  }

  /**
   * Is this owner an ORM accessor -- a type the rules may read a get/find/load call off?
   *
   * <p>The answers are: a known ORM type by name, a type that inherits from one, and a type whose
   * name follows the repository convention. A platform type (a {@code Map}, a {@code List}, a
   * {@code Reader}) is never one, whatever its name.
   */
  public boolean isOrmAccessor(String owner) {
    if (owner == null || owner.isEmpty()) return false;
    if (ORM_ACCESSOR_TYPES.contains(owner)) return true;
    String simple = simpleName(owner);
    if (ORM_ACCESSOR_SIMPLE_NAMES.contains(simple)) return true;
    // A name that means "the ORM" in this language and something else in
    // another one.
    Set<String> languageNames = LANGUAGE_ACCESSOR_SIMPLE_NAMES.get(ctx.language());
    if (languageNames != null && languageNames.contains(simple)) return true;
    for (String prefix : PLATFORM_PREFIXES) {
      if (owner.startsWith(prefix)) return false;
    }
    if (inheritsFromOrmType(simple)) return true;
    for (String suffix : REPOSITORY_SUFFIXES) {
      if (simple.endsWith(suffix)) return true;
    }
    return false;
  }

  /**
   * Is this type an entity -- a class the program keeps as a record?
   *
   * <p>Two answers: the program persists it somewhere, or one of its fields carries a mapping
   * annotation. The first is a program-wide inference, the second is what the IR keeps of the
   * annotations.
   */
  public boolean isEntityType(String typeName) {
    if (typeName == null || typeName.isEmpty()) return false;
    String simple = simpleName(typeName);
    if (persistedTypes().contains(simple)) return true;
    return hasEntityFieldAnnotation(simple);
  }

  /**
   * The types the program persists somewhere.
   *
   * <p>A CALL to a persist-like method with an argument of type T says that the program keeps T as
   * a record. The set is computed once per program: the walk is over every instruction of every
   * function, and the answer does not change while the analysis runs.
   */
  private Set<String> persistedTypes() {
    Set<String> cached = persistedTypes;
    if (cached != null) return cached;
    Set<String> computed = new HashSet<>();
    Set<String> persistNames = persistMethods();
    TacProgram program = ctx.program();
    if (program != null) {
      for (TacFunction fn : program.functions()) {
        for (TacInstruction ins : fn.instructions()) {
          // A framework accessor is a BLACK BOX: its implementation is in a
          // library, so the front end cannot resolve it and lowers it as an
          // UNINTERPRETED call. The name and the owner are still there, and
          // they are what this evidence reads.
          if (!OrmCalls.isCall(ins) || ins.calleeSig == null) continue;
          String method = CalleeKeyNormalizer.methodNameOfAll(ins.calleeSig);
          if (method == null || !persistNames.contains(method)) continue;
          for (TacOperand arg : ins.args) {
            String type = typeNameOf(arg);
            if (type != null && !type.isEmpty()) {
              computed.add(simpleName(type));
            }
          }
        }
      }
    }
    persistedTypes = computed;
    return computed;
  }

  /**
   * Does this class carry a mapping annotation on one of its fields?
   *
   * <p>The program's table is keyed by the declaring class name, which the translator writes the
   * way it writes the class elsewhere, so the lookup is by simple name.
   */
  private boolean hasEntityFieldAnnotation(String simpleName) {
    TacProgram program = ctx.program();
    if (program == null) return false;
    Map<String, Map<String, List<String>>> table = program.classFieldAnnotations();
    for (Map.Entry<String, Map<String, List<String>>> e : table.entrySet()) {
      if (!simpleName.equals(simpleName(e.getKey()))) continue;
      for (List<String> annotations : e.getValue().values()) {
        for (String annotation : annotations) {
          if (ENTITY_FIELD_ANNOTATIONS.contains(annotation)) return true;
        }
      }
    }
    return false;
  }

  /**
   * Does this class inherit from a known ORM type?
   *
   * <p>The program's hierarchy table records the first parent of each class -- the superclass is
   * registered before the interfaces -- so the walk follows that one edge. A class that both
   * extends a base class and implements {@code JpaRepository} is not recognised through the
   * interface; the repository convention covers the common spelling of that shape.
   */
  private boolean inheritsFromOrmType(String simpleName) {
    TacProgram program = ctx.program();
    if (program == null) return false;
    Map<String, String> parents = program.classToParent();
    String current = simpleName;
    for (int hop = 0; hop < 16; hop++) {
      String parent = parents.get(current);
      if (parent == null) return false;
      if (ORM_ACCESSOR_SIMPLE_NAMES.contains(parent)) return true;
      if (ORM_ACCESSOR_TYPES.contains(parent)) return true;
      current = parent;
    }
    return false;
  }

  /**
   * The type of an operand, when it has one.
   *
   * <p>A variable carries its type; a literal does not.
   */
  private static String typeNameOf(TacOperand operand) {
    if (!(operand instanceof TacOperand.TacVar var)) return null;
    if (var.type() == null) return null;
    return var.type().classNameOrNull();
  }

  /**
   * The last segment of a type name.
   *
   * <p>{@code a.b.Outer$Inner} answers {@code Inner}: the IR writes a nested class with a dollar
   * sign in some places and with a dot in others, and the evidence is compared by simple name. A
   * PHP namespace is a backslash, so {@code App\Repository\UserRepository} answers {@code
   * UserRepository} too.
   */
  public static String simpleName(String qualified) {
    if (qualified == null) return "";
    String name = qualified;
    int dollar = name.lastIndexOf('$');
    if (dollar >= 0) name = name.substring(dollar + 1);
    int cut = Math.max(name.lastIndexOf('.'), name.lastIndexOf('\\'));
    return cut < 0 ? name : name.substring(cut + 1);
  }
}
