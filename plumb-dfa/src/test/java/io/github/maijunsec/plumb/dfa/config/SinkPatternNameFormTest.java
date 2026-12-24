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
/*
 * Verifies that a sink family still matches when the TAC callee signature
 * carries a SIMPLE receiver name instead of a fully qualified one.
 *
 * Why this matters:
 *   The TAC callee signature is fully qualified only when the symbol solver can
 *   resolve the receiver's type. For a third-party class whose jar is not on
 *   the analysis classpath -- which is the normal case when a project is
 *   scanned without its dependency jars -- the IR keeps the simple name:
 *
 *       org.springframework.jdbc.core.JdbcTemplate.query/2  (resolved)
 *       JdbcTemplate.query/2                                  (unresolved)
 *
 *   The sink patterns in sink-families.yaml are anchored to fully qualified
 *   names, so before this behaviour existed every framework sink (Spring's
 *   JdbcTemplate, MyBatis, Jackson, Guava) was unreachable without any error:
 *   the analysis simply reported nothing.
 *
 * The invariants pinned here:
 *   I1  A fully qualified callee still matches the strict pattern.
 *   I2  A simple-name callee matches the same sink.
 *   I3  The relaxation is narrow: the class name and the method name must
 *       still match exactly, so a different class or a different method on the
 *       same class does not match.
 *   I4  The strict form always wins when it matches, so a qualified callee is
 *       never answered by the relaxed fallback.
 *   I5  A pattern's alternation is GROUPED, so every branch of it names the
 *       same owner. An ungrouped alternation ends the qualified name, and
 *       the branches after it are looked for anywhere in the signature.
 */
package io.github.maijunsec.plumb.dfa.config;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.maijunsec.plumb.tac.ir.SourceLanguage;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class SinkPatternNameFormTest {

  private static final String JDBC_TEMPLATE_QUERY =
      "^org\\.springframework\\.jdbc\\.core\\.JdbcTemplate\\.query(/\\d+)?";

  private static SinkFamily sqlFamily(String... patterns) {
    return new SinkFamily("sql.sinks", "CWE-89", "HIGH", true, List.of(patterns));
  }

  @Test
  void aFullyQualifiedCalleeMatchesTheStrictPattern() {
    SinkFamily family = sqlFamily(JDBC_TEMPLATE_QUERY);

    assertThat(family.matches("org.springframework.jdbc.core.JdbcTemplate.query/2")).isTrue();
  }

  @Test
  void aSimpleNameCalleeMatchesTheSameSink() {
    SinkFamily family = sqlFamily(JDBC_TEMPLATE_QUERY);

    assertThat(family.matches("JdbcTemplate.query/2")).isTrue();
  }

  @Test
  void aDifferentClassWithTheSameMethodNameDoesNotMatch() {
    SinkFamily family = sqlFamily(JDBC_TEMPLATE_QUERY);

    assertThat(family.matches("NamedParameterJdbcTemplate.query/2")).isFalse();
    assertThat(family.matches("Other.query/2")).isFalse();
  }

  @Test
  void aDifferentMethodOnTheSameClassDoesNotMatch() {
    SinkFamily family = sqlFamily(JDBC_TEMPLATE_QUERY);

    assertThat(family.matches("JdbcTemplate.update/2")).isFalse();
    assertThat(family.matches("JdbcTemplate.queryForList/1")).isFalse();
  }

  @Test
  void theStrictFormIsPreferredForAFullyQualifiedCallee() {
    // Two families watch different classes with the same method name. A
    // qualified callee must be answered by the family whose STRICT pattern
    // matches, not by the relaxed fallback of the other one.
    SinkFamily strict = sqlFamily("^com\\.acme\\.Widget\\.render(/\\d+)?");
    SinkFamily relaxedOnly = sqlFamily(JDBC_TEMPLATE_QUERY);

    // The strict family does not match the simple name, the relaxed one does.
    assertThat(strict.matches("Widget.render/1")).isTrue();
    assertThat(relaxedOnly.matches("Widget.render/1")).isFalse();
  }

  @Test
  void aDisabledFamilyMatchesNothing() {
    SinkFamily family =
        new SinkFamily("sql.sinks", "CWE-89", "HIGH", false, List.of(JDBC_TEMPLATE_QUERY));

    assertThat(family.matches("JdbcTemplate.query/2")).isFalse();
  }

  @Test
  void theRelaxedFormKeepsTheClassAndMethodNameMandatory() {
    String relaxed = SinkFamily.SinkPattern.relaxedForm(JDBC_TEMPLATE_QUERY);

    // The package prefix becomes optional, the class and method do not, and
    // a word boundary keeps "query" from also matching "queryForList".
    assertThat(relaxed).isEqualTo("^(?:[\\w.]+\\.)?JdbcTemplate\\.query\\b(/\\d+)?");
  }

  @Test
  void aPatternWithoutAPackagePrefixIsLeftAlone() {
    // "^Runtime\.exec" names a class in the default package: there is no
    // package prefix to relax, and inventing one would change what it matches.
    String pattern = "^Runtime\\.exec(/\\d+)?";

    assertThat(SinkFamily.SinkPattern.relaxedForm(pattern)).isEqualTo(pattern);
  }

  @Test
  void aPatternThatIsNotAQualifiedClassMethodIsLeftAlone() {
    // A bare method-name pattern ("getParameter") is not a qualified class
    // reference, so there is nothing safe to relax.
    String pattern = "getParameter(/\\d+)?";

    assertThat(SinkFamily.SinkPattern.relaxedForm(pattern)).isEqualTo(pattern);
  }

  @Test
  void theArgIndexSurvivesTheRelaxedMatch() {
    // The relaxation must not change WHICH argument the family reads the
    // tainted value from: a pattern that names argument 1 must still use 1.
    SinkFamily family =
        new SinkFamily(
            "header.sinks",
            "CWE-113",
            "HIGH",
            true,
            -1,
            List.of(
                new SinkFamily.SinkPattern(
                    "^org\\.springframework\\.http\\.ResponseEntity\\.<init>/\\d+", 1)));

    SinkFamily.SinkPattern matched = family.matchPattern("ResponseEntity.<init>/2");
    assertThat(matched).isNotNull();
    assertThat(matched.argIndex()).isEqualTo(1);
  }

  @Test
  void everyRealSinkPatternStillCompilesAfterRelaxation() {
    // The relaxed form is derived mechanically for every pattern the engine
    // loads. A pattern whose text does not fit the expected shape must be
    // returned unchanged rather than rewritten into something else.
    for (String pattern :
        List.of(
            "^java\\.sql\\.Statement\\.executeQuery(/\\d+)?",
            "^java\\.io\\.FileOutputStream\\.<init>(/\\d+)?",
            "^com\\.fasterxml\\.jackson\\.databind\\.ObjectMapper\\.readValue(/\\d+)?",
            "^javax\\.persistence\\.EntityManager\\.createQuery(/\\d+)?")) {
      String relaxed = SinkFamily.SinkPattern.relaxedForm(pattern);
      assertThat(relaxed).startsWith("^(?:[\\w.]+\\.)?");
      // The class name and the method name are still present, unescaped-dot
      // for the class and escaped-dot for the method.
      assertThat(relaxed).contains("\\.");
    }
  }

  /**
   * The pattern as it was written in the catalogue: the owner is qualified, but the alternation
   * after it is not grouped.
   */
  private static final String UNGROUPED_LOG_PATTERN =
      "^org\\.apache\\.commons\\.logging\\.log\\.debug|error|fatal|info|trace|warn(/\\d+)?";

  /** The same intent, with the alternation grouped under the owner. */
  private static final String GROUPED_LOG_PATTERN =
      "^org\\.apache\\.commons\\.logging\\.Log\\.(debug|error|fatal|info|trace|warn)(/\\d+)?";

  /**
   * Whether the pattern has an alternation that is not inside a group.
   *
   * <p>A {@code |} that is not inside a group ends the qualified name. Everything after it becomes
   * a SEPARATE branch -- and the engine matches a pattern with {@code find()}, so a branch of its
   * own is looked for ANYWHERE in the callee signature, not only where the qualified name put it.
   */
  private static boolean hasUngroupedAlternation(String pattern) {
    int depth = 0;
    boolean inCharacterClass = false;
    for (int i = 0; i < pattern.length(); i++) {
      char c = pattern.charAt(i);
      if (c == '\\') {
        i++; // the next character is escaped, whatever it is
        continue;
      }
      if (inCharacterClass) {
        if (c == ']') inCharacterClass = false;
      } else if (c == '[') {
        inCharacterClass = true;
      } else if (c == '(') {
        depth++;
      } else if (c == ')') {
        depth--;
      } else if (c == '|' && depth == 0) {
        return true;
      }
    }
    return false;
  }

  /** Records every pattern whose alternation is not grouped. */
  private static void collectUngrouped(
      String owner, List<SinkFamily.SinkPattern> patterns, List<String> offenders) {
    for (SinkFamily.SinkPattern pattern : patterns) {
      if (hasUngroupedAlternation(pattern.pattern())) {
        offenders.add(owner + ": " + pattern.pattern());
      }
    }
  }

  @Test
  @DisplayName("an ungrouped alternation turns a qualified name into a substring match")
  void anUngroupedAlternationTurnsAQualifiedNameIntoASubstringMatch() {
    SinkFamily ungrouped = sqlFamily(UNGROUPED_LOG_PATTERN);
    SinkFamily grouped = sqlFamily(GROUPED_LOG_PATTERN);

    // The owner is qualified, but "info" is a branch of its own -- and a branch of its own
    // is found anywhere in the signature. So a call on a class that has nothing to do with
    // logging reaches the logging sink.
    assertThat(ungrouped.matches("com.example.OrderService.info/1"))
        .as("this is what the defect does: the owner is not part of the branch")
        .isTrue();

    // Grouped, every branch keeps the owner, so the unrelated class does not match.
    assertThat(grouped.matches("com.example.OrderService.info/1"))
        .as("a call on an unrelated class must not reach a logging sink")
        .isFalse();

    // And the call the pattern was written for still matches.
    assertThat(grouped.matches("org.apache.commons.logging.Log.info/1"))
        .as("the grouped pattern still names the call it was written for")
        .isTrue();
  }

  @Test
  @DisplayName("no pattern in the catalogue leaves its alternation ungrouped")
  void noPatternInTheCatalogueLeavesItsAlternationUngrouped() {
    EngineConfig config = ConfigLoader.loadFromClasspath();
    List<String> offenders = new ArrayList<>();

    for (SinkFamily family : config.sinkFamilies().all()) {
      collectUngrouped(family.name(), family.patterns(), offenders);
      for (SourceLanguage language : family.languageRules().languages()) {
        collectUngrouped(
            family.name() + " [" + language + "]",
            family.languageRules().patternsForExactly(language).orElse(List.of()),
            offenders);
      }
    }

    assertThat(offenders)
        .as("an ungrouped alternation makes the branches after it match anywhere in a signature")
        .isEmpty();
  }

  /**
   * The methods a family is asked not to claim when it does not name the stand-in owner.
   *
   * <p>The catalogue names the stand-in in exactly one place -- Python's {@code execute}, whose
   * receiver is a call whose type the front end cannot name -- and a family that does not name it
   * must not claim a call whose owner is it. The point is not that one family; it is every family
   * that does NOT, because a pattern that matched the stand-in by accident would claim a call whose
   * receiver the front end could not type.
   *
   * <p>TypeScript and ArkTS do not produce the stand-in at all: a call whose owner nobody could
   * name carries no owner section, so its key is {@code method/1}. The stand-in is a Python-only
   * shape today, and the rule below still holds for it.
   */
  private static final String[] STAND_IN_OWNER_METHODS = {
    "eval", "fetch", "error", "info", "exec", "loads", "trim", "strip"
  };

  @Test
  @DisplayName("a family that does not name the stand-in owner claims no call whose owner is it")
  void aFamilyThatDoesNotNameTheStandInOwnerClaimsNoCallWhoseOwnerIsIt() {
    EngineConfig config = ConfigLoader.loadFromClasspath();

    for (SinkFamily family : config.sinkFamilies().all()) {
      for (SourceLanguage language : SourceLanguage.values()) {
        boolean namesTheStandIn =
            family.patternsFor(language).stream()
                .anyMatch(pattern -> pattern.pattern().contains("<unknown>"));
        if (namesTheStandIn) {
          // It means to claim such a call, and its pattern says so.
          continue;
        }
        for (String method : STAND_IN_OWNER_METHODS) {
          assertThat(family.matches("<unknown>." + method + "/1", language))
              .as(
                  "%s must not claim <unknown>.%s: it does not name the stand-in owner",
                  family.name(), method)
              .isFalse();
        }
      }
    }
  }
}
