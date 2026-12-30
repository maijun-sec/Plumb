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
package io.github.maijunsec.plumb.style.style;

import static org.assertj.core.api.Assertions.assertThat;

import com.github.javaparser.ParserConfiguration;
import com.github.javaparser.StaticJavaParser;
import io.github.maijunsec.plumb.parser.JavaSourceParser;
import io.github.maijunsec.plumb.parser.ParsedSource;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.rules.RuleRegistry;
import io.github.maijunsec.plumb.style.AstDispatcher;
import io.github.maijunsec.plumb.style.StyleContext;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * The two shapes R52 measured silent and R53 closes: a query literal bound to a name through
 * parentheses or a cast, and a query literal used as the format string of {@code String.format} /
 * {@code "...".formatted(...)}.
 *
 * <p>Every "must report" case here is silent on the R52 engine -- that is what makes them the
 * regression pins for this round. The "must stay silent" cases pin the other direction: the same
 * two shapes stay silent when every interpolated value is provably constant, and a format call the
 * rule does not recognise leaves the literal alone rather than guessing.
 */
class InfoExposureQueryStringBlindSpotTest {

  private static final String RULE = "ast-style-info-exposure-querystring";

  @BeforeAll
  static void setupParser() {
    StaticJavaParser.getParserConfiguration()
        .setLanguageLevel(ParserConfiguration.LanguageLevel.JAVA_17);
  }

  private static List<Finding> run(String name, String sourceText) {
    ParsedSource ps = new JavaSourceParser().parseFromString(Path.of(name), sourceText);
    StyleContext ctx = new StyleContext(ps, new RuleRegistry().withBuiltinDefaults(true));
    new AstDispatcher().register(new InfoExposureQueryStringCheck()).run(ctx);
    return ctx.findings();
  }

  private static long count(String name, String sourceText) {
    return run(name, sourceText).stream().filter(f -> RULE.equals(f.ruleId())).count();
  }

  private static void reports(String name, String src) {
    assertThat(count(name, src)).as("%s must report", name).isEqualTo(1L);
  }

  private static void silent(String name, String src) {
    assertThat(count(name, src)).as("%s must stay silent", name).isZero();
  }

  // ── must report: the literal is bound through parentheses / a cast ──

  @Test
  void parenBoundThenConcatenated() {
    reports(
        "ParenBound.java",
        "import java.sql.Statement;\n"
            + "class ParenBound {\n"
            + "  void m(Statement st, String data) throws Exception {\n"
            + "    String sql = (\"select * from users where name='\");\n"
            + "    sql = sql + data + \"'\";\n"
            + "    st.execute(sql);\n"
            + "  }\n"
            + "}\n");
  }

  @Test
  void parenBoundThenPlusAssigned() {
    reports(
        "ParenPlus.java",
        "import java.sql.Statement;\n"
            + "class ParenPlus {\n"
            + "  void m(Statement st, String data) throws Exception {\n"
            + "    String sql = (\"select * from users where name='\");\n"
            + "    sql += data;\n"
            + "    st.execute(sql);\n"
            + "  }\n"
            + "}\n");
  }

  @Test
  void parenAssignedToAnExistingName() {
    reports(
        "ParenAssign.java",
        "import java.sql.Statement;\n"
            + "class ParenAssign {\n"
            + "  void m(Statement st, String data) throws Exception {\n"
            + "    String sql;\n"
            + "    sql = (\"select * from users where name='\");\n"
            + "    sql = sql + data + \"'\";\n"
            + "    st.execute(sql);\n"
            + "  }\n"
            + "}\n");
  }

  @Test
  void castBoundThenConcatenated() {
    reports(
        "CastBound.java",
        "import java.sql.Statement;\n"
            + "class CastBound {\n"
            + "  void m(Statement st, String data) throws Exception {\n"
            + "    String sql = (String) (\"select * from users where name='\");\n"
            + "    sql = sql + data + \"'\";\n"
            + "    st.execute(sql);\n"
            + "  }\n"
            + "}\n");
  }

  @Test
  void parenBoundBuilderAppend() {
    reports(
        "ParenBuilder.java",
        "import java.sql.Statement;\n"
            + "class ParenBuilder {\n"
            + "  void m(Statement st, String data) throws Exception {\n"
            + "    StringBuilder sb = (new StringBuilder(\"select * from users where name='\"));\n"
            + "    sb.append(data);\n"
            + "    st.execute(sb.toString());\n"
            + "  }\n"
            + "}\n");
  }

  // ── must report: the literal is the format string ──

  @Test
  void formatWithANonConstantArgument() {
    reports(
        "FormatQuery.java",
        "import java.sql.Statement;\n"
            + "class FormatQuery {\n"
            + "  void m(Statement st, String data) throws Exception {\n"
            + "    st.execute(String.format(\"select * from users where name='%s'\", data));\n"
            + "  }\n"
            + "}\n");
  }

  @Test
  void formatWithALocaleOverload() {
    reports(
        "FormatLocale.java",
        "import java.sql.Statement;\n"
            + "import java.util.Locale;\n"
            + "class FormatLocale {\n"
            + "  void m(Statement st, String data) throws Exception {\n"
            + "    st.execute(String.format(Locale.ROOT, \"select * from users where name='%s'\","
            + " data));\n"
            + "  }\n"
            + "}\n");
  }

  @Test
  void formattedOnTheLiteral() {
    reports(
        "Formatted.java",
        "import java.sql.Statement;\n"
            + "class Formatted {\n"
            + "  void m(Statement st, String data) throws Exception {\n"
            + "    st.execute(\"select * from users where name='%s'\".formatted(data));\n"
            + "  }\n"
            + "}\n");
  }

  @Test
  void formatOnAChainedLiteral() {
    reports(
        "FormatChain.java",
        "import java.sql.Statement;\n"
            + "class FormatChain {\n"
            + "  void m(Statement st, String data) throws Exception {\n"
            + "    st.execute(String.format(\"select * from users where name='%s' and id=\" + 7,"
            + " data));\n"
            + "  }\n"
            + "}\n");
  }

  // ── must stay silent: the same two shapes, every interpolated value provably constant ──

  @Test
  void parenBoundWithConstantsOnly() {
    silent(
        "ParenConst.java",
        "import java.sql.Statement;\n"
            + "class ParenConst {\n"
            + "  void m(Statement st) throws Exception {\n"
            + "    String name = \"admin\";\n"
            + "    String sql = (\"select * from users where name='\");\n"
            + "    sql = sql + name + \"'\";\n"
            + "    st.execute(sql);\n"
            + "  }\n"
            + "}\n");
  }

  @Test
  void formatWithConstantArguments() {
    silent(
        "FormatConst.java",
        "import java.sql.Statement;\n"
            + "class FormatConst {\n"
            + "  void m(Statement st) throws Exception {\n"
            + "    String name = \"admin\";\n"
            + "    st.execute(String.format(\"select * from users where name='%s'\", name));\n"
            + "  }\n"
            + "}\n");
  }

  @Test
  void formattedWithConstantArguments() {
    silent(
        "FormattedConst.java",
        "import java.sql.Statement;\n"
            + "class FormattedConst {\n"
            + "  void m(Statement st) throws Exception {\n"
            + "    String name = \"admin\";\n"
            + "    st.execute(\"select * from users where name='%s'\".formatted(name));\n"
            + "  }\n"
            + "}\n");
  }

  @Test
  void formatWithNoArguments() {
    silent(
        "FormatNone.java",
        "import java.sql.Statement;\n"
            + "class FormatNone {\n"
            + "  void m(Statement st) throws Exception {\n"
            + "    st.execute(String.format(\"select * from users\"));\n"
            + "  }\n"
            + "}\n");
  }

  // ── must stay silent: a format call the rule does not recognise ──

  @Test
  void formatWhereTheLiteralIsNotTheFormatString() {
    silent(
        "FormatValue.java",
        "import java.sql.Statement;\n"
            + "class FormatValue {\n"
            + "  void m(Statement st) throws Exception {\n"
            + "    st.execute(String.format(\"%s\", \"select * from users\"));\n"
            + "  }\n"
            + "}\n");
  }

  @Test
  void formatOnAnUnknownReceiverStaysSilent() {
    // A Formatter, a MessageFormat, or a helper of the caller's own: the rule cannot tell what the
    // receiver does with the literal, so it leaves it alone rather than guessing.
    silent(
        "FormatOther.java",
        "import java.sql.Statement;\n"
            + "class FormatOther {\n"
            + "  void m(Statement st, Formatter fmt, String data) throws Exception {\n"
            + "    st.execute(fmt.format(\"select * from users where name='%s'\", data));\n"
            + "  }\n"
            + "  static class Formatter { String format(String f, Object... a) { return f; } }\n"
            + "}\n");
  }
}
