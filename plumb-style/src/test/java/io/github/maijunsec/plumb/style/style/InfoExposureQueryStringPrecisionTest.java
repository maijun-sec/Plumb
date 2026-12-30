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
 * The precision side of {@link InfoExposureQueryStringCheck}: a query literal is only a finding
 * when some value that is NOT provably constant is interpolated into it.
 *
 * <p>Every case here is a shape the first version of the rule reported. The silent ones are the
 * three shapes that carry no user input: a complete static query, a parameterised {@code
 * prepareStatement}, and a concatenation whose every value the method itself proves to be a
 * literal.
 */
class InfoExposureQueryStringPrecisionTest {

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

  // ── must report: something that is not provably constant reaches the query ──

  @Test
  void parameterInterpolated() {
    reports(
        "Param.java",
        "import java.sql.Statement;\n"
            + "class Param {\n"
            + "  void m(Statement st, String data) throws Exception {\n"
            + "    st.execute(\"select * from users where name='\" + data + \"'\");\n"
            + "  }\n"
            + "}\n");
  }

  @Test
  void localAssignedFromACall() {
    reports(
        "FromCall.java",
        "import java.sql.Statement;\n"
            + "class FromCall {\n"
            + "  void m(Statement st) throws Exception {\n"
            + "    String data = readLine();\n"
            + "    st.execute(\"select * from users where name='\" + data + \"'\");\n"
            + "  }\n"
            + "  String readLine() { return null; }\n"
            + "}\n");
  }

  @Test
  void oneNonConstantAssignmentAmongConstants() {
    reports(
        "Mixed.java",
        "import java.sql.Statement;\n"
            + "class Mixed {\n"
            + "  void m(Statement st, boolean flag, String raw) throws Exception {\n"
            + "    String data = \"foo\";\n"
            + "    if (flag) { data = raw; }\n"
            + "    st.execute(\"select * from users where name='\" + data + \"'\");\n"
            + "  }\n"
            + "}\n");
  }

  @Test
  void localAssignedFromAField() {
    reports(
        "FromField.java",
        "import java.sql.Statement;\n"
            + "class FromField {\n"
            + "  String data;\n"
            + "  void m(Statement st) throws Exception {\n"
            + "    String d = this.data;\n"
            + "    st.execute(\"select * from users where name='\" + d + \"'\");\n"
            + "  }\n"
            + "}\n");
  }

  @Test
  void boundToAVariableThenConcatenated() {
    reports(
        "Bound.java",
        "import java.sql.Statement;\n"
            + "class Bound {\n"
            + "  void m(Statement st, String data) throws Exception {\n"
            + "    String sql = \"select * from users where name='\";\n"
            + "    sql = sql + data + \"'\";\n"
            + "    st.execute(sql);\n"
            + "  }\n"
            + "}\n");
  }

  @Test
  void boundToAVariableThenPlusAssigned() {
    reports(
        "PlusAssign.java",
        "import java.sql.Statement;\n"
            + "class PlusAssign {\n"
            + "  void m(Statement st, String data) throws Exception {\n"
            + "    String sql = \"select * from users where name='\";\n"
            + "    sql += data;\n"
            + "    st.execute(sql);\n"
            + "  }\n"
            + "}\n");
  }

  @Test
  void stringBuilderAppend() {
    reports(
        "Builder.java",
        "import java.sql.Statement;\n"
            + "class Builder {\n"
            + "  void m(Statement st, String data) throws Exception {\n"
            + "    StringBuilder sb = new StringBuilder(\"select * from users where name='\");\n"
            + "    sb.append(data);\n"
            + "    st.execute(sb.toString());\n"
            + "  }\n"
            + "}\n");
  }

  @Test
  void arrayElementOfANonConstantArray() {
    reports(
        "ArrayBad.java",
        "import java.sql.Statement;\n"
            + "class ArrayBad {\n"
            + "  void m(Statement st, String data) throws Exception {\n"
            + "    String names[] = data.split(\"-\");\n"
            + "    st.addBatch(\"update users set hitcount=hitcount+1 where name='\" + names[0] +"
            + " \"'\");\n"
            + "  }\n"
            + "}\n");
  }

  @Test
  void elementStoreMakesTheArrayUnknown() {
    reports(
        "ArrayStore.java",
        "import java.sql.Statement;\n"
            + "class ArrayStore {\n"
            + "  void m(Statement st, String other) throws Exception {\n"
            + "    String names[] = \"a-b\".split(\"-\");\n"
            + "    names[0] = other;\n"
            + "    st.execute(\"select * from users where name='\" + names[0] + \"'\");\n"
            + "  }\n"
            + "}\n");
  }

  @Test
  void methodCallWithoutAConstantReceiver() {
    reports(
        "CallArg.java",
        "import java.sql.Statement;\n"
            + "class CallArg {\n"
            + "  void m(Statement st) throws Exception {\n"
            + "    st.execute(\"select * from users where name='\" + getData() + \"'\");\n"
            + "  }\n"
            + "  String getData() { return null; }\n"
            + "}\n");
  }

  @Test
  void queryConstantInAFieldInterpolatedInAMethod() {
    reports(
        "FieldConst.java",
        "import java.sql.Statement;\n"
            + "class FieldConst {\n"
            + "  static final String SQL = \"select * from users where name='\";\n"
            + "  void m(Statement st, String data) throws Exception {\n"
            + "    st.execute(SQL + data + \"'\");\n"
            + "  }\n"
            + "}\n");
  }

  // ── must stay silent: no value that is not provably constant reaches the query ──

  @Test
  void completeStaticQuery() {
    silent(
        "Static.java",
        "import java.sql.Statement;\n"
            + "class Static {\n"
            + "  void m(Statement st) throws Exception {\n"
            + "    st.execute(\"select * from users where name='admin'\");\n"
            + "  }\n"
            + "}\n");
  }

  @Test
  void parameterisedPreparedStatement() {
    silent(
        "Prepared.java",
        "import java.sql.Connection;\n"
            + "import java.sql.PreparedStatement;\n"
            + "class Prepared {\n"
            + "  void m(Connection c, String data) throws Exception {\n"
            + "    PreparedStatement ps = c.prepareStatement(\"select * from users where"
            + " name=?\");\n"
            + "    ps.setString(1, data);\n"
            + "    ps.execute();\n"
            + "  }\n"
            + "}\n");
  }

  @Test
  void concatenationOfALiteralOnlyLocal() {
    silent(
        "ConstLocal.java",
        "import java.sql.Statement;\n"
            + "class ConstLocal {\n"
            + "  void m(Statement st) throws Exception {\n"
            + "    String data = \"foo\";\n"
            + "    st.execute(\"select * from users where name='\" + data + \"'\");\n"
            + "  }\n"
            + "}\n");
  }

  @Test
  void concatenationOfLiteralsOnly() {
    silent(
        "Literals.java",
        "import java.sql.Statement;\n"
            + "class Literals {\n"
            + "  void m(Statement st) throws Exception {\n"
            + "    st.execute(\"select * from users where name='\" + \"foo\" + \"'\");\n"
            + "  }\n"
            + "}\n");
  }

  @Test
  void arrayElementOfAConstantArray() {
    silent(
        "ArrayGood.java",
        "import java.sql.Statement;\n"
            + "class ArrayGood {\n"
            + "  void m(Statement st) throws Exception {\n"
            + "    String data = \"foo\";\n"
            + "    String names[] = data.split(\"-\");\n"
            + "    st.addBatch(\"update users set hitcount=hitcount+1 where name='\" + names[0] +"
            + " \"'\");\n"
            + "  }\n"
            + "}\n");
  }

  @Test
  void constantThroughAPureStringCall() {
    silent(
        "PureCall.java",
        "import java.sql.Statement;\n"
            + "class PureCall {\n"
            + "  void m(Statement st) throws Exception {\n"
            + "    String data = \"foo\";\n"
            + "    String d2 = data.trim();\n"
            + "    st.execute(\"select * from users where name='\" + d2 + \"'\");\n"
            + "  }\n"
            + "}\n");
  }

  @Test
  void boundToAVariableThenConcatenatedWithConstantsOnly() {
    silent(
        "BoundConst.java",
        "import java.sql.Statement;\n"
            + "class BoundConst {\n"
            + "  void m(Statement st) throws Exception {\n"
            + "    String sql = \"select * from users where name='\";\n"
            + "    sql = sql + \"admin\";\n"
            + "    st.execute(sql);\n"
            + "  }\n"
            + "}\n");
  }

  @Test
  void aCallOnTheBoundNameIsNotTheQuery() {
    silent(
        "LengthOfQuery.java",
        "import java.sql.Statement;\n"
            + "class LengthOfQuery {\n"
            + "  void m(Statement st, int n) throws Exception {\n"
            + "    String sql = \"select * from users\";\n"
            + "    st.executeQuery(sql);\n"
            + "    int total = sql.length() + n;\n"
            + "  }\n"
            + "}\n");
  }

  @Test
  void notAQueryAtAll() {
    silent(
        "NotSql.java",
        "import java.sql.Statement;\n"
            + "class NotSql {\n"
            + "  void m(Statement st, String data) throws Exception {\n"
            + "    st.execute(\"hello \" + data);\n"
            + "  }\n"
            + "}\n");
  }
}
