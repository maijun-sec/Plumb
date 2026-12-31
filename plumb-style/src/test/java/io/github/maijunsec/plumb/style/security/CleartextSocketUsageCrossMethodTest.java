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
 * R55 -- the socket and the sensitive data one call apart.
 *
 * <p>R54 measured 19 of send's 37 bad() methods still silent. Five of them carry the socket in the
 * file, but the sensitive data sits in another method: `bad()` hands a password to `badSink(data)`,
 * or `bad()` opens the socket and reads the password from `badSource()`. These cases pin that one
 * hop in both directions -- and pin what must stay out: a call on another object, a method of the
 * same name in another class, a sibling method that neither calls nor is called, and a chain of two
 * intermediates.</p>
 */
package io.github.maijunsec.plumb.style.security;

import static org.assertj.core.api.Assertions.assertThat;

import com.github.javaparser.JavaParser;
import com.github.javaparser.ParserConfiguration;
import com.github.javaparser.Problem;
import com.github.javaparser.ast.CompilationUnit;
import io.github.maijunsec.plumb.parser.ParsedSource;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.rules.RuleRegistry;
import io.github.maijunsec.plumb.style.AstChecker;
import io.github.maijunsec.plumb.style.StyleContext;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;

/** R55: one hop between the cleartext socket and the sensitive data, inside the same class. */
class CleartextSocketUsageCrossMethodTest {
  private final AstChecker check = new CleartextSocketUsageCheck();
  private final ParserConfiguration cfg =
      new ParserConfiguration().setLanguageLevel(ParserConfiguration.LanguageLevel.JAVA_17);
  private final JavaParser parser = new JavaParser(cfg);

  private List<Finding> run(String src) {
    CompilationUnit cu = parser.parse(src).getResult().get();
    ParsedSource ps = new ParsedSource(Path.of("Test.java"), src, cu, List.<Problem>of());
    RuleRegistry rules = new RuleRegistry().withBuiltinDefaults(true);
    StyleContext ctx = new StyleContext(ps, rules);
    new io.github.maijunsec.plumb.style.AstDispatcher().register(check).run(ctx);
    return ctx.findings();
  }

  private void reports(String src) {
    List<Finding> f = run(src);
    assertThat(f).as("must report: %s", src).hasSize(1);
    assertThat(f.get(0).cwe()).isEqualTo("CWE-319");
  }

  private void silent(String src) {
    assertThat(run(src)).as("must stay silent: %s", src).isEmpty();
  }

  // ---- one hop, callers ----

  @Test
  void sinkCalledFromASensitiveMethod_fires() {
    reports(
        "class T {  void bad() { String password = \"x\"; badSink(password); }  void badSink(String"
            + " data) { java.net.Socket s = new java.net.Socket(\"h\", 1337); }}");
  }

  @Test
  void sinkCalledThroughThis_fires() {
    reports(
        "class T {  void bad() { String password = \"x\"; this.badSink(password); }  void"
            + " badSink(String data) { java.net.Socket s = new java.net.Socket(\"h\", 1337); }}");
  }

  @Test
  void sinkCalledFromAMethodWithACamelToken_fires() {
    reports(
        "class T {  void bad() {    java.net.PasswordAuthentication c =        new"
            + " java.net.PasswordAuthentication(\"user\", \"x\".toCharArray());    badSink(new"
            + " String(c.getPassword()));  }  void badSink(String data) { java.net.Socket s = new"
            + " java.net.Socket(\"h\", 1337); }}");
  }

  @Test
  void listeningSocketInASinkCalledFromASensitiveMethod_fires() {
    reports(
        "class T {"
            + "  void bad() { String password = \"x\"; badSink(password); }"
            + "  void badSink(String data) {"
            + "    java.net.ServerSocket l = new java.net.ServerSocket(39543);"
            + "  }"
            + "}");
  }

  // ---- one hop, callees ----

  @Test
  void aCalleeWithoutSensitiveTextStaysSilent() {
    silent(
        "class T {"
            + "  void bad() {"
            + "    String data = badSource();"
            + "    java.net.Socket s = new java.net.Socket(\"h\", 1337);"
            + "  }"
            + "  String badSource() { return \"x\"; }"
            + "}");
  }

  @Test
  void sensitiveSourceDeclaredWithAPasswordVariable_fires() {
    reports(
        "class T {"
            + "  void bad() {"
            + "    String data = badSource();"
            + "    java.net.Socket s = new java.net.Socket(\"h\", 1337);"
            + "  }"
            + "  String badSource() { String password = \"x\"; return password; }"
            + "}");
  }

  // ---- what must stay out ----

  @Test
  void sinkCalledFromANonSensitiveMethod_staysSilent() {
    silent(
        "class T {  void goodG2B() { String data = \"Hello World\"; badSink(data); }  void"
            + " badSink(String data) { java.net.Socket s = new java.net.Socket(\"h\", 1337); }}");
  }

  @Test
  void callOnAnotherObjectStaysSilent() {
    silent(
        "class T {  void bad() { String password = \"x\"; other.badSink(password); }  T other; "
            + " void badSink(String data) { java.net.Socket s = new java.net.Socket(\"h\", 1337); }"
            + "}");
  }

  @Test
  void sameNameInAnotherClassStaysSilent() {
    silent(
        "class T {  void bad() { badSink(\"x\"); }  void badSink(String data) { java.net.Socket s ="
            + " new java.net.Socket(\"h\", 1337); }}class U {  void badSink(String data) { String"
            + " password = \"x\"; }}");
  }

  @Test
  void twoHopsAwayStaysSilent() {
    silent(
        "class T {  void bad() { String password = \"x\"; mid(password); }  void mid(String data) {"
            + " badSink(data); }  void badSink(String data) { java.net.Socket s = new"
            + " java.net.Socket(\"h\", 1337); }}");
  }

  @Test
  void aSiblingMethodThatNeitherCallsNorIsCalledStaysSilent() {
    silent(
        "class T {  void bad() { badSink(\"x\"); }  void badSink(String data) { java.net.Socket s ="
            + " new java.net.Socket(\"h\", 1337); }  void unrelated() { String password = \"x\";"
            + " }}");
  }

  @Test
  void encryptedChannelInTheHelperStaysSilent() {
    silent(
        "class T {"
            + "  void bad() { String password = \"x\"; badSink(password); }"
            + "  void badSink(String data) {"
            + "    javax.net.ssl.SSLSocket s = (javax.net.ssl.SSLSocket)"
            + "        javax.net.ssl.SSLSocketFactory.getDefault().createSocket(\"h\", 1337);"
            + "  }"
            + "}");
  }

  @Test
  void noSensitiveAnywhereStaysSilent() {
    silent(
        "class T {"
            + "  void bad() { int count = 42; badSink(count); }"
            + "  void badSink(int n) { java.net.Socket s = new java.net.Socket(\"h\", 1337); }"
            + "}");
  }

  @Test
  void unrelatedConstructorInTheHelperStaysSilent() {
    silent(
        "class T {"
            + "  void bad() { String password = \"x\"; badSink(password); }"
            + "  void badSink(String data) { StringBuilder sb = new StringBuilder(); }"
            + "}");
  }

  // ---- no regression: the same method still fires on its own ----

  @Test
  void sameMethodStillFires() {
    reports(
        "class T {"
            + "  void bad() {"
            + "    String password = \"x\";"
            + "    java.net.Socket s = new java.net.Socket(\"h\", 1337);"
            + "  }"
            + "}");
  }

  @Test
  void aCallerThatIsAlsoSensitiveDoesNotDoubleReport() {
    List<Finding> f =
        run(
            "class T {"
                + "  void bad() { String password = \"x\"; badSink(password); }"
                + "  void badSink(String data) {"
                + "    String token = \"y\";"
                + "    java.net.Socket s = new java.net.Socket(\"h\", 1337);"
                + "  }"
                + "}");
    assertThat(f).as("one socket, one finding").hasSize(1);
  }
}
