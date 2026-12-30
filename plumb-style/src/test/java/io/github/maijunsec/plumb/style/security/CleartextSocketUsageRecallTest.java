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
 * R54 -- the recall gaps of {@link CleartextSocketUsageCheck} that the CWE-319 family measures.
 *
 * <p>Two gaps, both measured on the corpus before this round: {@code new ServerSocket(...)} was
 * not one of the cleartext types, and the sensitive-word regex needs a word boundary on both
 * sides, so {@code PasswordAuthentication}, {@code getPassword()} and {@code credentials} were
 * invisible. The cases below pin the recall AND the words that must stay out ({@code author},
 * {@code ping}, {@code spinning}, {@code tokenizer}), because dropping the boundary outright would
 * let all four in.</p>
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

/** R54: the CWE-319 recall gaps of {@link CleartextSocketUsageCheck} and the words kept out. */
class CleartextSocketUsageRecallTest {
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

  private void reports(String body) {
    List<Finding> f = run("class T { void m() { " + body + " } }");
    assertThat(f).as("must report: %s", body).hasSize(1);
    assertThat(f.get(0).cwe()).isEqualTo("CWE-319");
  }

  private void silent(String body) {
    List<Finding> f = run("class T { void m() { " + body + " } }");
    assertThat(f).as("must stay silent: %s", body).isEmpty();
  }

  // ---- the type gap: a listening socket is the other half of the same cleartext channel ----

  @Test
  void serverSocketWithAPassword_fires() {
    reports("String password = \"\"; java.net.ServerSocket l = new java.net.ServerSocket(39543);");
  }

  @Test
  void serverSocketWithAToken_fires() {
    reports("String token = \"\"; java.net.ServerSocket l = new java.net.ServerSocket(39543);");
  }

  @Test
  void serverSocketWithNoSensitiveData_staysSilent() {
    silent("int count = 42; java.net.ServerSocket l = new java.net.ServerSocket(39543);");
  }

  @Test
  void sslServerSocketStaysSilent() {
    silent(
        "String password = \"\"; "
            + "javax.net.ssl.SSLServerSocket l = new javax.net.ssl.SSLServerSocket(39543);");
  }

  // ---- the word gap: camel-case spellings the \b-boundary regex cannot see ----

  @Test
  void passwordAuthenticationType_fires() {
    reports(
        "java.net.PasswordAuthentication credentials = "
            + "new java.net.PasswordAuthentication(\"user\", \"x\".toCharArray()); "
            + "java.net.Socket s = new java.net.Socket(\"host\", 1337);");
  }

  @Test
  void getPasswordCall_fires() {
    reports(
        "java.net.PasswordAuthentication c = "
            + "new java.net.PasswordAuthentication(\"user\", \"x\".toCharArray()); "
            + "String data = new String(c.getPassword()); "
            + "java.net.Socket s = new java.net.Socket(\"host\", 1337);");
  }

  @Test
  void pluralCredentials_fires() {
    reports("String credentials = \"x\"; java.net.Socket s = new java.net.Socket(\"h\", 1337);");
  }

  @Test
  void camelSecretKeySpec_fires() {
    reports(
        "javax.crypto.spec.SecretKeySpec k = "
            + "new javax.crypto.spec.SecretKeySpec(\"k\".getBytes(), \"AES\"); "
            + "java.net.Socket s = new java.net.Socket(\"h\", 1337);");
  }

  @Test
  void camelPasswordHash_fires() {
    reports("String passwordHash = \"x\"; java.net.Socket s = new java.net.Socket(\"h\", 1337);");
  }

  @Test
  void digitPrefixedPassword_fires() {
    reports("String md5Password = \"x\"; java.net.Socket s = new java.net.Socket(\"h\", 1337);");
  }

  @Test
  void pluralTokens_fires() {
    reports("String tokens = \"x\"; java.net.Socket s = new java.net.Socket(\"h\", 1337);");
  }

  // ---- the words that must stay out: dropping the boundary would let all of these in ----

  @Test
  void authorStaysSilent() {
    silent("String author = \"x\"; java.net.Socket s = new java.net.Socket(\"h\", 1337);");
  }

  @Test
  void authorityStaysSilent() {
    silent("String authority = \"x\"; java.net.Socket s = new java.net.Socket(\"h\", 1337);");
  }

  @Test
  void pingStaysSilent() {
    silent("String ping = \"x\"; java.net.Socket s = new java.net.Socket(\"h\", 1337);");
  }

  @Test
  void spinningStaysSilent() {
    silent("String spinning = \"x\"; java.net.Socket s = new java.net.Socket(\"h\", 1337);");
  }

  @Test
  void pinnedStaysSilent() {
    silent("String pinned = \"x\"; java.net.Socket s = new java.net.Socket(\"h\", 1337);");
  }

  @Test
  void tokenizerStaysSilent() {
    silent("String tokenizer = \"x\"; java.net.Socket s = new java.net.Socket(\"h\", 1337);");
  }

  @Test
  void twoSeparateWordsDoNotMakeACompound() {
    // "access" and "key" are two words here, not the compound accessKey.
    silent(
        "String access = \"x\"; String key = \"y\"; "
            + "java.net.Socket s = new java.net.Socket(\"h\", 1337);");
  }

  @Test
  void aCommentDoesNotDecideTheFinding() {
    // The regex cannot see getPassword() either, so the old engine is silent here too; the
    // comment is stripped before the token match, so the new engine must stay silent as well.
    silent(
        "int count = 42; /* see getPassword() */ "
            + "java.net.Socket s = new java.net.Socket(\"h\", 1337);");
  }

  @Test
  void plainDataStaysSilent() {
    silent("String data = \"Hello World\"; java.net.Socket s = new java.net.Socket(\"h\", 1337);");
  }

  // ---- no regression: what the regex already saw must still be seen ----

  @Test
  void plainPasswordStillFires() {
    reports("String password = \"x\"; java.net.Socket s = new java.net.Socket(\"h\", 1337);");
  }

  @Test
  void snakeApiKeyStillFires() {
    reports("String api_key = \"x\"; java.net.Socket s = new java.net.Socket(\"h\", 1337);");
  }

  @Test
  void camelApiKeyStillFires() {
    reports("String apiKey = \"x\"; java.net.Socket s = new java.net.Socket(\"h\", 1337);");
  }

  @Test
  void sessionKeyStillFires() {
    reports("String sessionKey = \"x\"; java.net.Socket s = new java.net.Socket(\"h\", 1337);");
  }

  @Test
  void unrelatedConstructorStillSilent() {
    silent("String password = \"x\"; StringBuilder sb = new StringBuilder();");
  }
}
