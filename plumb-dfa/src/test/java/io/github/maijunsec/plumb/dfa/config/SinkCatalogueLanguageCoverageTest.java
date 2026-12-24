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
package io.github.maijunsec.plumb.dfa.config;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.maijunsec.plumb.tac.ir.SourceLanguage;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The catalogue's LANGUAGE COVERAGE must not be JVM-shaped.
 *
 * <p><b>Why this test exists.</b> A sink family says which APIs reach the defect class, and a
 * language-restricted family says which languages can reach them. When the restriction was the
 * JVM's three languages, twenty of the seventy families could be reached from a JVM program and
 * from NOTHING else -- including the ones whose defect class exists in every language: the
 * environment source, the DNS lookup, the code evaluator. The catalogue then claimed a coverage it
 * did not have: a rule that names a shape no Go file can reach is a rule that never fires, and
 * nothing in the build says so.
 *
 * <p><b>What this test pins.</b>
 *
 * <ol>
 *   <li><b>I1</b> No family is restricted to the JVM alone, unless it is one of the families whose
 *       API belongs to one platform -- Android, the JCR, the JNI, JSP -- and says so.
 *   <li><b>I2</b> No family is restricted to PHP alone, unless it is PHP-specific by nature: the
 *       two families that draw PHP's own line between "absent as null" and "absent as false".
 *   <li><b>I3</b> The environment source reaches the Scala spellings of "read an environment
 *       variable", and reaches them in SCALAR only.
 *   <li><b>I4</b> Every shape a non-JVM language added is claimed in that language and in no other:
 *       a Python call is not a Java call that happens to spell its owner the same way.
 * </ol>
 */
@DisplayName("Catalogue: the language coverage is not JVM-shaped")
class SinkCatalogueLanguageCoverageTest {

  /** The languages the JVM owns. */
  private static final Set<SourceLanguage> JVM =
      Set.of(SourceLanguage.JAVA, SourceLanguage.KOTLIN, SourceLanguage.SCALA);

  /**
   * The families whose API belongs to ONE platform, so they have no non-JVM shape and say so.
   *
   * <p>Each of them names an API that cannot exist outside its platform: an Android intent, the
   * Java Content Repository, the Java Native Interface, a JSP page. The Groovy console is the fifth
   * of them and is not in this list, because it is not restricted to the JVM's three languages --
   * it names Groovy.
   */
  private static final Set<String> ONE_PLATFORM_FAMILIES =
      Set.of("android-implicit-intent.sinks", "jcr.sinks", "jni.sinks", "jsp-include.sinks");

  /**
   * The families that are PHP's own by nature.
   *
   * <p>They name PHP's APIs, and the line they draw -- "there is nothing here" said with null in
   * one API and with false in another -- is PHP's. A language the family does not cover is left
   * exactly as it was before these families existed, so covering another language here would change
   * what the null-dereference rule believes about that language's calls.
   */
  private static final Set<String> PHP_SPECIFIC_FAMILIES =
      Set.of("nullable-return.calls", "nullable-return.false-calls");

  /** The catalogue as it ships, read from the classpath. */
  private static SinkFamilyRegistry catalogue() {
    return ConfigLoader.loadFromClasspath().sinkFamilies();
  }

  /** The families whose language set is the JVM's three languages and nothing else. */
  private static List<String> jvmOnlyFamilies() {
    List<String> out = new ArrayList<>();
    for (SinkFamily family : catalogue().all()) {
      Set<SourceLanguage> languages = family.languages();
      if (languages.isEmpty()) continue;
      if (languages.stream().allMatch(JVM::contains)) out.add(family.name());
    }
    return out;
  }

  /** The families whose language set is PHP and nothing else. */
  private static List<String> phpOnlyFamilies() {
    List<String> out = new ArrayList<>();
    for (SinkFamily family : catalogue().all()) {
      if (family.languages().equals(Set.of(SourceLanguage.PHP))) out.add(family.name());
    }
    return out;
  }

  /** The families that claim a callee signature in a language. */
  private static List<String> claimed(String calleeSig, SourceLanguage language) {
    return catalogue().lookupAll(calleeSig, language).stream().map(SinkFamily::name).toList();
  }

  @Test
  @DisplayName("no family is restricted to the JVM unless its API belongs to one platform")
  void noFamilyIsJvmOnlyByAccident() {
    List<String> jvmOnly = jvmOnlyFamilies();

    assertThat(jvmOnly)
        .as(
            "a family whose every shape is a JVM API can only be reached from a JVM program, so"
                + " a defect class that exists in every language needs a shape for every language")
        .allMatch(ONE_PLATFORM_FAMILIES::contains);
  }

  @Test
  @DisplayName("the one-platform families are the ones the catalogue declares")
  void theOnePlatformFamiliesAreTheDeclaredOnes() {
    assertThat(jvmOnlyFamilies())
        .as(
            "the list of families that are one platform's own is asserted here, so a family that"
                + " BECOMES JVM-only has to be added to it deliberately")
        .containsExactlyInAnyOrderElementsOf(ONE_PLATFORM_FAMILIES);
  }

  @Test
  @DisplayName("no family is PHP-only unless it is PHP-specific by nature")
  void noFamilyIsPhpOnlyByAccident() {
    assertThat(phpOnlyFamilies()).allMatch(PHP_SPECIFIC_FAMILIES::contains);
  }

  @Test
  @DisplayName("the PHP-specific families are the ones the catalogue declares")
  void thePhpSpecificFamiliesAreTheDeclaredOnes() {
    assertThat(phpOnlyFamilies()).containsExactlyInAnyOrderElementsOf(PHP_SPECIFIC_FAMILIES);
  }

  @Test
  @DisplayName("the environment source reaches the Scala spellings of an environment read")
  void theEnvironmentSourceReachesTheScalaSpellings() {
    SinkFamily env = catalogue().byName("taint.sources.env").orElseThrow();

    // `System.getenv("X")`: the Scala front end names the owner of a Java
    // STATIC member after the synthetic module class the compiler keeps
    // the statics in, so the key it emits is `java.lang.System$.getenv`.
    assertThat(env.matches("java.lang.System$.getenv/1", SourceLanguage.SCALA)).isTrue();
    // The canonical name, which the shared pattern carries.
    assertThat(env.matches("java.lang.System.getenv/1", SourceLanguage.SCALA)).isTrue();
    // `sys.env`: the environment MAP the `sys` package object holds. The
    // value the call RETURNS is the environment, so the call is the source.
    assertThat(env.matches("scala.sys.package$.env/0", SourceLanguage.SCALA)).isTrue();
    // The Scala 2 shape the catalogue already named.
    assertThat(env.matches("scala.sys.package$$anon$1.getenv/1", SourceLanguage.SCALA)).isTrue();
    // The shape a call whose owner nobody could type arrives in.
    assertThat(env.matches("getenv/1", SourceLanguage.SCALA)).isTrue();
  }

  @Test
  @DisplayName("a generic map read is not an environment read")
  void aGenericMapReadIsNotAnEnvironmentRead() {
    SinkFamily env = catalogue().byName("taint.sources.env").orElseThrow();

    // `sys.env.get("X")` arrives in the TAC as a read of the MAP, and the
    // map's own read is the generic `scala.collection.MapOps.get`. Naming
    // that would make EVERY map lookup an environment read, so the
    // environment is named where it is READ -- `sys.env` -- and not where
    // it is indexed.
    assertThat(env.matches("scala.collection.MapOps.get/1", SourceLanguage.SCALA)).isFalse();
    assertThat(env.matches("scala.collection.MapOps.getOrElse/2", SourceLanguage.SCALA)).isFalse();
  }

  @Test
  @DisplayName("a Scala shape is not claimed in another language")
  void aScalaShapeIsNotClaimedInAnotherLanguage() {
    SinkFamily env = catalogue().byName("taint.sources.env").orElseThrow();

    assertThat(env.matches("scala.sys.package$.env/0", SourceLanguage.JAVA)).isFalse();
    assertThat(env.matches("getenv/1", SourceLanguage.JAVA)).isFalse();
  }

  @Test
  @DisplayName("every shape a non-JVM language added is claimed in that language")
  void theNonJvmShapesAreClaimedInTheirOwnLanguage() {
    // The family, the callee signature, the language, and the languages the
    // shape must NOT be claimed in.
    record Claim(String family, String callee, SourceLanguage language, SourceLanguage... notIn) {}

    List<Claim> claims =
        List.of(
            new Claim(
                "sensitive.exfil.sinks",
                "Console.log/1",
                SourceLanguage.TYPESCRIPT,
                SourceLanguage.JAVA),
            new Claim(
                "pii.exfil.sinks", "Console.log/1", SourceLanguage.TYPESCRIPT, SourceLanguage.JAVA),
            new Claim(
                "sensitive.exfil.sinks",
                "builtins.print/1",
                SourceLanguage.PYTHON3,
                SourceLanguage.JAVA),
            new Claim("pii.exfil.sinks", "fmt.Println/1", SourceLanguage.GO, SourceLanguage.JAVA),
            new Claim(
                "sensitive.exfil.sinks", "\\error_log/1", SourceLanguage.PHP, SourceLanguage.JAVA),
            new Claim(
                "sensitive.exfil.sinks",
                "System.Console.WriteLine/1",
                SourceLanguage.CSHARP,
                SourceLanguage.JAVA),
            new Claim(
                "mem-alloc.sinks", "strings.Repeat/2", SourceLanguage.GO, SourceLanguage.JAVA),
            new Claim(
                "mem-alloc.sinks",
                "builtins.bytearray/1",
                SourceLanguage.PYTHON3,
                SourceLanguage.JAVA),
            new Claim(
                "mem-alloc.sinks",
                "Buffer.alloc/1",
                SourceLanguage.TYPESCRIPT,
                SourceLanguage.JAVA),
            new Claim("mem-alloc.sinks", "\\str_repeat/2", SourceLanguage.PHP, SourceLanguage.JAVA),
            new Claim(
                "mem-alloc.sinks",
                "System.Text.StringBuilder.<init>/1",
                SourceLanguage.CSHARP,
                SourceLanguage.JAVA),
            new Claim("ssl.sinks", "ssl.SSLContext/1", SourceLanguage.PYTHON3, SourceLanguage.JAVA),
            new Claim(
                "ssl.sinks",
                "System.Net.ServicePointManager.set_ServerCertificateValidationCallback/1",
                SourceLanguage.CSHARP,
                SourceLanguage.JAVA),
            new Claim("session.sinks", "\\session_id/1", SourceLanguage.PHP, SourceLanguage.JAVA),
            new Claim(
                "db.credential.sinks",
                "\\mysqli_connect/3",
                SourceLanguage.PHP,
                SourceLanguage.JAVA),
            new Claim(
                "db.credential.sinks",
                "pymysql.connect/3",
                SourceLanguage.PYTHON3,
                SourceLanguage.JAVA),
            new Claim(
                "unencrypted-credential.sinks",
                "ftplib.FTP.login/2",
                SourceLanguage.PYTHON3,
                SourceLanguage.JAVA),
            new Claim(
                "unencrypted-credential.sinks",
                "\\ftp_login/3",
                SourceLanguage.PHP,
                SourceLanguage.JAVA),
            new Claim(
                "ip-address.sources",
                "net.InterfaceAddrs/0",
                SourceLanguage.GO,
                SourceLanguage.JAVA),
            new Claim(
                "ip-address.sources",
                "socket.gethostname/0",
                SourceLanguage.PYTHON3,
                SourceLanguage.JAVA),
            new Claim(
                "ip-address.sources", "\\gethostname/0", SourceLanguage.PHP, SourceLanguage.JAVA),
            new Claim(
                "ip-address.sources",
                "os.networkInterfaces/0",
                SourceLanguage.TYPESCRIPT,
                SourceLanguage.JAVA),
            new Claim(
                "ip-address.sources",
                "System.Net.Dns.GetHostName/0",
                SourceLanguage.CSHARP,
                SourceLanguage.JAVA),
            new Claim("dns.sources", "net.LookupHost/1", SourceLanguage.GO, SourceLanguage.JAVA),
            new Claim(
                "dns.sources",
                "socket.gethostbyname/1",
                SourceLanguage.PYTHON3,
                SourceLanguage.JAVA),
            new Claim("dns.sources", "\\gethostbyname/1", SourceLanguage.PHP, SourceLanguage.JAVA),
            new Claim(
                "dns.sources", "dns.lookup/2", SourceLanguage.TYPESCRIPT, SourceLanguage.JAVA),
            new Claim(
                "dns.sources",
                "System.Net.Dns.GetHostAddresses/1",
                SourceLanguage.CSHARP,
                SourceLanguage.JAVA),
            new Claim(
                "principal.sources", "os/user.Current/0", SourceLanguage.GO, SourceLanguage.JAVA),
            new Claim(
                "principal.sources",
                "getpass.getuser/0",
                SourceLanguage.PYTHON3,
                SourceLanguage.JAVA),
            new Claim(
                "principal.sources",
                "\\get_current_user/0",
                SourceLanguage.PHP,
                SourceLanguage.JAVA),
            new Claim(
                "principal.sources",
                "os.userInfo/0",
                SourceLanguage.TYPESCRIPT,
                SourceLanguage.JAVA),
            new Claim(
                "principal.sources",
                "System.Security.Principal.WindowsIdentity.GetCurrent/0",
                SourceLanguage.CSHARP,
                SourceLanguage.JAVA),
            new Claim(
                "rpc.sources", "net/rpc.Client.Call/2", SourceLanguage.GO, SourceLanguage.JAVA),
            new Claim(
                "login.sources", "getpass.getpass/1", SourceLanguage.PYTHON3, SourceLanguage.JAVA),
            new Claim(
                "login.sources",
                "System.Console.ReadKey/1",
                SourceLanguage.CSHARP,
                SourceLanguage.JAVA),
            new Claim(
                "expression-injection.sinks",
                "builtins.eval/1",
                SourceLanguage.PYTHON3,
                SourceLanguage.JAVA),
            new Claim(
                "expression-injection.sinks",
                "<php>.eval/1",
                SourceLanguage.PHP,
                SourceLanguage.JAVA),
            new Claim(
                "expression-injection.sinks",
                "eval.eval/1",
                SourceLanguage.TYPESCRIPT,
                SourceLanguage.JAVA),
            new Claim(
                "template-injection.sinks",
                "text/template.Template.Parse/1",
                SourceLanguage.GO,
                SourceLanguage.JAVA),
            new Claim(
                "template-injection.sinks",
                "string.Template/1",
                SourceLanguage.PYTHON3,
                SourceLanguage.JAVA),
            new Claim(
                "template-injection.sinks",
                "handlebars.compile/1",
                SourceLanguage.TYPESCRIPT,
                SourceLanguage.JAVA),
            new Claim(
                "code-execution.sinks",
                "builtins.exec/1",
                SourceLanguage.PYTHON3,
                SourceLanguage.JAVA),
            new Claim(
                "code-execution.sinks",
                "vm.runInNewContext/2",
                SourceLanguage.TYPESCRIPT,
                SourceLanguage.JAVA));

    for (Claim claim : claims) {
      assertThat(claimed(claim.callee(), claim.language()))
          .as("%s must claim %s in %s", claim.family(), claim.callee(), claim.language())
          .contains(claim.family());

      // The shape is claimed in NO other language when the family keeps it
      // in that language's table -- which is where a shape only one
      // language can mention belongs.
      //
      // A family that keeps a shape in the SHARED list is a different
      // thing: the shape is claimed in every language the family covers.
      // The code-execution family is the one that does it, and the names it
      // shares are a Python builtin and a Node module, so a program in
      // another language cannot spell them at all.
      SinkFamily family = catalogue().byName(claim.family()).orElseThrow();
      if (!family.languageRules().languages().contains(claim.language())) {
        continue;
      }
      for (SourceLanguage other : claim.notIn()) {
        assertThat(claimed(claim.callee(), other))
            .as(
                "%s is a %s shape, so a %s program must not reach it",
                claim.callee(), claim.language(), other)
            .doesNotContain(claim.family());
      }
    }
  }
}
