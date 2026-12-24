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
package io.github.maijunsec.plumb.dfa.checkers.value;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.github.maijunsec.plumb.dfa.config.ConfigLoader;
import io.github.maijunsec.plumb.dfa.config.EngineConfig;
import io.github.maijunsec.plumb.dfa.engine.DfaChecker;
import io.github.maijunsec.plumb.dfa.engine.DfaEngine;
import io.github.maijunsec.plumb.dfa.engine.FindingReporter;
import io.github.maijunsec.plumb.parser.JavaSourceParser;
import io.github.maijunsec.plumb.parser.ParsedSource;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.tac.frontend.TacFrontend;
import io.github.maijunsec.plumb.tac.frontend.php.PhpSidecarClient;
import io.github.maijunsec.plumb.tac.frontend.php.PhpTacFrontend;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacProgram;
import io.github.maijunsec.plumb.tac.translate.TacTranslator;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The value-level rules: a broken hash, a broken cipher, a predictable generator.
 *
 * <p><b>What each test says.</b> The weak shape has to be reported, and the strong shape has to
 * stay quiet. The second half is the half that matters: a rule that reports every digest is a rule
 * nobody can turn on, because every program has a digest somewhere.
 *
 * <p><b>Why both languages.</b> The Java fixtures are the ones that always run -- they need no
 * sidecar. The PHP fixtures are the ones the corpus is written in, and they are the ones that found
 * the shape in the first place: PHP lowers most of its calls to UNINTERPRETED, and a rule that only
 * looked at CALL would find nothing there.
 */
class ValueLevelCryptoTest {

  /* ------------------------------------------------------------------ *
   * The weak hash.                                                         *
   * ------------------------------------------------------------------ */

  @Test
  @DisplayName("a broken hash algorithm is reported")
  void aBrokenHashAlgorithmIsReported() throws Exception {
    List<Finding> findings =
        scanJava(
            "class T {\n"
                + "  void run() throws NoSuchAlgorithmException {\n"
                + "    MessageDigest md = MessageDigest.getInstance(\"SHA-1\");\n"
                + "    md.update(\"x\".getBytes());\n"
                + "  }\n"
                + "}\n",
            new WeakHashValueChecker());
    assertThat(findings)
        .as("SHA-1 is collision-broken; choosing it is the defect, whatever it is applied to")
        .isNotEmpty();
  }

  @Test
  @DisplayName("a strong hash algorithm is not reported")
  void aStrongHashAlgorithmIsNotReported() throws Exception {
    List<Finding> findings =
        scanJava(
            "class T {\n"
                + "  void run() throws NoSuchAlgorithmException {\n"
                + "    MessageDigest md = MessageDigest.getInstance(\"SHA-256\");\n"
                + "    md.update(\"x\".getBytes());\n"
                + "  }\n"
                + "}\n",
            new WeakHashValueChecker());
    assertThat(findings).as("SHA-256 is not broken").isEmpty();
  }

  @Test
  @DisplayName("PHP's md5 and a weak hash_init are reported")
  void phpsMd5AndAWeakHashInitAreReported(@TempDir Path directory) throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    Path file = directory.resolve("app.php");
    Files.writeString(
        file,
        "<?php\n"
            + "class Probe {\n"
            + "  public function run($data) {\n"
            + "    $a = md5($data);\n"
            + "    $ctx = hash_init('md4');\n"
            + "    hash_update($ctx, $data);\n"
            + "    return hash_final($ctx);\n"
            + "  }\n"
            + "}\n");

    List<Finding> findings = scanPhp(file, new WeakHashValueChecker());
    assertThat(findings)
        .as("md5() and hash_init('md4') are both broken, and both are in the TAC")
        .hasSizeGreaterThanOrEqualTo(2);
  }

  @Test
  @DisplayName("PHP's sha256 hash is not reported")
  void phpsSha256HashIsNotReported(@TempDir Path directory) throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    Path file = directory.resolve("app.php");
    Files.writeString(
        file,
        "<?php\n"
            + "class Probe {\n"
            + "  public function run($data) {\n"
            + "    return hash('sha256', $data);\n"
            + "  }\n"
            + "}\n");

    List<Finding> findings = scanPhp(file, new WeakHashValueChecker());
    assertThat(findings).as("SHA-256 is not broken").isEmpty();
  }

  /* ------------------------------------------------------------------ *
   * The weak cipher.                                                       *
   * ------------------------------------------------------------------ */

  @Test
  @DisplayName("a broken cipher class is reported")
  void aBrokenCipherClassIsReported() throws Exception {
    List<Finding> findings =
        scanJava(
            "class T {\n"
                + "  static class RC4Engine {\n"
                + "    RC4Engine() {}\n"
                + "    byte[] encrypt(byte[] in) { return in; }\n"
                + "  }\n"
                + "  void run(byte[] data) {\n"
                + "    RC4Engine engine = new RC4Engine();\n"
                + "    engine.encrypt(data);\n"
                + "  }\n"
                + "}\n",
            new WeakCipherValueChecker());
    assertThat(findings).as("RC4 is broken").isNotEmpty();
  }

  @Test
  @DisplayName("a strong cipher class is not reported")
  void aStrongCipherClassIsNotReported() throws Exception {
    List<Finding> findings =
        scanJava(
            "class T {\n"
                + "  static class AES {\n"
                + "    AES() {}\n"
                + "    byte[] encrypt(byte[] in) { return in; }\n"
                + "  }\n"
                + "  void run(byte[] data) {\n"
                + "    AES engine = new AES();\n"
                + "    engine.encrypt(data);\n"
                + "  }\n"
                + "}\n",
            new WeakCipherValueChecker());
    assertThat(findings).as("AES is not broken").isEmpty();
  }

  @Test
  @DisplayName("PHP's RC4 class and des-ecb cipher are reported")
  void phpsRc4ClassAndDesEcbCipherAreReported(@TempDir Path directory) throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    Path file = directory.resolve("app.php");
    Files.writeString(
        file,
        "<?php\n"
            + "class Probe {\n"
            + "  public function run($data, $key) {\n"
            + "    $rc4 = new \\phpseclib3\\Crypt\\RC4();\n"
            + "    $rc4->setKey($key);\n"
            + "    $cipher = openssl_encrypt($data, 'des-ecb', $key);\n"
            + "    return $cipher;\n"
            + "  }\n"
            + "}\n");

    List<Finding> findings = scanPhp(file, new WeakCipherValueChecker());
    assertThat(findings)
        .as("the RC4 class and the des-ecb mode are both broken")
        .hasSizeGreaterThanOrEqualTo(2);
  }

  @Test
  @DisplayName("PHP's AES in GCM is not reported")
  void phpsAesInGcmIsNotReported(@TempDir Path directory) throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    Path file = directory.resolve("app.php");
    Files.writeString(
        file,
        "<?php\n"
            + "class Probe {\n"
            + "  public function run($data, $key) {\n"
            + "    $aes = new \\phpseclib3\\Crypt\\AES('gcm');\n"
            + "    $aes->setKey($key);\n"
            + "    $cipher = openssl_encrypt($data, 'aes-256-gcm', $key);\n"
            + "    return $cipher;\n"
            + "  }\n"
            + "}\n");

    List<Finding> findings = scanPhp(file, new WeakCipherValueChecker());
    assertThat(findings).as("AES in GCM is neither a broken cipher nor a broken mode").isEmpty();
  }

  @Test
  @DisplayName("a cipher named by a literal is reported")
  void aCipherNamedByALiteralIsReported() throws Exception {
    List<Finding> findings =
        scanJava(
            "class T {\n"
                + "  void run(byte[] data) throws Exception {\n"
                + "    javax.crypto.Cipher cipher ="
                + " javax.crypto.Cipher.getInstance(\"DESede/CBC/PKCS5Padding\");\n"
                + "    cipher.init(javax.crypto.Cipher.ENCRYPT_MODE,"
                + " java.security.KeyStore.getInstance(\"PKCS12\").getKey(\"k\", null));\n"
                + "  }\n"
                + "}\n",
            new WeakCipherValueChecker());
    assertThat(findings).as("Triple DES is broken, and the literal says so").isNotEmpty();
  }

  @Test
  @DisplayName("a strong cipher named by a literal is not reported")
  void aStrongCipherNamedByALiteralIsNotReported() throws Exception {
    List<Finding> findings =
        scanJava(
            "class T {\n"
                + "  void run(byte[] data) throws Exception {\n"
                + "    javax.crypto.Cipher cipher ="
                + " javax.crypto.Cipher.getInstance(\"AES/CBC/PKCS5Padding\");\n"
                + "    cipher.init(javax.crypto.Cipher.ENCRYPT_MODE,"
                + " java.security.KeyStore.getInstance(\"PKCS12\").getKey(\"k\", null));\n"
                + "  }\n"
                + "}\n",
            new WeakCipherValueChecker());
    assertThat(findings).as("AES in CBC is neither broken nor a broken mode").isEmpty();
  }

  @Test
  @DisplayName("PHP's openssl_decrypt in ECB is reported")
  void phpsOpensslDecryptInEcbIsReported(@TempDir Path directory) throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    Path file = directory.resolve("app.php");
    Files.writeString(
        file,
        "<?php\n"
            + "class Probe {\n"
            + "  public function run($data, $key) {\n"
            + "    return openssl_decrypt($data, 'aes-256-ecb', $key);\n"
            + "  }\n"
            + "}\n");

    List<Finding> findings = scanPhp(file, new WeakCipherValueChecker());
    assertThat(findings)
        .as("ECB encrypts identical blocks to identical ciphertext, decrypting included")
        .isNotEmpty();
  }

  @Test
  @DisplayName("PHP's openssl_decrypt in GCM is not reported")
  void phpsOpensslDecryptInGcmIsNotReported(@TempDir Path directory) throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    Path file = directory.resolve("app.php");
    Files.writeString(
        file,
        "<?php\n"
            + "class Probe {\n"
            + "  public function run($data, $key) {\n"
            + "    return openssl_decrypt($data, 'aes-256-gcm', $key);\n"
            + "  }\n"
            + "}\n");

    List<Finding> findings = scanPhp(file, new WeakCipherValueChecker());
    assertThat(findings).as("AES in GCM is neither a broken cipher nor a broken mode").isEmpty();
  }

  /* ------------------------------------------------------------------ *
   * The predictable generator.                                             *
   * ------------------------------------------------------------------ */

  @Test
  @DisplayName("a predictable generator is reported")
  void aPredictableGeneratorIsReported() throws Exception {
    List<Finding> findings =
        scanJava(
            "class T {\n"
                + "  void run() {\n"
                + "    Random random = new Random();\n"
                + "    int token = random.nextInt();\n"
                + "  }\n"
                + "}\n",
            new PredictableRandomValueChecker());
    assertThat(findings)
        .as("java.util.Random publishes its state; its output can be reproduced")
        .isNotEmpty();
  }

  @Test
  @DisplayName("a secure generator is not reported")
  void aSecureGeneratorIsNotReported() throws Exception {
    List<Finding> findings =
        scanJava(
            "class T {\n"
                + "  void run() {\n"
                + "    SecureRandom random = new SecureRandom();\n"
                + "    int token = random.nextInt();\n"
                + "  }\n"
                + "}\n",
            new PredictableRandomValueChecker());
    assertThat(findings).as("SecureRandom is a cryptographically secure generator").isEmpty();
  }

  @Test
  @DisplayName("PHP's mt_rand and lcg_value are reported")
  void phpsMtRandAndLcgValueAreReported(@TempDir Path directory) throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    Path file = directory.resolve("app.php");
    Files.writeString(
        file,
        "<?php\n"
            + "class Probe {\n"
            + "  public function run() {\n"
            + "    $a = mt_rand();\n"
            + "    $b = lcg_value();\n"
            + "    return $a + $b;\n"
            + "  }\n"
            + "}\n");

    List<Finding> findings = scanPhp(file, new PredictableRandomValueChecker());
    assertThat(findings)
        .as("neither generator is cryptographically secure")
        .hasSizeGreaterThanOrEqualTo(2);
  }

  @Test
  @DisplayName("PHP's random_bytes is not reported")
  void phpsRandomBytesIsNotReported(@TempDir Path directory) throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs Node and its parser dependency");

    Path file = directory.resolve("app.php");
    Files.writeString(
        file,
        "<?php\n"
            + "class Probe {\n"
            + "  public function run() {\n"
            + "    return random_bytes(16);\n"
            + "  }\n"
            + "}\n");

    List<Finding> findings = scanPhp(file, new PredictableRandomValueChecker());
    assertThat(findings).as("random_bytes is a cryptographically secure generator").isEmpty();
  }

  @Test
  @DisplayName("the three rules declare their id and CWE to the engine")
  void theThreeRulesDeclareTheirIdAndCwe() {
    List<DfaChecker> checkers =
        List.of(
            new WeakHashValueChecker(),
            new WeakCipherValueChecker(),
            new PredictableRandomValueChecker());
    for (DfaChecker checker : checkers) {
      io.github.maijunsec.plumb.rules.RuleDef def = checker.ruleDef();
      assertThat(def)
          .as("%s builds its finding inline, so it has to declare its rule", checker.name())
          .isNotNull();
      assertThat(def.ruleId().id()).as("the id the finding carries").startsWith("dfa-value-");
      assertThat(def.cwe()).as("the CWE the finding carries").hasSize(1);
      assertThat(def.severity()).isNotNull();
    }
  }

  /* ------------------------------------------------------------------ *
   * The plumbing.                                                         *
   * ------------------------------------------------------------------ */

  /** Runs a Java fragment through the engine and returns the findings the checker reported. */
  private static List<Finding> scanJava(String fragment, DfaChecker checker) throws Exception {
    EngineConfig config = ConfigLoader.loadFromClasspath();
    ParsedSource parsed = new JavaSourceParser().parseFromString(Path.of("Test.java"), fragment);
    TacProgram program = new TacTranslator(parsed).translate();
    FindingReporter reporter = new DfaEngine(config, List.of(checker), "cha", null).run(program);
    List<Finding> out = new ArrayList<>();
    for (Finding finding : reporter.all()) {
      if (checker.name().equals(finding.checkerName())) {
        out.add(finding);
      }
    }
    return out;
  }

  /** Runs a PHP file through the engine and returns the findings the checker reported. */
  private static List<Finding> scanPhp(Path file, DfaChecker checker) throws Exception {
    TacFrontend frontend = new PhpTacFrontend();
    TacFrontend.ParseResult result = frontend.parse(Files.readString(file), file, null);
    assertThat(result.problems()).as("the source must lower without a problem").isEmpty();

    TacProgram program = new TacProgram(file, "app");
    for (TacFunction function : result.functions()) {
      program.addFunction(function);
    }
    EngineConfig config = ConfigLoader.loadFromClasspath();
    FindingReporter reporter =
        new DfaEngine(config, List.of(checker), "global", null)
            .runWithGlobalStore(List.of(program), 0);
    List<Finding> out = new ArrayList<>();
    for (Finding finding : reporter.all()) {
      if (checker.name().equals(finding.checkerName())) {
        out.add(finding);
      }
    }
    return out;
  }

  /**
   * Whether the PHP front end can run here.
   *
   * <p>Node, the sidecar's script, and the parser package the script imports. The last one is the
   * one that is easy to miss, and its absence makes the sidecar die on its first request.
   */
  private static boolean phpAvailable() {
    Path node = PhpSidecarClient.locateNode();
    Path script = PhpSidecarClient.locateScript(null);
    if (node == null || script == null) {
      return false;
    }
    Path project = script.getParent();
    if (project == null) {
      return false;
    }
    Path root = project.getParent();
    return root != null && Files.isDirectory(root.resolve("node_modules").resolve("php-parser"));
  }
}
