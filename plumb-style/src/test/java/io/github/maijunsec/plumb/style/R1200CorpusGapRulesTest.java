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
package io.github.maijunsec.plumb.style;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.maijunsec.plumb.parser.JavaSourceParser;
import io.github.maijunsec.plumb.parser.ParsedSource;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.rules.RuleRegistry;
import io.github.maijunsec.plumb.style.concurrency.LockPairingCheck;
import io.github.maijunsec.plumb.style.quality.AlwaysTrueCheck;
import io.github.maijunsec.plumb.style.security.HardCodedCryptoKeyCheck;
import io.github.maijunsec.plumb.style.security.MutableStaticFieldCheck;
import io.github.maijunsec.plumb.style.security.PlaintextCookieCheck;
import io.github.maijunsec.plumb.style.security.UnclosedResourceCheck;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * The rules that close the corpus gaps must fire on the corpus's own shapes and stay silent on the
 * fixed shape.
 *
 * <p>Each case is the Juliet shape: the same defect in the {@code bad} method, and the repaired
 * form in the {@code good} method. A rule that cannot tell the two apart is not a rule for this
 * defect.
 */
class R1200CorpusGapRulesTest {

  private List<Finding> run(AstChecker checker, String src) {
    ParsedSource ps = new JavaSourceParser().parseFromString(Path.of("N.java"), src);
    StyleContext ctx = new StyleContext(ps, new RuleRegistry().withBuiltinDefaults(true));
    new AstDispatcher().register(checker).run(ctx);
    return ctx.findings();
  }

  // ---- CWE-772 / CWE-775: a resource that is never closed ----

  @Test
  void unclosedResourceFiresOnTheUnclosedStream() {
    String src =
        "import java.io.*;\n"
            + "class Foo {\n"
            + "  void bad() throws Exception {\n"
            + "    BufferedReader readerBuffered = null;\n"
            + "    InputStreamReader readerInputStream = null;\n"
            + "    try {\n"
            + "      readerInputStream = new InputStreamReader(System.in, \"UTF-8\");\n"
            + "      readerBuffered = new BufferedReader(readerInputStream);\n"
            + "    } catch (IOException e) { }\n"
            + "  }\n"
            + "}";
    assertThat(run(new UnclosedResourceCheck(), src))
        .as("CWE-772: a stream that is never closed fires")
        .isNotEmpty();
  }

  @Test
  void unclosedResourceIsSilentWhenTheStreamIsClosed() {
    String src =
        "import java.io.*;\n"
            + "class Foo {\n"
            + "  void good() throws Exception {\n"
            + "    BufferedReader readerBuffered = null;\n"
            + "    InputStreamReader readerInputStream = null;\n"
            + "    try {\n"
            + "      readerInputStream = new InputStreamReader(System.in, \"UTF-8\");\n"
            + "      readerBuffered = new BufferedReader(readerInputStream);\n"
            + "    } catch (IOException e) { }\n"
            + "    finally {\n"
            + "      try { if (readerBuffered != null) { readerBuffered.close(); } }\n"
            + "      catch (IOException e) { }\n"
            + "      try { if (readerInputStream != null) { readerInputStream.close(); } }\n"
            + "      catch (IOException e) { }\n"
            + "    }\n"
            + "  }\n"
            + "}";
    assertThat(run(new UnclosedResourceCheck(), src))
        .as("CWE-772: a stream closed in a finally block does not fire")
        .isEmpty();
  }

  @Test
  void unclosedResourceIsSilentForTryWithResources() {
    String src =
        "import java.io.*;\n"
            + "class Foo {\n"
            + "  void good() throws Exception {\n"
            + "    try (BufferedReader r = new BufferedReader(new FileReader(\"f.txt\"))) {\n"
            + "      r.readLine();\n"
            + "    }\n"
            + "  }\n"
            + "}";
    assertThat(run(new UnclosedResourceCheck(), src))
        .as("CWE-772: try-with-resources releases automatically")
        .isEmpty();
  }

  @Test
  void unclosedResourceIsSilentForANonResource() {
    String src =
        "class Foo {\n"
            + "  void good() {\n"
            + "    StringBuilder sb = new StringBuilder();\n"
            + "    sb.append(\"x\");\n"
            + "  }\n"
            + "}";
    assertThat(run(new UnclosedResourceCheck(), src))
        .as("CWE-772: a StringBuilder is not a closeable resource")
        .isEmpty();
  }

  // ---- CWE-582 / CWE-607: a public static final field that is mutable ----

  @Test
  void mutableStaticFieldFiresOnAPublicStaticFinalArray() {
    String src = "class Foo { public static final int[] INT_ARRAY = new int[10]; }";
    assertThat(run(new MutableStaticFieldCheck(), src))
        .as("CWE-582: a public static final array fires")
        .isNotEmpty();
  }

  @Test
  void mutableStaticFieldFiresOnAPublicStaticFinalCollection() {
    String src =
        "import java.util.*;\n"
            + "class Foo { public static final List<String> NAMES = new ArrayList<>(); }";
    assertThat(run(new MutableStaticFieldCheck(), src))
        .as("CWE-607: a public static final List fires")
        .isNotEmpty();
  }

  @Test
  void mutableStaticFieldIsSilentForAnImmutableConstant() {
    String src = "class Foo { public static final String NAME = \"x\"; }";
    assertThat(run(new MutableStaticFieldCheck(), src))
        .as("CWE-582: a String constant is genuinely fixed")
        .isEmpty();
  }

  @Test
  void mutableStaticFieldIsSilentWhenTheFieldIsNotPublic() {
    String src = "class Foo { static final int[] INT_ARRAY = new int[10]; }";
    assertThat(run(new MutableStaticFieldCheck(), src))
        .as("CWE-582: a package-private array is not reachable by every caller")
        .isEmpty();
  }

  @Test
  void mutableStaticFieldIsReportedWhereTheValueIsChanged() {
    // The declaration alone is not where the reader can act: the change is.
    String src =
        "class Foo {\n"
            + "  public static final int[] A = new int[10];\n"
            + "  void bad() { A[0] = 2; }\n"
            + "}";
    List<Finding> f = run(new MutableStaticFieldCheck(), src);
    assertThat(f).as("CWE-582: a changed public static final array fires").isNotEmpty();
    assertThat(f.get(0).line())
        .as("the finding is at the change, not the declaration")
        .isEqualTo(3);
  }

  @Test
  void mutableStaticFieldFollowsTheGetterToTheChange() {
    // `this.getDate().setTime(t)` changes the field through a getter that
    // returns it, so the finding belongs there.
    String src =
        "class Foo {\n"
            + "  public static final java.util.Date date = new java.util.Date();\n"
            + "  public java.util.Date getDate() { return date; }\n"
            + "  void bad() { this.getDate().setTime(0L); }\n"
            + "}";
    List<Finding> f = run(new MutableStaticFieldCheck(), src);
    assertThat(f).as("CWE-607: a change through the getter fires").isNotEmpty();
    assertThat(f.get(0).line()).as("the finding is at the change through the getter").isEqualTo(4);
  }

  // ---- CWE-765 / CWE-832 / CWE-667: lock pairing ----

  @Test
  void lockPairingFiresOnMoreUnlocksThanLocks() {
    String src =
        "import java.util.concurrent.locks.*;\n"
            + "class Foo {\n"
            + "  static private final ReentrantLock L = new ReentrantLock();\n"
            + "  void bad() {\n"
            + "    L.lock();\n"
            + "    try { work(); }\n"
            + "    finally { L.unlock(); L.unlock(); }\n"
            + "  }\n"
            + "  void work() { }\n"
            + "}";
    assertThat(run(new LockPairingCheck(), src)).as("CWE-765: unlocking twice fires").isNotEmpty();
  }

  @Test
  void lockPairingFiresOnUnlockWithoutLock() {
    String src =
        "import java.util.concurrent.locks.*;\n"
            + "class Foo {\n"
            + "  static private final ReentrantLock L = new ReentrantLock();\n"
            + "  void bad() {\n"
            + "    try { work(); }\n"
            + "    finally { L.unlock(); }\n"
            + "  }\n"
            + "  void work() { }\n"
            + "}";
    assertThat(run(new LockPairingCheck(), src))
        .as("CWE-832: unlocking a lock that was never taken fires")
        .isNotEmpty();
  }

  @Test
  void lockPairingFiresOnALockThatIsNeverReleased() {
    String src =
        "import java.util.concurrent.locks.*;\n"
            + "class Foo {\n"
            + "  static private final ReentrantLock L = new ReentrantLock();\n"
            + "  void bad() { L.lock(); work(); }\n"
            + "  void work() { }\n"
            + "}";
    assertThat(run(new LockPairingCheck(), src))
        .as("CWE-667: a lock that is never released fires")
        .isNotEmpty();
  }

  @Test
  void lockPairingIsSilentWhenTheLockIsBalanced() {
    String src =
        "import java.util.concurrent.locks.*;\n"
            + "class Foo {\n"
            + "  static private final ReentrantLock L = new ReentrantLock();\n"
            + "  void good() {\n"
            + "    L.lock();\n"
            + "    try { work(); }\n"
            + "    finally { L.unlock(); }\n"
            + "  }\n"
            + "  void work() { }\n"
            + "}";
    assertThat(run(new LockPairingCheck(), src))
        .as("CWE-765: a balanced lock does not fire")
        .isEmpty();
  }

  // ---- CWE-321: a hard-coded cryptographic key ----

  @Test
  void hardCodedCryptoKeyFiresOnALiteralKey() {
    String src =
        "import javax.crypto.spec.*;\n"
            + "class Foo {\n"
            + "  void bad() throws Exception {\n"
            + "    SecretKeySpec spec = new SecretKeySpec(\"Super secret"
            + " Squirrel\".getBytes(\"UTF-8\"), \"AES\");\n"
            + "  }\n"
            + "}";
    assertThat(run(new HardCodedCryptoKeyCheck(), src))
        .as("CWE-321: a literal used as a key fires")
        .isNotEmpty();
  }

  @Test
  void hardCodedCryptoKeyFiresOnALiteralHeldInAVariable() {
    String src =
        "import javax.crypto.spec.*;\n"
            + "class Foo {\n"
            + "  void bad() throws Exception {\n"
            + "    String secret = \"Super secret Squirrel\";\n"
            + "    SecretKeySpec spec = new SecretKeySpec(secret.getBytes(\"UTF-8\"), \"AES\");\n"
            + "  }\n"
            + "}";
    assertThat(run(new HardCodedCryptoKeyCheck(), src))
        .as("CWE-321: a literal assigned to a variable and used as a key fires")
        .isNotEmpty();
  }

  @Test
  void hardCodedCryptoKeyIsSilentWhenTheKeyComesFromOutside() {
    String src =
        "import javax.crypto.spec.*;\n"
            + "class Foo {\n"
            + "  void good(String data) throws Exception {\n"
            + "    SecretKeySpec spec = new SecretKeySpec(data.getBytes(\"UTF-8\"), \"AES\");\n"
            + "  }\n"
            + "}";
    assertThat(run(new HardCodedCryptoKeyCheck(), src))
        .as("CWE-321: a key read from outside the source does not fire")
        .isEmpty();
  }

  @Test
  void hardCodedCryptoKeyFiresOnASeededRandom() {
    String src =
        "import java.security.*;\n"
            + "class Foo {\n"
            + "  void bad() throws Exception {\n"
            + "    SecureRandom random = SecureRandom.getInstance(\"SHA1PRNG\");\n"
            + "    random.setSeed(12345L);\n"
            + "  }\n"
            + "}";
    assertThat(run(new HardCodedCryptoKeyCheck(), src))
        .as("CWE-321: a seeded random is not random")
        .isNotEmpty();
  }

  // ---- CWE-315: a cookie that stores a value in plaintext ----

  @Test
  void plaintextCookieFiresOnAnUnhashedValue() {
    String src =
        "import javax.servlet.http.*;\n"
            + "class Foo {\n"
            + "  void bad(String data, HttpServletResponse response) {\n"
            + "    response.addCookie(new Cookie(\"auth\", data));\n"
            + "  }\n"
            + "}";
    assertThat(run(new PlaintextCookieCheck(), src))
        .as("CWE-315: a cookie that stores a plain value fires")
        .isNotEmpty();
  }

  @Test
  void plaintextCookieIsSilentWhenTheValueIsHashed() {
    String src =
        "import javax.servlet.http.*;\n"
            + "import java.security.MessageDigest;\n"
            + "class Foo {\n"
            + "  void good(String data, HttpServletResponse response) throws Exception {\n"
            + "    String salt = \"ThisIsMySalt\";\n"
            + "    MessageDigest digest = MessageDigest.getInstance(\"SHA-512\");\n"
            + "    digest.reset();\n"
            + "    byte[] hashed = digest.digest((salt + data).getBytes(\"UTF-8\"));\n"
            + "    data = IO.toHex(hashed);\n"
            + "    response.addCookie(new Cookie(\"auth\", data));\n"
            + "  }\n"
            + "}";
    assertThat(run(new PlaintextCookieCheck(), src))
        .as("CWE-315: a cookie that stores a hash does not fire")
        .isEmpty();
  }

  // ---- CWE-571: a comparison between two different types is always false ----

  @Test
  void alwaysTrueFiresOnAClassComparisonBetweenDifferentTypes() {
    String src =
        "import java.util.Random;\n"
            + "import java.security.SecureRandom;\n"
            + "class Foo {\n"
            + "  void bad() {\n"
            + "    Random random = new Random();\n"
            + "    SecureRandom secureRandom = new SecureRandom();\n"
            + "    if (!random.getClass().equals(secureRandom.getClass())) { work(); }\n"
            + "  }\n"
            + "  void work() {}\n"
            + "}";
    assertThat(run(new AlwaysTrueCheck(), src))
        .as("CWE-571: comparing the classes of two different types is always false")
        .isNotEmpty();
  }

  @Test
  void alwaysTrueIsSilentWhenTheTwoTypesAreTheSame() {
    String src =
        "import java.util.Random;\n"
            + "class Foo {\n"
            + "  void good(Random a, Random b) {\n"
            + "    if (!a.getClass().equals(b.getClass())) { work(); }\n"
            + "  }\n"
            + "  void work() {}\n"
            + "}";
    assertThat(run(new AlwaysTrueCheck(), src))
        .as("CWE-571: two variables of the same type may have the same class")
        .isEmpty();
  }

  @Test
  void alwaysTrueIsSilentWhenTheTypeIsNotKnown() {
    String src =
        "class Foo {\n"
            + "  void good(Object a, Object b) {\n"
            + "    if (!a.getClass().equals(b.getClass())) { work(); }\n"
            + "  }\n"
            + "  void work() {}\n"
            + "}";
    assertThat(run(new AlwaysTrueCheck(), src))
        .as("CWE-571: an unknown type is not evidence of a different class")
        .isEmpty();
  }
}
