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
package io.github.maijunsec.plumb.dfa.checkers.controlflow;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.maijunsec.plumb.dfa.config.ConfigLoader;
import io.github.maijunsec.plumb.dfa.config.EngineConfig;
import io.github.maijunsec.plumb.dfa.engine.DfaEngine;
import io.github.maijunsec.plumb.dfa.engine.FindingReporter;
import io.github.maijunsec.plumb.parser.JavaSourceParser;
import io.github.maijunsec.plumb.parser.ParsedSource;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.tac.ir.TacProgram;
import io.github.maijunsec.plumb.tac.translate.TacTranslator;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * A payload the program carries in an encoded form, decoded and then run as a command, is embedded
 * malicious code (CWE-506) -- and it is NOT command injection, because nothing outside the program
 * chose it.
 *
 * <h2>What is asserted</h2>
 *
 * <ul>
 *   <li>a base64 payload decoded and executed is reported;
 *   <li>an AES payload decoded through a hex-decoding loop and executed is reported;
 *   <li>a plaintext command is not: nothing was hidden;
 *   <li>a decoded value that is only logged is not: nothing was run;
 *   <li>a decoder whose input is a PARAMETER is not: that is the injection rule's case, and
 *       reporting it here would classify an attacker's command as the program's own;
 *   <li>a decoded payload written to a stream is not: writing a command is not running one;
 *   <li>a payload decoded in one function and executed in another is not -- the facts are per
 *       function, and that limit is deliberate.
 * </ul>
 */
class EmbeddedPayloadExecTest {

  @TempDir Path tmp;

  @Test
  void aBase64PayloadThatIsExecutedIsReported() throws Exception {
    List<Finding> found =
        scan(
            """
            class Probe {
              void go() throws Exception {
                String encodedPayload = "Y2FsYy5leGU=";
                Runtime.getRuntime()
                    .exec(new String(org.apache.commons.codec.binary.Base64.decodeBase64(encodedPayload), "UTF-8"));
              }
            }
            """);

    assertThat(found).as("a payload the program itself carries, decoded and executed").hasSize(1);
    assertThat(found.get(0).cwe()).isEqualTo("CWE-506");
  }

  @Test
  void anAesPayloadThatIsExecutedIsReported() throws Exception {
    List<Finding> found =
        scan(
            """
            class Probe {
              void go() throws Exception {
                String payload = "0297b5eb43e3b81f9c737b353c3ade45";
                javax.crypto.Cipher aesCipher = javax.crypto.Cipher.getInstance("AES");
                javax.crypto.spec.SecretKeySpec key =
                    new javax.crypto.spec.SecretKeySpec("ABCDEFGHABCDEFGH".getBytes("UTF-8"), "AES");
                aesCipher.init(javax.crypto.Cipher.DECRYPT_MODE, key);
                int payloadLength = payload.length();
                byte[] data = new byte[payloadLength / 2];
                for (int i = 0; i < payloadLength; i += 2) {
                  data[i / 2] =
                      (byte)
                          ((Character.digit(payload.charAt(i), 16) << 4)
                              + Character.digit(payload.charAt(i + 1), 16));
                }
                String decryptedPayload = new String(aesCipher.doFinal(data), "UTF-8");
                Runtime.getRuntime().exec(decryptedPayload);
              }
            }
            """);

    assertThat(found)
        .as("the hex-decoding loop still leaves the payload provably the program's own")
        .hasSize(1);
  }

  @Test
  void aPlaintextCommandIsNotReported() throws Exception {
    List<Finding> found =
        scan(
            """
            class Probe {
              void go() throws Exception {
                String decodedPayload = "calc.exe";
                Runtime.getRuntime().exec(decodedPayload);
              }
            }
            """);

    assertThat(found).as("nothing was hidden, so nothing is embedded").isEmpty();
  }

  @Test
  void aDecodedValueThatIsOnlyLoggedIsNotReported() throws Exception {
    List<Finding> found =
        scan(
            """
            class Probe {
              void go() throws Exception {
                String encodedPayload = "Y2FsYy5leGU=";
                String decoded =
                    new String(org.apache.commons.codec.binary.Base64.decodeBase64(encodedPayload), "UTF-8");
                System.out.println(decoded);
              }
            }
            """);

    assertThat(found).as("the payload was decoded but never run").isEmpty();
  }

  @Test
  void aDecoderWhoseInputIsAParameterIsNotReported() throws Exception {
    List<Finding> found =
        scan(
            """
            class Probe {
              void go(String supplied) throws Exception {
                Runtime.getRuntime()
                    .exec(new String(org.apache.commons.codec.binary.Base64.decodeBase64(supplied), "UTF-8"));
              }
            }
            """);

    assertThat(found)
        .as("the payload came from outside the program: that is the injection rule's case")
        .isEmpty();
  }

  @Test
  void aDecodedPayloadWrittenToAStreamIsNotReported() throws Exception {
    List<Finding> found =
        scan(
            """
            class Probe {
              void go() throws Exception {
                String encodedPayload = "Y2FsYy5leGU=";
                byte[] decoded = org.apache.commons.codec.binary.Base64.decodeBase64(encodedPayload);
                java.io.OutputStream out = new java.io.FileOutputStream("out.bin");
                out.write(decoded);
              }
            }
            """);

    assertThat(found).as("writing a command is not running one").isEmpty();
  }

  @Test
  void aPayloadDecodedInAnotherFunctionIsNotReported() throws Exception {
    List<Finding> found =
        scan(
            """
            class Probe {
              void go() throws Exception {
                String encodedPayload = "Y2FsYy5leGU=";
                byte[] decoded = org.apache.commons.codec.binary.Base64.decodeBase64(encodedPayload);
                run(new String(decoded, "UTF-8"));
              }

              void run(String command) throws Exception {
                Runtime.getRuntime().exec(command);
              }
            }
            """);

    assertThat(found)
        .as("the facts are per function; a cross-function version needs the summary machinery")
        .isEmpty();
  }

  private List<Finding> scan(String source) throws Exception {
    Path file = tmp.resolve("Probe.java");
    Files.writeString(file, source);
    ParsedSource parsed = new JavaSourceParser().parse(file);
    TacProgram program = new TacTranslator(parsed).translate();
    EngineConfig config = ConfigLoader.loadFromClasspath();
    FindingReporter reporter =
        new DfaEngine(config, List.of(new EmbeddedPayloadExecChecker()), "global", null)
            .runWithGlobalStore(List.of(program), 0);
    List<Finding> out = new ArrayList<>();
    for (Finding f : reporter.all()) {
      if (f.ruleId() != null && f.ruleId().startsWith("dfa-controlflow-embedded-payload-exec")) {
        out.add(f);
      }
    }
    return out;
  }
}
