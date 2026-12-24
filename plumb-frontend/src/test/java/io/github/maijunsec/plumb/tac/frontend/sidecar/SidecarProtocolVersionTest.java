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
package io.github.maijunsec.plumb.tac.frontend.sidecar;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.maijunsec.plumb.tac.frontend.json.Json;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The wire's IR version and the on-disk IR format's version are two different numbers.
 *
 * <h2>Why this is worth pinning</h2>
 *
 * <p>The two version axes answer two different questions:
 *
 * <ul>
 *   <li>the <b>wire</b> version asks "what shape of TAC does a sidecar emit?", and every shipped
 *       sidecar has to be rebuilt when it moves;
 *   <li>the <b>disk</b> version asks "what shape of bytes does the on-disk IR cache hold?", and
 *       nothing outside this build has to care.
 * </ul>
 *
 * <p>The two used to be one number. That was harmless until the disk version had to move: a program
 * that keys its functions by the declaring class AND the signature changed the container, so the
 * disk version went to 2 -- and with it the wire version. Every sidecar, which had emitted the very
 * same TAC as before, was refused at the handshake, and a whole scan degraded into "no file could
 * be parsed" with no finding at all.
 *
 * <h2>What the cases claim</h2>
 *
 * <ul>
 *   <li>the wire version this build speaks is the one every shipped sidecar speaks, read out of the
 *       sidecar sources themselves rather than asserted here;
 *   <li>a response stamped with that version is accepted;
 *   <li>a response stamped with another one is refused;
 *   <li>the handshake is not driven by the disk format's version.
 * </ul>
 */
@DisplayName("The wire's IR version is its own number, not the disk format's")
class SidecarProtocolVersionTest {

  /** Where each shipped sidecar keeps its version, and how the constant is spelled there. */
  private record Sidecar(String label, String relativePath, Pattern pattern) {}

  private static final List<Sidecar> SIDECARS =
      List.of(
          new Sidecar(
              "python",
              "plumb-frontend/python-sidecar/src/plumb_wire.py",
              Pattern.compile("^IR_VERSION\\s*=\\s*(\\d+)", Pattern.MULTILINE)),
          new Sidecar(
              "php",
              "plumb-frontend/php-sidecar/src/protocol.mjs",
              Pattern.compile("export const IR_VERSION\\s*=\\s*(\\d+)")),
          new Sidecar(
              "typescript",
              "plumb-frontend/ts-sidecar/src/protocol.mjs",
              Pattern.compile("export const IR_VERSION\\s*=\\s*(\\d+)")),
          new Sidecar(
              "arkts",
              "plumb-frontend/arkts-sidecar/src/protocol.mjs",
              Pattern.compile("export const IR_VERSION\\s*=\\s*(\\d+)")),
          new Sidecar(
              "go",
              "plumb-frontend/go-sidecar/protocol.go",
              Pattern.compile("IRVersionValue\\s*=\\s*(\\d+)")),
          new Sidecar(
              "csharp",
              "plumb-frontend/csharp-sidecar/Protocol.cs",
              Pattern.compile("public const int IR\\s*=\\s*(\\d+)")));

  @Test
  @DisplayName("the wire version this build speaks is the one every shipped sidecar speaks")
  void theWireVersionIsTheOneEveryShippedSidecarSpeaks() throws IOException {
    Path root = repositoryRoot();
    for (Sidecar sidecar : SIDECARS) {
      Path file = root.resolve(sidecar.relativePath().replace('/', java.io.File.separatorChar));
      assertThat(file).as("the %s sidecar source", sidecar.label()).exists();
      String text = Files.readString(file, StandardCharsets.UTF_8);
      Matcher matcher = sidecar.pattern().matcher(text);
      assertThat(matcher.find())
          .as("the IR version constant in %s", sidecar.relativePath())
          .isTrue();
      assertThat(Integer.parseInt(matcher.group(1)))
          .as("the IR version the %s sidecar speaks", sidecar.label())
          .isEqualTo(SidecarProtocol.IR_VERSION);
    }
  }

  @Test
  @DisplayName("a response stamped with the wire version is accepted")
  void aResponseStampedWithTheWireVersionIsAccepted() {
    Json.JsonObject response =
        Json.parseObject(
            "{\"protocolVersion\":"
                + SidecarProtocol.VERSION
                + ",\"irVersion\":"
                + SidecarProtocol.IR_VERSION
                + "}");
    assertThat(SidecarProtocol.incompatibility(response)).isNull();
  }

  @Test
  @DisplayName("a response stamped with another wire version is refused")
  void aResponseStampedWithAnotherWireVersionIsRefused() {
    Json.JsonObject response =
        Json.parseObject(
            "{\"protocolVersion\":"
                + SidecarProtocol.VERSION
                + ",\"irVersion\":"
                + (SidecarProtocol.IR_VERSION + 1)
                + "}");
    assertThat(SidecarProtocol.incompatibility(response)).contains("IR version");
  }

  @Test
  @DisplayName("the handshake is not driven by the disk format's version")
  void theHandshakeIsNotDrivenByTheDiskFormatVersion() {
    // The two axes answer different questions, so they must not be one number. A disk-format
    // bump that moved the wire version would refuse every sidecar, and the scan would report
    // "no file could be parsed" instead of the findings it should.
    //
    // If the wire version ever reaches the disk version on its own -- a real TAC schema change
    // that moves both -- this case goes red on purpose: the two then have to be reasoned about
    // rather than nudged.
    assertThat(SidecarProtocol.IR_VERSION)
        .as("the wire's IR version and the disk format's version are separate axes")
        .isNotEqualTo(io.github.maijunsec.plumb.tac.io.IrSerializer.VERSION);
  }

  /**
   * The repository root: the directory that holds the front-end module and the TAC module.
   *
   * <p>Found by walking up from the working directory rather than assumed, so the test works the
   * same whether Maven runs from the repository root or from the module.
   */
  private static Path repositoryRoot() {
    Path candidate = Path.of("").toAbsolutePath();
    while (candidate != null) {
      if (Files.isDirectory(candidate.resolve("plumb-frontend"))
          && Files.isDirectory(candidate.resolve("plumb-tac"))) {
        return candidate;
      }
      candidate = candidate.getParent();
    }
    throw new IllegalStateException(
        "the repository root (the directory holding plumb-frontend and plumb-tac) was not found"
            + " from "
            + Path.of("").toAbsolutePath().toString().toLowerCase(Locale.ROOT));
  }
}
