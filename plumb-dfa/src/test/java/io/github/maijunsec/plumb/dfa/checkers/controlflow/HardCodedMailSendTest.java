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
 * A program that sends mail to an address it carries itself is a capability nobody configured
 * (CWE-506) -- and it is NOT an injection, because nobody outside the program chose the address.
 *
 * <h2>What is asserted</h2>
 *
 * <ul>
 *   <li>a message with a literal sender and a literal recipient, sent through {@code Transport}, is
 *       reported;
 *   <li>the same shape where the address came from a variable that holds a literal is reported: the
 *       destination is still the program's own;
 *   <li>the addresses set through a copy of the message variable are still seen: the copy names the
 *       same message;
 *   <li>an address built from a parameter is not: that destination was configured, and reporting it
 *       would fire on every mail feature;
 *   <li>an address that came out of {@code InternetAddress.parse} is not: the walk cannot read it
 *       back;
 *   <li>a message with no recipient is not: it is not going anywhere;
 *   <li>a message handed to another function instead of being sent is not: nothing was sent here.
 * </ul>
 */
class HardCodedMailSendTest {

  @TempDir Path tmp;

  @Test
  void aMessageWithLiteralAddressesThatIsSentIsReported() throws Exception {
    List<Finding> found =
        scan(
            """
            class Probe {
              void go() throws Exception {
                javax.mail.Session session = javax.mail.Session.getDefaultInstance(new java.util.Properties(), null);
                javax.mail.Message message = new javax.mail.internet.MimeMessage(session);
                message.setFrom(new javax.mail.internet.InternetAddress("sender@example.com"));
                message.addRecipient(
                    javax.mail.Message.RecipientType.TO,
                    new javax.mail.internet.InternetAddress("recipient@example.com"));
                javax.mail.Transport.send(message);
              }
            }
            """);

    assertThat(found).as("the program mails a destination it carries itself").hasSize(1);
    assertThat(found.get(0).cwe()).isEqualTo("CWE-506");
  }

  @Test
  void anAddressHeldInALiteralVariableIsStillTheProgramsOwn() throws Exception {
    List<Finding> found =
        scan(
            """
            class Probe {
              void go() throws Exception {
                String to = "recipient@example.com";
                javax.mail.Message message = new javax.mail.internet.MimeMessage(null);
                message.setFrom(new javax.mail.internet.InternetAddress("sender@example.com"));
                message.addRecipient(
                    javax.mail.Message.RecipientType.TO, new javax.mail.internet.InternetAddress(to));
                javax.mail.Transport.send(message);
              }
            }
            """);

    assertThat(found).as("a literal behind a variable is still a literal").hasSize(1);
  }

  @Test
  void addressesSetThroughACopyOfTheMessageAreSeen() throws Exception {
    List<Finding> found =
        scan(
            """
            class Probe {
              void go() throws Exception {
                javax.mail.Message message = new javax.mail.internet.MimeMessage(null);
                message.setFrom(new javax.mail.internet.InternetAddress("sender@example.com"));
                javax.mail.Message copy = message;
                copy.addRecipient(
                    javax.mail.Message.RecipientType.TO,
                    new javax.mail.internet.InternetAddress("recipient@example.com"));
                javax.mail.Transport.send(copy);
              }
            }
            """);

    assertThat(found).as("the copy names the same message object").hasSize(1);
  }

  @Test
  void anAddressBuiltFromAParameterIsNotReported() throws Exception {
    List<Finding> found =
        scan(
            """
            class Probe {
              void go(String to) throws Exception {
                javax.mail.Message message = new javax.mail.internet.MimeMessage(null);
                message.setFrom(new javax.mail.internet.InternetAddress("sender@example.com"));
                message.addRecipient(
                    javax.mail.Message.RecipientType.TO, new javax.mail.internet.InternetAddress(to));
                javax.mail.Transport.send(message);
              }
            }
            """);

    assertThat(found).as("that destination was configured, not hardcoded").isEmpty();
  }

  @Test
  void anAddressThatCameOutOfParseIsNotReported() throws Exception {
    List<Finding> found =
        scan(
            """
            class Probe {
              void go() throws Exception {
                javax.mail.Message message = new javax.mail.internet.MimeMessage(null);
                message.setFrom(new javax.mail.internet.InternetAddress("sender@example.com"));
                message.setRecipients(
                    javax.mail.Message.RecipientType.TO,
                    javax.mail.internet.InternetAddress.parse("recipient@example.com"));
                javax.mail.Transport.send(message);
              }
            }
            """);

    assertThat(found).as("the walk cannot read an address back out of parse()").isEmpty();
  }

  @Test
  void aMessageWithNoRecipientIsNotReported() throws Exception {
    List<Finding> found =
        scan(
            """
            class Probe {
              void go() throws Exception {
                javax.mail.Message message = new javax.mail.internet.MimeMessage(null);
                message.setFrom(new javax.mail.internet.InternetAddress("sender@example.com"));
                javax.mail.Transport.send(message);
              }
            }
            """);

    assertThat(found).as("a message with only a sender is not going anywhere").isEmpty();
  }

  @Test
  void aMessageHandedToAnotherFunctionIsNotReported() throws Exception {
    List<Finding> found =
        scan(
            """
            class Probe {
              void go() throws Exception {
                javax.mail.Message message = new javax.mail.internet.MimeMessage(null);
                message.setFrom(new javax.mail.internet.InternetAddress("sender@example.com"));
                message.addRecipient(
                    javax.mail.Message.RecipientType.TO,
                    new javax.mail.internet.InternetAddress("recipient@example.com"));
                deliver(message);
              }

              void deliver(javax.mail.Message message) throws Exception {
                javax.mail.Transport.send(message);
              }
            }
            """);

    assertThat(found)
        .as("the state is per function; a cross-function version needs a summary")
        .isEmpty();
  }

  private List<Finding> scan(String source) throws Exception {
    Path file = tmp.resolve("Probe.java");
    Files.writeString(file, source);
    ParsedSource parsed = new JavaSourceParser().parse(file);
    TacProgram program = new TacTranslator(parsed).translate();
    EngineConfig config = ConfigLoader.loadFromClasspath();
    FindingReporter reporter =
        new DfaEngine(config, List.of(new HardCodedMailSendChecker()), "global", null)
            .runWithGlobalStore(List.of(program), 0);
    List<Finding> out = new ArrayList<>();
    for (Finding f : reporter.all()) {
      if (f.ruleId() != null && f.ruleId().startsWith("dfa-controlflow-hardcoded-mail-send")) {
        out.add(f);
      }
    }
    return out;
  }
}
