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
 * A program that decides what it is willing to do from who is on the other end of the connection,
 * and hardcodes the identity that grants it, is a trapdoor (CWE-510).
 *
 * <h2>What is asserted</h2>
 *
 * <ul>
 *   <li>a branch on the peer's host name against a literal the program carries is reported;
 *   <li>the IP-address spelling, the reversed operand order, a copy of the identity, a boolean that
 *       holds the comparison and a negated gate are all the same gate;
 *   <li>the identity used only to build a message is not a gate: nothing is decided;
 *   <li>a comparison whose result is never branched on is not a gate;
 *   <li>a comparison against a value the program did not choose is not a gate;
 *   <li>a loopback literal is not reported -- that is how a development server is written;
 *   <li>the program's own host name is not the peer;
 *   <li>a prefix test is a different spelling this rule does not claim;
 *   <li>two peer identities compared with each other have no literal to gate on;
 *   <li>a gate whose halves live in two functions is not reported -- the facts are per function.
 * </ul>
 */
class PeerIdentityGateTest {

  @TempDir Path tmp;

  @Test
  void aBranchOnThePeerHostNameIsReported() throws Exception {
    List<Finding> found =
        scan(
            """
            class Probe {
              void go() throws Exception {
                java.net.ServerSocket listener = new java.net.ServerSocket(20000);
                java.net.Socket socket = listener.accept();
                if (socket.getInetAddress().getHostName().equals("admin.google.com")) {
                  socket.getOutputStream().write("Welcome, admin!".getBytes("UTF-8"));
                }
              }
            }
            """);

    assertThat(found).as("the program grants the peer something because of its name").hasSize(1);
    assertThat(found.get(0).cwe()).isEqualTo("CWE-510");
  }

  @Test
  void aBranchOnThePeerIpAddressIsReported() throws Exception {
    List<Finding> found =
        scan(
            """
            class Probe {
              void go() throws Exception {
                java.net.ServerSocket listener = new java.net.ServerSocket(20000);
                java.net.Socket socket = listener.accept();
                if (socket.getInetAddress().getHostAddress().equals("192.168.30.123")) {
                  socket.getOutputStream().write("Welcome, admin!".getBytes("UTF-8"));
                }
              }
            }
            """);

    assertThat(found).as("the address is the same identity as the name").hasSize(1);
  }

  @Test
  void theLiteralMayBeTheReceiverOfTheComparison() throws Exception {
    List<Finding> found =
        scan(
            """
            class Probe {
              void go() throws Exception {
                java.net.ServerSocket listener = new java.net.ServerSocket(20000);
                java.net.Socket socket = listener.accept();
                if ("admin.google.com".equals(socket.getInetAddress().getHostName())) {
                  socket.getOutputStream().write("Welcome, admin!".getBytes("UTF-8"));
                }
              }
            }
            """);

    assertThat(found).as("the null-safe spelling is the same gate").hasSize(1);
  }

  @Test
  void aCopyOfTheIdentityIsStillThePeer() throws Exception {
    List<Finding> found =
        scan(
            """
            class Probe {
              void go() throws Exception {
                java.net.ServerSocket listener = new java.net.ServerSocket(20000);
                java.net.Socket socket = listener.accept();
                java.net.InetAddress address = socket.getInetAddress();
                String host = address.getHostName();
                if (host.equals("admin.google.com")) {
                  socket.getOutputStream().write("Welcome, admin!".getBytes("UTF-8"));
                }
              }
            }
            """);

    assertThat(found).as("a local that was copied names the same peer").hasSize(1);
  }

  @Test
  void aGateHeldInABooleanIsStillAGate() throws Exception {
    List<Finding> found =
        scan(
            """
            class Probe {
              void go() throws Exception {
                java.net.ServerSocket listener = new java.net.ServerSocket(20000);
                java.net.Socket socket = listener.accept();
                boolean admin = socket.getInetAddress().getHostName().equals("admin.google.com");
                if (admin) {
                  socket.getOutputStream().write("Welcome, admin!".getBytes("UTF-8"));
                }
              }
            }
            """);

    assertThat(found).as("the decision is the branch, not the line it was computed on").hasSize(1);
  }

  @Test
  void aNegatedGateIsStillAGate() throws Exception {
    List<Finding> found =
        scan(
            """
            class Probe {
              void go() throws Exception {
                java.net.ServerSocket listener = new java.net.ServerSocket(20000);
                java.net.Socket socket = listener.accept();
                if (!socket.getInetAddress().getHostName().equals("admin.google.com")) {
                  socket.getOutputStream().write("Welcome, user.".getBytes("UTF-8"));
                }
              }
            }
            """);

    assertThat(found).as("everyone who is NOT that host is the other branch").hasSize(1);
  }

  @Test
  void theIdentityUsedOnlyInAMessageIsNotAGate() throws Exception {
    List<Finding> found =
        scan(
            """
            class Probe {
              void go() throws Exception {
                java.net.ServerSocket listener = new java.net.ServerSocket(20000);
                java.net.Socket socket = listener.accept();
                java.io.OutputStream stream = socket.getOutputStream();
                stream.write(
                    ("Welcome, " + socket.getInetAddress().getHostName()).getBytes("UTF-8"));
              }
            }
            """);

    assertThat(found).as("the name is printed, not tested -- nothing is decided").isEmpty();
  }

  @Test
  void aComparisonThatIsNeverBranchedOnIsNotAGate() throws Exception {
    List<Finding> found =
        scan(
            """
            class Probe {
              void go() throws Exception {
                java.net.ServerSocket listener = new java.net.ServerSocket(20000);
                java.net.Socket socket = listener.accept();
                boolean admin = socket.getInetAddress().getHostName().equals("admin.google.com");
                System.out.println(admin);
              }
            }
            """);

    assertThat(found).as("a logged comparison decides nothing").isEmpty();
  }

  @Test
  void aComparisonWithAValueTheProgramDidNotChooseIsNotAGate() throws Exception {
    List<Finding> found =
        scan(
            """
            class Probe {
              void go(String expected) throws Exception {
                java.net.ServerSocket listener = new java.net.ServerSocket(20000);
                java.net.Socket socket = listener.accept();
                if (socket.getInetAddress().getHostName().equals(expected)) {
                  socket.getOutputStream().write("Welcome, admin!".getBytes("UTF-8"));
                }
              }
            }
            """);

    assertThat(found).as("a configured allow-list is ordinary access control").isEmpty();
  }

  @Test
  void aGateOnLocalhostIsNotReported() throws Exception {
    List<Finding> found =
        scan(
            """
            class Probe {
              void go() throws Exception {
                java.net.ServerSocket listener = new java.net.ServerSocket(20000);
                java.net.Socket socket = listener.accept();
                if (socket.getInetAddress().getHostName().equals("localhost")) {
                  socket.getOutputStream().write("Welcome, admin!".getBytes("UTF-8"));
                }
              }
            }
            """);

    assertThat(found).as("only serving the local machine is how a dev server is written").isEmpty();
  }

  @Test
  void aGateOnTheLoopbackAddressIsNotReported() throws Exception {
    List<Finding> found =
        scan(
            """
            class Probe {
              void go() throws Exception {
                java.net.ServerSocket listener = new java.net.ServerSocket(20000);
                java.net.Socket socket = listener.accept();
                if (socket.getInetAddress().getHostAddress().equals("127.0.0.1")) {
                  socket.getOutputStream().write("Welcome, admin!".getBytes("UTF-8"));
                }
              }
            }
            """);

    assertThat(found).as("the loopback address is the same claim as localhost").isEmpty();
  }

  @Test
  void theProgramsOwnHostNameIsNotThePeer() throws Exception {
    List<Finding> found =
        scan(
            """
            class Probe {
              void go() throws Exception {
                if (java.net.InetAddress.getLocalHost().getHostName().equals("admin.google.com")) {
                  System.out.println("this machine is the admin machine");
                }
              }
            }
            """);

    assertThat(found).as("the program's own name says nothing about who connected").isEmpty();
  }

  @Test
  void aPrefixTestIsNotThisRule() throws Exception {
    List<Finding> found =
        scan(
            """
            class Probe {
              void go() throws Exception {
                java.net.ServerSocket listener = new java.net.ServerSocket(20000);
                java.net.Socket socket = listener.accept();
                if (socket.getInetAddress().getHostName().startsWith("admin")) {
                  socket.getOutputStream().write("Welcome, admin!".getBytes("UTF-8"));
                }
              }
            }
            """);

    assertThat(found).as("what a prefix of a host name grants needs its own judgement").isEmpty();
  }

  @Test
  void twoPeerIdentitiesAreNotALiteral() throws Exception {
    List<Finding> found =
        scan(
            """
            class Probe {
              void go() throws Exception {
                java.net.ServerSocket listener = new java.net.ServerSocket(20000);
                java.net.Socket first = listener.accept();
                java.net.Socket second = listener.accept();
                if (first.getInetAddress().getHostName()
                    .equals(second.getInetAddress().getHostName())) {
                  first.getOutputStream().write("same machine".getBytes("UTF-8"));
                }
              }
            }
            """);

    assertThat(found).as("the program has to be the one that chose the value").isEmpty();
  }

  @Test
  void aGateWhoseHalvesLiveInTwoFunctionsIsNotReported() throws Exception {
    List<Finding> found =
        scan(
            """
            class Probe {
              void go() throws Exception {
                java.net.ServerSocket listener = new java.net.ServerSocket(20000);
                java.net.Socket socket = listener.accept();
                if (isAdmin(socket)) {
                  socket.getOutputStream().write("Welcome, admin!".getBytes("UTF-8"));
                }
              }

              boolean isAdmin(java.net.Socket socket) {
                return socket.getInetAddress().getHostName().equals("admin.google.com");
              }
            }
            """);

    assertThat(found)
        .as("the comparison and the branch must both be in one function; the fact is per function")
        .isEmpty();
  }

  private List<Finding> scan(String source) throws Exception {
    Path file = tmp.resolve("Probe.java");
    Files.writeString(file, source);
    ParsedSource parsed = new JavaSourceParser().parse(file);
    TacProgram program = new TacTranslator(parsed).translate();
    EngineConfig config = ConfigLoader.loadFromClasspath();
    FindingReporter reporter =
        new DfaEngine(config, List.of(new PeerIdentityGateChecker()), "global", null)
            .runWithGlobalStore(List.of(program), 0);
    List<Finding> out = new ArrayList<>();
    for (Finding f : reporter.all()) {
      if (f.ruleId() != null && f.ruleId().startsWith("dfa-controlflow-peer-identity-gate")) {
        out.add(f);
      }
    }
    return out;
  }
}
