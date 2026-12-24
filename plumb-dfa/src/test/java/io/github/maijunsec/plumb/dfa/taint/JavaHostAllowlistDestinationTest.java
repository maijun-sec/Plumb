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
package io.github.maijunsec.plumb.dfa.taint;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.maijunsec.plumb.dfa.checkers.taint.OpenRedirectChecker;
import io.github.maijunsec.plumb.dfa.checkers.taint.SsrfChecker;
import io.github.maijunsec.plumb.dfa.config.ConfigLoader;
import io.github.maijunsec.plumb.dfa.config.EngineConfig;
import io.github.maijunsec.plumb.dfa.engine.DfaEngine;
import io.github.maijunsec.plumb.dfa.engine.FindingReporter;
import io.github.maijunsec.plumb.dfa.fact.BuiltinFactKinds;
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
 * A Java server that reaches out to a URL the caller chose is an SSRF -- unless the program checked
 * the URL's HOST against an allow-list first.
 *
 * <p><b>Why this needed three separate models.</b> The chain a real program writes is:
 *
 * <pre>
 *   String url = ...;                                   // the caller chose it
 *   URI parsed = URI.create(url);                       // the URL becomes an object
 *   String host = parsed.getHost();                     // the host is read out of it
 *   if (!host.matches("^(api\\.svc\\.local)$")) return; // the host is checked
 *   new Socket(host, 80);                              // and the request goes out
 * </pre>
 *
 * <p>Before this model the chain broke at three places, and each break was silent:
 *
 * <ul>
 *   <li>the URL became a clean OBJECT, because no rule said that a URL parsed from an untrusted
 *       string is still that string's taint;
 *   <li>the host was a clean STRING, because no rule said that the host read out of an untrusted
 *       URL is still that URL's taint;
 *   <li>the guard was not a guard at all, because the engine read PHP's and Python's matchers and
 *       not Java's own {@code String.matches}.
 * </ul>
 *
 * <p>And even with all three fixed, the check is about a DIFFERENT variable from the one the sink
 * receives: the program validates {@code host}, and the sink may consume {@code url} or a second
 * copy of the host. The two are the same value, and what says so is where they came from.
 *
 * <p><b>Two families ask the same question.</b> An SSRF and an open redirect are two shapes of one
 * risk: the caller decides which host the server -- here, the browser -- ends up at. So both
 * families read the same proof, and both are pinned here: the SSRF family at the socket and at the
 * HTTP clients, the redirect family at {@code Response.seeOther}.
 */
class JavaHostAllowlistDestinationTest {

  private static final String SSRF_RULE = "dfa-taint-ssrf";
  private static final String REDIRECT_RULE = "dfa-taint-open-redirect";

  /**
   * The allow-list of hosts, as it appears in the JAVA SOURCE the test compiles.
   *
   * <p>Written as an ordinary string and substituted into the program text, because a Java TEXT
   * BLOCK processes escapes: the number of backslashes in the block would be twice the number in
   * the source, and counting them is a good way to write a program that does not compile.
   */
  private static final String HOST_ALLOWLIST_SOURCE =
      "^(api\\\\.svc\\\\.local|cdn\\\\.acmecdn\\\\.net)$";

  /**
   * A character class, as it appears in the JAVA SOURCE.
   *
   * <p>The control for the proof: a bound on the CHARACTERS says nothing about WHERE the request
   * goes. {@code api.svc.local} passes this bound, and so does {@code evil.example}, so the
   * destination is still the caller's to choose.
   */
  private static final String HOST_CHARACTER_CLASS_SOURCE = "^[a-zA-Z0-9.\\\\-]+$";

  @TempDir Path tmp;

  private List<Finding> scan(String source, String name, String ruleId, boolean ssrf)
      throws Exception {
    Path file = tmp.resolve(name);
    Files.writeString(file, source);
    ParsedSource ps = new JavaSourceParser().parse(file);
    TacProgram program = new TacTranslator(ps).translate();
    // A source that does not lower to functions cannot produce a finding, so a witness that
    // expects NO finding would pass for the wrong reason. The programs here must lower.
    assertThat(program.functions()).as("the source must lower to functions").isNotEmpty();

    EngineConfig base = ConfigLoader.loadFromClasspath();
    EngineConfig cfg =
        new EngineConfig(
            base.sinkFamilies(),
            BuiltinFactKinds.registryWithBuiltins(),
            base.checkers(),
            base.cweMappings(),
            base.tuning(),
            base.receiverPassthroughTable(),
            base.languageSemantics(),
            base.argumentPassthrough());

    FindingReporter reporter =
        new DfaEngine(
                cfg,
                ssrf ? List.of(new SsrfChecker()) : List.of(new OpenRedirectChecker()),
                "global",
                null)
            .runWithGlobalStore(List.of(program), 0);
    List<Finding> out = new ArrayList<>();
    for (Finding f : reporter.all()) {
      if (ruleId.equals(f.ruleId())) out.add(f);
    }
    return out;
  }

  /**
   * The host the caller chose, opened as a socket.
   *
   * <p>A socket to a host the caller picks is the server reaching out to where the caller said.
   */
  private static final String SOCKET_UNGUARDED =
      """
      package app;

      public class C {
        public void fetch(String host) {
          String socketHost = host;
          new java.net.Socket(socketHost, 80);
        }
      }
      """;

  /**
   * The same program with the host checked against an allow-list first.
   *
   * <p>The guard names {@code parsedHost}, and the socket is opened towards {@code socketHost} -- a
   * DIFFERENT variable holding the same host, read out of the same URL. That is the shape a real
   * program has, and it is why the proof has to travel with the source rather than with the
   * variable the guard named.
   */
  private static final String SOCKET_GUARDED =
      ("""
      package app;

      public class C {
        public void fetch(String url) {
          java.net.URI parsed = java.net.URI.create(url);
          String parsedHost = parsed.getHost() == null ? "" : parsed.getHost();
          if (!parsedHost.matches("@HOSTS@")) {
            return;
          }
          String socketRaw = url;
          String socketHost =
              socketRaw.contains("://") ? java.net.URI.create(socketRaw).getHost() : socketRaw;
          new java.net.Socket(socketHost, 80);
        }
      }
      """)
          .replace("@HOSTS@", HOST_ALLOWLIST_SOURCE);

  /** The URL reaches the JDK HTTP client. */
  private static final String HTTP_REQUEST_UNGUARDED =
      """
      package app;

      public class C {
        public void fetch(String url) {
          java.net.http.HttpRequest request =
              java.net.http.HttpRequest.newBuilder(java.net.URI.create(url)).GET().build();
        }
      }
      """;

  /** The same program with the host checked against an allow-list first. */
  private static final String HTTP_REQUEST_GUARDED =
      ("""
      package app;

      public class C {
        public void fetch(String url) {
          java.net.URI parsed = java.net.URI.create(url);
          String parsedHost = parsed.getHost() == null ? "" : parsed.getHost();
          if (!parsedHost.matches("@HOSTS@")) {
            return;
          }
          java.net.http.HttpRequest request =
              java.net.http.HttpRequest.newBuilder(java.net.URI.create(url)).GET().build();
        }
      }
      """)
          .replace("@HOSTS@", HOST_ALLOWLIST_SOURCE);

  /** The URL reaches an Apache request object. */
  private static final String APACHE_REQUEST_UNGUARDED =
      """
      package app;

      public class C {
        public void fetch(String url) {
          new org.apache.hc.client5.http.classic.methods.HttpGet(url);
        }
      }
      """;

  /** The same program with the host checked against an allow-list first. */
  private static final String APACHE_REQUEST_GUARDED =
      ("""
      package app;

      public class C {
        public void fetch(String url) {
          java.net.URI parsed = java.net.URI.create(url);
          String parsedHost = parsed.getHost() == null ? "" : parsed.getHost();
          if (!parsedHost.matches("@HOSTS@")) {
            return;
          }
          new org.apache.hc.client5.http.classic.methods.HttpGet(url);
        }
      }
      """)
          .replace("@HOSTS@", HOST_ALLOWLIST_SOURCE);

  /** A character-class guard on the host. */
  private static final String SOCKET_CHARACTER_CLASS_GUARD =
      ("""
      package app;

      public class C {
        public void fetch(String url) {
          java.net.URI parsed = java.net.URI.create(url);
          String parsedHost = parsed.getHost() == null ? "" : parsed.getHost();
          if (!parsedHost.matches("@CHARS@")) {
            return;
          }
          String socketRaw = url;
          String socketHost =
              socketRaw.contains("://") ? java.net.URI.create(socketRaw).getHost() : socketRaw;
          new java.net.Socket(socketHost, 80);
        }
      }
      """)
          .replace("@CHARS@", HOST_CHARACTER_CLASS_SOURCE);

  /**
   * An allow-list guard on ANOTHER value from the same source.
   *
   * <p>The control for the host: the program checked something else about the URL -- here the
   * scheme -- and the HOST, the thing that says where the request goes, was never checked. The
   * guard is an allow-list, so it does establish that some value is one of the program's own words;
   * it just says nothing about the destination.
   */
  private static final String SOCKET_GUARD_ON_OTHER_VALUE =
      """
      package app;

      public class C {
        public void fetch(String url) {
          String target = url + "/resource";
          if (!target.matches("^(https|http)$")) {
            return;
          }
          String socketRaw = url;
          String socketHost =
              socketRaw.contains("://") ? java.net.URI.create(socketRaw).getHost() : socketRaw;
          new java.net.Socket(socketHost, 80);
        }
      }
      """;

  /**
   * The URL the caller chose is sent to as a redirect.
   *
   * <p>The shape a JAX-RS program has: the redirect target is a URL object built from the caller's
   * string.
   */
  private static final String REDIRECT_UNGUARDED =
      """
      package app;

      import jakarta.ws.rs.core.Response;

      public class C {
        public void redirect(String url) {
          Response.seeOther(java.net.URI.create(url));
        }
      }
      """;

  /** The same program with the host checked against an allow-list first. */
  private static final String REDIRECT_GUARDED =
      ("""
      package app;

      import jakarta.ws.rs.core.Response;

      public class C {
        public void redirect(String url) {
          java.net.URI parsed = java.net.URI.create(url);
          String parsedHost = parsed.getHost() == null ? "" : parsed.getHost();
          if (!parsedHost.matches("@HOSTS@")) {
            return;
          }
          Response.seeOther(java.net.URI.create(url));
        }
      }
      """)
          .replace("@HOSTS@", HOST_ALLOWLIST_SOURCE);

  /** A character-class guard on the host of a redirect target. */
  private static final String REDIRECT_CHARACTER_CLASS_GUARD =
      ("""
      package app;

      import jakarta.ws.rs.core.Response;

      public class C {
        public void redirect(String url) {
          java.net.URI parsed = java.net.URI.create(url);
          String parsedHost = parsed.getHost() == null ? "" : parsed.getHost();
          if (!parsedHost.matches("@CHARS@")) {
            return;
          }
          Response.seeOther(java.net.URI.create(url));
        }
      }
      """)
          .replace("@CHARS@", HOST_CHARACTER_CLASS_SOURCE);

  /** An allow-list guard on another value from the same source, at a redirect. */
  private static final String REDIRECT_GUARD_ON_OTHER_VALUE =
      """
      package app;

      import jakarta.ws.rs.core.Response;

      public class C {
        public void redirect(String url) {
          String target = url + "/resource";
          if (!target.matches("^(https|http)$")) {
            return;
          }
          Response.seeOther(java.net.URI.create(url));
        }
      }
      """;

  /** A socket to a host the caller chose is an SSRF. */
  @Test
  void aTaintedHostReachingASocketIsSsrf() throws Exception {
    List<Finding> out = scan(SOCKET_UNGUARDED, "SocketUnguarded.java", SSRF_RULE, true);
    assertThat(out).as("the socket must be reached").hasSize(1);
  }

  /** A URL that reaches the JDK HTTP client is an SSRF. */
  @Test
  void aTaintedUrlReachingTheJdkHttpClientIsSsrf() throws Exception {
    List<Finding> out = scan(HTTP_REQUEST_UNGUARDED, "HttpRequestUnguarded.java", SSRF_RULE, true);
    assertThat(out).as("the request must be reached").hasSize(1);
  }

  /** A URL that reaches an Apache request object is an SSRF. */
  @Test
  void aTaintedUrlReachingTheApacheRequestIsSsrf() throws Exception {
    List<Finding> out =
        scan(APACHE_REQUEST_UNGUARDED, "ApacheRequestUnguarded.java", SSRF_RULE, true);
    assertThat(out).as("the request must be reached").hasSize(1);
  }

  /** A host that was checked against an allow-list is not a destination the caller chose. */
  @Test
  void aHostAllowlistSuppressesTheSocketFinding() throws Exception {
    List<Finding> out = scan(SOCKET_GUARDED, "SocketGuarded.java", SSRF_RULE, true);
    assertThat(out).as("the allow-list says where the request may go").isEmpty();
  }

  /** The same proof covers the JDK HTTP client. */
  @Test
  void aHostAllowlistSuppressesTheJdkHttpClientFinding() throws Exception {
    List<Finding> out = scan(HTTP_REQUEST_GUARDED, "HttpRequestGuarded.java", SSRF_RULE, true);
    assertThat(out).as("the allow-list says where the request may go").isEmpty();
  }

  /** The same proof covers the Apache request object. */
  @Test
  void aHostAllowlistSuppressesTheApacheRequestFinding() throws Exception {
    List<Finding> out = scan(APACHE_REQUEST_GUARDED, "ApacheRequestGuarded.java", SSRF_RULE, true);
    assertThat(out).as("the allow-list says where the request may go").isEmpty();
  }

  /**
   * A character-class guard is not a destination proof.
   *
   * <p>The control for the bound: the characters the attack needs are excluded, but the caller
   * still chooses the host.
   */
  @Test
  void aCharacterClassGuardOnTheHostDoesNotSuppressTheFinding() throws Exception {
    List<Finding> out =
        scan(SOCKET_CHARACTER_CLASS_GUARD, "SocketCharacterClass.java", SSRF_RULE, true);
    assertThat(out).as("a character bound does not say where the request goes").hasSize(1);
  }

  /**
   * An allow-list guard on another value does not suppress the finding either.
   *
   * <p>The control for the host: the guard established that some value is one of the program's own
   * words, but the host -- the thing that says where the request goes -- was never checked.
   */
  @Test
  void anAllowlistGuardOnAnotherValueDoesNotSuppressTheFinding() throws Exception {
    List<Finding> out = scan(SOCKET_GUARD_ON_OTHER_VALUE, "SocketOtherGuard.java", SSRF_RULE, true);
    assertThat(out).as("only the host says where the request goes").hasSize(1);
  }

  /** A redirect to a URL the caller chose is an open redirect. */
  @Test
  void aTaintedUrlReachingARedirectIsAnOpenRedirect() throws Exception {
    List<Finding> out = scan(REDIRECT_UNGUARDED, "RedirectUnguarded.java", REDIRECT_RULE, false);
    assertThat(out).as("the redirect must be reached").hasSize(1);
  }

  /**
   * The same proof covers the redirect: the browser is sent where the caller said, and the
   * allow-list says where it may go.
   */
  @Test
  void aHostAllowlistSuppressesTheRedirectFinding() throws Exception {
    List<Finding> out = scan(REDIRECT_GUARDED, "RedirectGuarded.java", REDIRECT_RULE, false);
    assertThat(out).as("the allow-list says where the browser may go").isEmpty();
  }

  /** A character-class guard is not a destination proof at a redirect either. */
  @Test
  void aCharacterClassGuardOnTheHostDoesNotSuppressTheRedirectFinding() throws Exception {
    List<Finding> out =
        scan(REDIRECT_CHARACTER_CLASS_GUARD, "RedirectCharacterClass.java", REDIRECT_RULE, false);
    assertThat(out).as("a character bound does not say where the browser goes").hasSize(1);
  }

  /** An allow-list guard on another value does not suppress the redirect finding either. */
  @Test
  void anAllowlistGuardOnAnotherValueDoesNotSuppressTheRedirectFinding() throws Exception {
    List<Finding> out =
        scan(REDIRECT_GUARD_ON_OTHER_VALUE, "RedirectOtherGuard.java", REDIRECT_RULE, false);
    assertThat(out).as("only the host says where the browser goes").hasSize(1);
  }
}
