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
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The sink catalogue has to reach the calls a TypeScript program actually makes.
 *
 * <h2>Why this test exists</h2>
 *
 * <p>A script language's front end can only name the receiver's class when the compiler can: a
 * class the program declares, or a library class whose types are installed. When it cannot, the
 * call carries no owner at all, and the key is {@code method/arity}. The catalogue's Java entries
 * name a class and a method, so they cannot match such a call at all -- and the entry that CAN
 * match it is one that names the method alone.
 *
 * <p>So the TypeScript entries are the ones that name a method, and they are the only entries a
 * TypeScript program with an untyped receiver can reach. The keys asserted here are the ones the
 * TypeScript front end produces, measured over real programs.
 *
 * <p>The guard at the end matters as much as the claims: a TypeScript entry must not be blamed for
 * a Java call, or the catalogue would report Java sinks twice.
 */
@DisplayName("TypeScript: the sink catalogue claims the calls the front end names")
class SinkCatalogueTypeScriptTest {

  /** The catalogue as it ships, read from the classpath. */
  private static SinkFamilyRegistry catalogue() {
    return ConfigLoader.loadFromClasspath().sinkFamilies();
  }

  /** The families that claim a callee signature in TypeScript. */
  private static List<String> claimed(String calleeSig) {
    return catalogue().lookupAll(calleeSig, SourceLanguage.TYPESCRIPT).stream()
        .map(SinkFamily::name)
        .toList();
  }

  /** The families that claim a callee signature in Java. */
  private static List<String> claimedInJava(String calleeSig) {
    return catalogue().lookupAll(calleeSig, SourceLanguage.JAVA).stream()
        .map(SinkFamily::name)
        .toList();
  }

  @Test
  @DisplayName("the database client of a project that does not wrap it is a SQL sink")
  void theDatabaseClientOfAProjectIsASqlSink() {
    assertThat(claimed("query/1"))
        .as(
            "a receiver the compiler could not type carries no owner, so the key is the method"
                + " alone -- and the SQL is the first argument of the call")
        .contains("sql.sinks");
  }

  @Test
  @DisplayName("the client class of a driver package is a SQL sink")
  void theClientClassOfADriverPackageIsASqlSink() {
    assertThat(claimed("Pool.query/1"))
        .as("the compiler names the pool class, and the catalogue names it too")
        .contains("sql.sinks");
    assertThat(claimed("Client.query/1")).contains("sql.sinks");
    assertThat(claimed("Connection.query/1")).contains("sql.sinks");
  }

  @Test
  @DisplayName("a document query is not a SQL sink")
  void aDocumentQueryIsNotASqlSink() {
    assertThat(claimed("Document.query/1"))
        .as(
            "the DOM's own query is not a database call, and the entry that names the method alone"
                + " only claims the calls that carry no owner")
        .doesNotContain("sql.sinks");
  }

  @Test
  @DisplayName("the response of a web framework is an XSS sink")
  void theResponseOfAWebFrameworkIsAnXssSink() {
    assertThat(claimed("send/1"))
        .as("a response the compiler could not type carries no owner")
        .contains("xss.sinks");
    assertThat(claimed("end/1")).contains("xss.sinks");
    assertThat(claimed("Response.send/1"))
        .as("a class the compiler CAN name, when the class carries no module of its own")
        .contains("xss.sinks");
  }

  @Test
  @DisplayName("the header setter of a response is a header injection sink")
  void theHeaderSetterOfAResponseIsAHeaderInjectionSink() {
    assertThat(claimed("setHeader/2"))
        .as(
            "the value is the SECOND argument: the first one names the header, and a CRLF in the"
                + " value ends the header and starts another one")
        .contains("header-injection.sinks");
  }

  @Test
  @DisplayName("the HTTP client packages are an SSRF sink")
  void theHttpClientPackagesAreAnSsrfSink() {
    assertThat(claimed("axios.get/1"))
        .as("the URL is the first argument of the call")
        .contains("ssrf.sinks");
  }

  @Test
  @DisplayName("a TypeScript entry is not blamed for a Java call")
  void aTypeScriptEntryIsNotBlamedForAJavaCall() {
    assertThat(claimedInJava("query/1"))
        .as(
            "the entry that names the method alone is a TypeScript entry: a Java program has no"
                + " such call, and a catalogue that claimed it there would report Java sinks the"
                + " Java entries already own")
        .doesNotContain("sql.sinks");
    assertThat(claimedInJava("send/1")).doesNotContain("xss.sinks");
  }
}
