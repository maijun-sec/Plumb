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
package io.github.maijunsec.plumb.dfa.checkers.taint;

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
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The null-dereference rule: the rule still fires, and an iterator factory is not a doubt.
 *
 * <h2>Why the control comes first</h2>
 *
 * <p>The rule's premise is "a value that came from a call may be null", because the callee is
 * unknown. That premise is the rule, so a change to it has to be checked against the rule WORKING:
 * a rule that stopped reporting everything would look exactly like a rule that got more precise.
 *
 * <p><b>Why the iterator factory is the exception.</b> An iterator is MADE by the call, not looked
 * up: {@code items.iterator()} hands back an iterator, and a method that returned nothing would not
 * be an iterator at all. There is no program in which the value the factory returned is absent.
 * Measured on a Python corpus, every iteration carried a finding on the ITERATOR rather than on the
 * program -- the one value in the loop that could not be null was the one the rule doubted.
 *
 * <p><b>Why the protocol's names are the premise.</b> The engine already knows which calls are
 * iterator factories, and it knows them by each language's OWN spelling: {@code iterator} for Java,
 * C# and Go, {@code __iter__} for Python, {@code GetEnumerator} for C#, {@code getIterator} for
 * PHP, and the computed {@code Symbol.iterator} for TypeScript and ArkTS. Spelling the protocol in
 * one language's words would put a name in the TAC that no program in another language contains.
 */
@DisplayName("The null-dereference rule: it fires, and an iterator factory is not a doubt")
class IteratorFactoryNullDerefTest {

  private static final String RULE = "dfa-taint-null-deref-from-return";

  @TempDir Path tmp;

  /** A class with one factory, so the calls have somewhere to come from. */
  private static final String HEADER =
      """
      import java.util.*;
      class T {
        StringBuilder make(String s) { return new StringBuilder(s); }
      """;

  @Test
  @DisplayName("the rule still fires on an ordinary call's result")
  void theRuleStillFiresOnAnOrdinaryCallsResult() throws Exception {
    String source =
        HEADER
            + """
              void bad(String input) {
                StringBuilder a = make(input);
                a.length();
              }
            }
            """;

    assertThat(scan(source, "Ordinary.java"))
        .as(
            "the control: nothing says the call returns a value, so the result may be absent, and"
                + " the rule has to report the dereference of it -- a rule that stopped reporting"
                + " would look exactly like a rule that got more precise")
        .isNotEmpty();
  }

  @Test
  @DisplayName("an iterator factory hands back an iterator")
  void anIteratorFactoryHandsBackAnIterator() throws Exception {
    String source =
        """
        import java.util.*;
        class T {
          void bad(List<String> items) {
            Iterator<String> it = items.iterator();
            it.next();
          }
        }
        """;

    assertThat(scan(source, "Iterator.java"))
        .as(
            "the iterator is made by the call, so it is there by construction: a method that"
                + " returned nothing would not be an iterator, and the finding would land on the"
                + " one value in the loop that cannot be absent")
        .isEmpty();
  }

  // ------------------------------------------------------------- the harness

  /** Runs the rule over one Java file and returns the rule's findings. */
  private List<Finding> scan(String source, String name) throws Exception {
    Path file = tmp.resolve(name);
    Files.writeString(file, source);
    ParsedSource parsed = new JavaSourceParser().parse(file);
    TacProgram program = new TacTranslator(parsed).translate();

    EngineConfig base = ConfigLoader.loadFromClasspath();
    EngineConfig config =
        new EngineConfig(
            base.sinkFamilies(),
            io.github.maijunsec.plumb.dfa.fact.BuiltinFactKinds.registryWithBuiltins(),
            base.checkers(),
            base.cweMappings(),
            new io.github.maijunsec.plumb.dfa.config.TuningConfig(
                2,
                1000,
                1000,
                100,
                4,
                false,
                false,
                false,
                "full",
                "cwe_family",
                "sarif",
                false,
                0),
            base.receiverPassthroughPatterns());
    FindingReporter reporter =
        new DfaEngine(config, List.of(new NullDerefFromReturnDfaChecker()), "global", null)
            .runWithGlobalStore(List.of(program), 0);
    List<Finding> out = new ArrayList<>();
    for (Finding finding : reporter.all()) {
      if (RULE.equals(finding.ruleId())) {
        out.add(finding);
      }
    }
    return out;
  }
}
