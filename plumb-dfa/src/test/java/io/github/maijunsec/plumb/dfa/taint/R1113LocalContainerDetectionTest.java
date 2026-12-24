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

import io.github.maijunsec.plumb.dfa.checkers.taint.NullDerefFromReturnDfaChecker;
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
 * R1113: the rule must fire on a LOCAL container, which is what every real fixture uses.
 *
 * <p>Found by running the CLI rather than the unit tests: on a single-file scan the rule produced
 * nothing at all, while the same fixture scanned as a merged directory produced findings. The unit
 * tests never caught it because they exercise {@code runWithGlobalStore} over a one-element program
 * list, which is not the same shape as the per-file CLI path.
 *
 * <p>Kept as a permanent gate because the failure shape is the dangerous one: a security rule that
 * is registered, compiles, appears in a builder list, and silently reports nothing on the most
 * common code shape there is.
 */
class R1113LocalContainerDetectionTest {

  @TempDir Path tmp;

  private List<Finding> scan(String source, String name) throws Exception {
    Path file = tmp.resolve(name);
    Files.writeString(file, source);
    ParsedSource ps = new JavaSourceParser().parse(file);
    TacProgram program = new TacTranslator(ps).translate();

    EngineConfig base = ConfigLoader.loadFromClasspath();
    EngineConfig cfg =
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
        new DfaEngine(cfg, List.of(new NullDerefFromReturnDfaChecker()), "global", null)
            .runWithGlobalStore(List.of(program), 0);
    List<Finding> out = new ArrayList<>();
    for (Finding f : reporter.all()) {
      if ("dfa-taint-null-deref-from-return".equals(f.ruleId())) out.add(f);
    }
    return out;
  }

  /** A list element fetched under an index the guard does not cover. */
  @Test
  void anUnguardedListElementIsReported() throws Exception {
    String src =
        """
        import java.util.*;
        class T {
          StringBuilder make(String s) { return new StringBuilder(s); }
          void bad(String input) {
            List<StringBuilder> items = new ArrayList<>();
            StringBuilder first = make(input);
            StringBuilder second = new StringBuilder("second");
            items.add(first);
            items.add(second);
            StringBuilder other = items.get(1);
            if (first == null) {
              return;
            }
            other.length();
          }
        }
        """;
    assertThat(scan(src, "LocalContainer.java"))
        .as(
            "the guard is on position 0 and the dereference is on position 1, over a container"
                + " allocated in this method")
        .isNotEmpty();
  }

  /**
   * The same shape with a map instead of a list, so a future regression in either accessor is
   * visible separately.
   */
  @Test
  void anUnguardedMapEntryIsReported() throws Exception {
    String src =
        """
        import java.util.*;
        class T {
          StringBuilder make(String s) { return new StringBuilder(s); }
          void bad(String input) {
            Map<String, StringBuilder> store = new HashMap<>();
            StringBuilder guarded = make(input);
            StringBuilder other = make(input);
            store.put("a", guarded);
            store.put("b", other);
            StringBuilder fetched = store.get("b");
            if (guarded == null) {
              return;
            }
            fetched.length();
          }
        }
        """;
    assertThat(scan(src, "LocalMap.java"))
        .as("the guard is on key \"a\" and the dereference is on key \"b\"")
        .isNotEmpty();
  }
}
