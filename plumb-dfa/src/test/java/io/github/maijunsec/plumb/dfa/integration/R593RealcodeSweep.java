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
/*
 * Sweep ArrayIndexChecker on real code
 * (commons-lang3 + commons-codec) post the recent run
 * derived-guard propagation. Measures total
 * fires and per-rule breakdown.
 *
 * Writes D:/work/tmp/r500_juliet_sweep/r593-realcode.txt.
 */
package io.github.maijunsec.plumb.dfa.integration;

import io.github.maijunsec.plumb.dfa.checkers.taint.ArrayIndexChecker;
import io.github.maijunsec.plumb.dfa.config.ConfigLoader;
import io.github.maijunsec.plumb.dfa.config.EngineConfig;
import io.github.maijunsec.plumb.dfa.engine.DfaChecker;
import io.github.maijunsec.plumb.dfa.engine.DfaEngine;
import io.github.maijunsec.plumb.dfa.engine.FindingReporter;
import io.github.maijunsec.plumb.parser.JavaSourceParser;
import io.github.maijunsec.plumb.parser.ParsedSource;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.tac.ir.TacProgram;
import io.github.maijunsec.plumb.tac.translate.TacTranslator;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

@Disabled(
    "This class MEASURES: it walks a corpus, reports the numbers, and writes them out. It has no"
        + " assertion, so a green here says nothing about the engine -- which is why it is not a CI"
        + " guard. The old reason (a TacProgram import drift) was false: the import is"
        + " io.github.maijunsec.plumb.tac.ir.TacProgram and that type exists. Run it explicitly"
        + " when the numbers are wanted.")
class R593RealcodeSweep {

  private static final Path LANG3 = Paths.get("D:/work/tmp/realcode/junit-src/lang3");
  private static final Path CODEC = Paths.get("D:/work/tmp/realcode/codec-src/codec");
  private static final Path OUT = Paths.get("D:/work/tmp/r500_juliet_sweep/r593-realcode.txt");

  @Test
  @Timeout(value = 5, unit = TimeUnit.MINUTES)
  void run() throws Exception {
    long start = System.currentTimeMillis();
    EngineConfig base = ConfigLoader.loadFromClasspath();
    EngineConfig cfg =
        new EngineConfig(
            base.sinkFamilies(),
            base.factKinds(),
            base.checkers(),
            base.cweMappings(),
            base.tuning());
    List<DfaChecker> checkers = new ArrayList<>();
    checkers.add(new ArrayIndexChecker());
    DfaEngine engine = new DfaEngine(cfg, checkers, "cha", null);
    JavaSourceParser parser = new JavaSourceParser();
    StringBuilder sb = new StringBuilder();
    sb.append("R593 — ArrayIndexChecker on real code (post derived-guard)\n");
    Path[] roots = {LANG3, CODEC};
    String[] corpora = {"commons-lang3", "commons-codec"};
    Map<String, Integer> ruleCounts = new LinkedHashMap<>();
    Map<String, Integer> cweCounts = new LinkedHashMap<>();
    int totalFires = 0;
    int totalFiles = 0;
    for (int i = 0; i < corpora.length; i++) {
      List<Path> files = new ArrayList<>();
      if (!Files.isDirectory(roots[i])) continue;
      try (var stream = Files.walk(roots[i])) {
        stream
            .filter(Files::isRegularFile)
            .filter(p -> p.toString().endsWith(".java"))
            .forEach(files::add);
      }
      totalFiles += files.size();
      int corpusFires = 0;
      for (Path p : files) {
        try {
          ParsedSource src = parser.parse(p);
          TacProgram prog = new TacTranslator(src).translate();
          FindingReporter reporter = engine.run(prog);
          for (Finding f : reporter.all()) {
            corpusFires++;
            totalFires++;
            ruleCounts.merge(f.checkerName(), 1, Integer::sum);
            if (f.cwe() != null) cweCounts.merge(f.cwe(), 1, Integer::sum);
          }
        } catch (Exception ignore) {
        }
      }
      sb.append("\n")
          .append(corpora[i])
          .append(": ")
          .append(files.size())
          .append(" files, ")
          .append(corpusFires)
          .append(" fires\n");
    }
    sb.append("\nTotal: ")
        .append(totalFiles)
        .append(" files, ")
        .append(totalFires)
        .append(" fires, ")
        .append(System.currentTimeMillis() - start)
        .append("ms\n");
    sb.append("By rule: ").append(ruleCounts).append('\n');
    sb.append("By CWE:  ").append(cweCounts).append('\n');
    Files.createDirectories(OUT.getParent());
    Files.writeString(OUT, sb.toString());
    System.out.println(sb);
  }
}
