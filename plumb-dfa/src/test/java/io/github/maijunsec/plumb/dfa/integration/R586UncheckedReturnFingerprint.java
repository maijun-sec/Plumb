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
 * Investigate UncheckedReturn 16 fires on
 * commons-lang3. The previous run found 16 fires ? these should be
 * TPs (production code that doesn't check return values
 * is a real bug), but the Failiable list in
 * UncheckedReturnChecker may be over-matching.
 *
 * R-812 Batch 3: UncheckedReturnChecker migrated to plumb-style
 * (io.github.maijunsec.plumb.style.security.UncheckedReturnCheck). The import
 * is commented out so the file still compiles under the
 * @Disabled annotation.
 *
 * Writes D:/work/tmp/r500_juliet_sweep/r586-unchecked-return.txt.
 */
package io.github.maijunsec.plumb.dfa.integration;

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
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Test;

// R-812 Batch 3: UncheckedReturnChecker migrated to plumb-style.
// import io.github.maijunsec.plumb.dfa.checkers.UncheckedReturnChecker;

@Disabled(
    "The capability this class measured is not in the engine any more: UncheckedReturnChecker was"
        + " moved to the plumb-style AST side in the R-812 audit, so the call that produced the"
        + " numbers is commented out and the class measures nothing. It has no assertion either,"
        + " and adding one could never make it a guard -- there is no engine behaviour here to"
        + " assert about. The old reason (a TacProgram import drift) was false: the import is"
        + " io.github.maijunsec.plumb.tac.ir.TacProgram and that type exists.")
class R586UncheckedReturnFingerprint {

  private static final Path LANG3 = Paths.get("D:/work/tmp/realcode/junit-src/lang3");
  private static final Path OUT =
      Paths.get("D:/work/tmp/r500_juliet_sweep/r586-unchecked-return.txt");

  @Test
  void run() throws Exception {
    List<Path> files = new ArrayList<>();
    try (var stream = Files.walk(LANG3)) {
      stream
          .filter(Files::isRegularFile)
          .filter(p -> p.toString().endsWith(".java"))
          .forEach(files::add);
    }
    EngineConfig base = ConfigLoader.loadFromClasspath();
    EngineConfig cfg =
        new EngineConfig(
            base.sinkFamilies(),
            base.factKinds(),
            base.checkers(),
            base.cweMappings(),
            base.tuning());
    List<DfaChecker> checkers = new ArrayList<>();
    // R-812: UncheckedReturnChecker migrated to plumb-style.
    // checkers.add(new UncheckedReturnChecker());
    DfaEngine engine = new DfaEngine(cfg, checkers, "cha", null);
    JavaSourceParser parser = new JavaSourceParser();
    Map<String, Integer> methodFireCount = new java.util.LinkedHashMap<>();
    Map<String, Integer> fileFireCount = new java.util.LinkedHashMap<>();
    int totalFires = 0;
    for (Path p : files) {
      try {
        ParsedSource src = parser.parse(p);
        TacProgram prog = new TacTranslator(src).translate();
        FindingReporter reporter = engine.run(prog);
        int fileFires = 0;
        for (Finding f : reporter.all()) {
          fileFires++;
          totalFires++;
          // Extract method name from message
          String msg = f.message();
          if (msg.contains(":")) {
            int end = msg.indexOf(':');
            String method = msg.substring(0, end).trim();
            methodFireCount.merge(method, 1, Integer::sum);
          }
        }
        if (fileFires > 0) {
          fileFireCount.merge(p.getFileName().toString(), fileFires, Integer::sum);
        }
      } catch (Exception ignore) {
      }
    }
    StringBuilder sb = new StringBuilder();
    sb.append("R586 — UncheckedReturn on commons-lang3 (246 files, ")
        .append(totalFires)
        .append(" fires)\n");
    sb.append("\nBy method called without checking return:\n");
    methodFireCount.entrySet().stream()
        .sorted((a, b) -> Integer.compare(b.getValue(), a.getValue()))
        .forEach(
            e ->
                sb.append("  ")
                    .append(String.format("%3d", e.getValue()))
                    .append("  ")
                    .append(e.getKey())
                    .append('\n'));
    sb.append("\nBy file:\n");
    fileFireCount.entrySet().stream()
        .sorted((a, b) -> Integer.compare(b.getValue(), a.getValue()))
        .limit(10)
        .forEach(
            e ->
                sb.append("  ")
                    .append(String.format("%3d", e.getValue()))
                    .append("  ")
                    .append(e.getKey())
                    .append('\n'));
    Files.createDirectories(OUT.getParent());
    Files.writeString(OUT, sb.toString(), StandardCharsets.UTF_8);
    System.out.println(sb);
  }
}
