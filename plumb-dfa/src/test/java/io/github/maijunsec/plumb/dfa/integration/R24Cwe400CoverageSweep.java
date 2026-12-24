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
 * Sweep the resource-leak / exception-handling
 * CWE families to check current coverage.
 */
package io.github.maijunsec.plumb.dfa.integration;

import io.github.maijunsec.plumb.dfa.checkers.controlflow.TryCatchFinallyChecker;
// R-812 audit cleanup (2026-10-14): UninitNonnullDfaChecker migrated to plumb-style.
// import io.github.maijunsec.plumb.dfa.checkers.UninitNonnullDfaChecker;
import io.github.maijunsec.plumb.dfa.checkers.taint.ResourceExhaustionChecker;
// R-812 audit cleanup (2026-10-14): ObsoleteFunctionChecker and
// UninitNonnullDfaChecker migrated to plumb-style. The sweep
// entries for CWE477 / CWE681 now resolve to the plumb-style
// equivalents auto-registered via AstCheckerRegistry.builtins().
// R-812: UncheckedReturnChecker migrated to plumb-style
// (io.github.maijunsec.plumb.style.security.UncheckedReturnCheck, CWE-252).
// import io.github.maijunsec.plumb.dfa.checkers.UncheckedReturnChecker;
import io.github.maijunsec.plumb.dfa.checkers.taint.ResourceLeakChecker;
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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIf;

@Disabled(
    "This class MEASURES: it walks a corpus, reports the numbers, and writes them out. It has no"
        + " assertion, so a green here says nothing about the engine -- which is why it is not a CI"
        + " guard. The old reason (a TacProgram import drift) was false: the import is"
        + " io.github.maijunsec.plumb.tac.ir.TacProgram and that type exists. Run it explicitly"
        + " when the numbers are wanted.")
class R24Cwe400CoverageSweep {

  private static final Path JULIET_ROOT = Paths.get("D:/work/tmp/Juliet_Java/src/testcases");

  private static boolean julietRootExists() {
    return Files.isDirectory(JULIET_ROOT);
  }

  private record SweepSpec(String dirName, List<DfaChecker> checkers) {}

  private static final List<SweepSpec> SPECS =
      List.of(
          new SweepSpec("CWE400_Resource_Exhaustion", List.of(new ResourceExhaustionChecker())),
          new SweepSpec("CWE404_Improper_Resource_Shutdown", List.of(new ResourceLeakChecker())),
          new SweepSpec("CWE401_Memory_Leak", List.of(new ResourceLeakChecker())),
          new SweepSpec("CWE248_Uncaught_Exception", List.of(new TryCatchFinallyChecker())));

  // R-812 audit cleanup (2026-10-14): the following CWEs were
  // covered by plumb-dfa checkers before this audit and have
  // been migrated to plumb-style AST equivalents:
  //   - CWE477_Obsolete_Functions  (was ObsoleteFunctionChecker)
  //   - CWE674_Uncontrolled_Recursion  (was UncheckedReturnChecker)
  //   - CWE681_Incorrect_Conversion_Between_Numeric_Types  (was UninitNonnullDfaChecker)
  // The plumb-style AstCheckerRegistry.builtins() auto-registers
  // the replacements via buildStyleChecks(); the sweep above
  // therefore no longer includes these CWEs.

  @Test
  @org.junit.jupiter.api.Timeout(value = 5, unit = TimeUnit.MINUTES)
  @EnabledIf("julietRootExists")
  void runBatch() throws Exception {
    long start = System.currentTimeMillis();
    StringBuilder out = new StringBuilder();
    out.append("R24 →Resource / exception coverage sweep\n");
    out.append("=".repeat(60)).append('\n');

    EngineConfig base = ConfigLoader.loadFromClasspath();
    EngineConfig cfg =
        new EngineConfig(
            base.sinkFamilies(),
            base.factKinds(),
            base.checkers(),
            base.cweMappings(),
            base.tuning());
    JavaSourceParser parser = new JavaSourceParser();

    int totalFires = 0;
    int totalFiles = 0;
    for (SweepSpec spec : SPECS) {
      Path cweDir = JULIET_ROOT.resolve(spec.dirName);
      if (!Files.isDirectory(cweDir)) {
        out.append("  ").append(spec.dirName).append(": SKIP (dir not found)\n");
        continue;
      }
      DfaEngine engine = new DfaEngine(cfg, spec.checkers, "cha", null);
      List<Path> files = new ArrayList<>();
      try (Stream<Path> stream = Files.walk(cweDir)) {
        stream
            .filter(Files::isRegularFile)
            .filter(p -> p.toString().endsWith(".java"))
            .filter(p -> !p.toString().contains("antbuild"))
            .filter(p -> !p.getFileName().toString().equals("Main.java"))
            .forEach(files::add);
      }
      Map<String, Integer> cweCounts = new LinkedHashMap<>();
      int findCount = 0;
      for (Path p : files) {
        try {
          ParsedSource src = parser.parse(p);
          TacProgram prog = new TacTranslator(src).translate();
          FindingReporter reporter = engine.run(prog);
          for (Finding f : reporter.all()) {
            findCount++;
            if (f.cwe() != null) cweCounts.merge(f.cwe(), 1, Integer::sum);
          }
        } catch (Exception ignore) {
        }
      }
      totalFires += findCount;
      totalFiles += files.size();
      out.append('\n')
          .append(spec.dirName)
          .append(" (")
          .append(files.size())
          .append(" files, ")
          .append(findCount)
          .append(" fires)\n");
      cweCounts.forEach(
          (k, v) -> out.append("    ").append(k).append(" : ").append(v).append('\n'));
    }
    long elapsed = System.currentTimeMillis() - start;
    out.append("\n").append("=".repeat(60)).append('\n');
    out.append("TOTAL: ")
        .append(totalFiles)
        .append(" files, ")
        .append(totalFires)
        .append(" fires, ")
        .append(elapsed)
        .append("ms\n");
    Path outPath = Paths.get("D:/work/tmp/r500_juliet_sweep/r24-coverage.txt");
    Files.createDirectories(outPath.getParent());
    Files.writeString(outPath, out.toString(), StandardCharsets.UTF_8);
    System.out.println(out);
  }
}
