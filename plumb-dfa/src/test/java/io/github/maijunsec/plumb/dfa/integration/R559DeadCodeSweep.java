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
 * Dead-code / unused / literal-boolean CWE sweep.
 *   - CWE-561 Dead Code (6 files)
 *   - CWE-563 Unused Variable (254 files)
 *   - CWE-585 Empty Sync Block (6 files)
 *   - CWE-586 Explicit Call to Finalize (22 files)
 *   - CWE-570 Expression Always False (20 files)
 *   - CWE-571 Expression Always True (20 files)
 *   - CWE-597 Wrong Operator String Comparison (21 files)
 *   - CWE-481 Assigning Instead of Comparing (21 files)
 *   - CWE-482 Comparing Instead of Assigning (21 files)
 * Uses: UnusedFieldChecker, UnusedParameterChecker, UnusedAssignmentChecker,
 *        LiteralBooleanConditionChecker, CompareWithSelfChecker,
 *        CompareClassesByNameChecker, CollectionSelfReferenceChecker.
 */
package io.github.maijunsec.plumb.dfa.integration;

import io.github.maijunsec.plumb.dfa.checkers.controlflow.CollectionSelfReferenceChecker;
// R-812 Batch 3: CompareClassesByNameChecker migrated to plumb-style
// (io.github.maijunsec.plumb.style.security.CompareClassesByNameCheck, CWE-273).
// import io.github.maijunsec.plumb.dfa.checkers.CompareClassesByNameChecker;
import io.github.maijunsec.plumb.dfa.checkers.controlflow.CompareWithSelfChecker;
import io.github.maijunsec.plumb.dfa.checkers.taint.LiteralBooleanConditionChecker;
import io.github.maijunsec.plumb.dfa.checkers.taint.UnusedAssignmentChecker;
import io.github.maijunsec.plumb.dfa.checkers.taint.UnusedFieldChecker;
import io.github.maijunsec.plumb.dfa.checkers.taint.UnusedParameterChecker;
import io.github.maijunsec.plumb.dfa.checkers.taint.UnusedVariableChecker;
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
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIf;

@Disabled(
    "This class MEASURES: it walks a corpus, reports the numbers, and writes them out. It has no"
        + " assertion, so a green here says nothing about the engine -- which is why it is not a CI"
        + " guard. The old reason (a TacProgram import drift) was false: the import is"
        + " io.github.maijunsec.plumb.tac.ir.TacProgram and that type exists. Run it explicitly"
        + " when the numbers are wanted.")
class R559DeadCodeSweep {

  private static final Path JULIET_ROOT = Paths.get("D:/work/tmp/Juliet_Java/src/testcases");
  private static final Path OUT = Paths.get("D:/work/tmp/r500_juliet_sweep/r559-deadcode.txt");

  private static boolean julietRootExists() {
    return Files.isDirectory(JULIET_ROOT);
  }

  @Test
  @org.junit.jupiter.api.Timeout(value = 5, unit = TimeUnit.MINUTES)
  @EnabledIf("julietRootExists")
  void sweep() throws Exception {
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
    checkers.add(new UnusedFieldChecker());
    checkers.add(new UnusedParameterChecker());
    checkers.add(new UnusedAssignmentChecker());
    checkers.add(new UnusedVariableChecker());
    checkers.add(new LiteralBooleanConditionChecker());
    checkers.add(new CompareWithSelfChecker());
    // R-812: CompareClassesByNameChecker migrated to plumb-style.
    // checkers.add(new CompareClassesByNameChecker());
    checkers.add(new CollectionSelfReferenceChecker());
    DfaEngine engine = new DfaEngine(cfg, checkers, "cha", null);
    JavaSourceParser parser = new JavaSourceParser();
    String[] dirs = {};
    StringBuilder sb = new StringBuilder();
    sb.append("R559 — Dead-code / unused / literal-boolean sweep\n");
    int totalFiles = 0, totalFires = 0;
    for (String dirName : dirs) {
      Path cweDir = JULIET_ROOT.resolve(dirName);
      if (!Files.isDirectory(cweDir)) {
        sb.append("  (skip missing dir: ").append(dirName).append(")\n");
        continue;
      }
      List<Path> files = new ArrayList<>();
      try (var stream = Files.walk(cweDir)) {
        stream
            .filter(Files::isRegularFile)
            .filter(p -> p.toString().endsWith(".java"))
            .filter(p -> !p.toString().contains("antbuild"))
            .filter(p -> !p.getFileName().toString().equals("ServletMain.java"))
            .filter(p -> !p.getFileName().toString().equals("Main.java"))
            .forEach(files::add);
      }
      Map<String, Integer> ruleCounts = new java.util.LinkedHashMap<>();
      int dirFires = 0, dirA = 0, dirB = 0, dirGood = 0;
      for (Path p : files) {
        String fn = p.getFileName().toString();
        boolean isBad = fn.matches(".*_\\d+a\\.java$");
        boolean isB = fn.matches(".*_\\d+b\\.java$");
        boolean isGood =
            fn.contains("goodG2B") || fn.contains("goodB2G") || fn.matches(".*_\\d+c\\.java$");
        try {
          ParsedSource src = parser.parse(p);
          TacProgram prog = new TacTranslator(src).translate();
          FindingReporter reporter = engine.run(prog);
          for (Finding f : reporter.all()) {
            dirFires++;
            ruleCounts.merge(f.checkerName(), 1, Integer::sum);
            if (isBad) dirA++;
            else if (isB) dirB++;
            else if (isGood) dirGood++;
          }
        } catch (Exception ignore) {
        }
      }
      totalFiles += files.size();
      totalFires += dirFires;
      sb.append("  ")
          .append(dirName)
          .append(": ")
          .append(files.size())
          .append(" files, ")
          .append(dirFires)
          .append(" fires (a=")
          .append(dirA)
          .append(" b=")
          .append(dirB)
          .append(" good=")
          .append(dirGood)
          .append(")\n");
      ruleCounts.forEach(
          (k, v) -> sb.append("    ").append(k).append(" : ").append(v).append('\n'));
    }
    sb.append("\nTotal: ")
        .append(totalFiles)
        .append(" files, ")
        .append(totalFires)
        .append(" fires, ")
        .append(System.currentTimeMillis() - start)
        .append("ms\n");
    Files.createDirectories(OUT.getParent());
    Files.writeString(OUT, sb.toString(), StandardCharsets.UTF_8);
    System.out.println(sb);
  }
}
