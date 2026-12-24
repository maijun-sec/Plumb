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
package io.github.maijunsec.plumb.main;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.github.maijunsec.plumb.tac.frontend.python.PythonSidecarClient;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * A name the MODULE keeps to itself is a variable, and a guard on it reaches its use.
 *
 * <p><b>Why the module's own code is a special case.</b> Python's module level is a scope like any
 * other, and a name bound there is a global: a function of the module may read it. The side car
 * therefore used to keep every module-level name in the module's scope object -- a SLOT -- so that
 * a function could read it. But a slot read produces a FRESH TEMPORARY every time, so at module
 * level the guard and the use of the name were two different variables, and a guard the program had
 * written said nothing about the index that followed it. The engine then reported an index that the
 * program had already proved to be in range.
 *
 * <p><b>What the cases claim.</b>
 *
 * <ol>
 *   <li>A guard on a module-level name reaches the index that follows it, so the rule stays silent.
 *   <li>The same holds for the chained comparison Python writes as one guard.
 *   <li>An index with no guard at all is still reported -- the silence above is the guard's doing,
 *       not the checker's absence.
 *   <li>A name a function of the module DOES read is still kept in the scope, and the value still
 *       reaches the function: the fix is about the names nobody else can see.
 * </ol>
 */
@DisplayName("Python: a name the module keeps to itself is a variable, not a slot")
class PythonModuleScopeE2ETest {

  /** The rule under test, by the id the NDJSON carries. */
  private static final String BOUNDS_RULE = "dfa-boundary-array-out-of-bounds";

  /** The rule that carries a tainted value to a command. */
  private static final String COMMAND_RULE = "dfa-taint-command-injection";

  /** The module guards the name, and then uses it as an index. */
  private static final String MODULE_GUARDED =
      """
      items = [1, 2, 3, 4]
      index = int(input())
      if index >= 0:
          items[index] = 1
      """;

  /** The same program, with the guard written as Python's chained comparison. */
  private static final String MODULE_CHAINED =
      """
      items = [1, 2, 3, 4]
      index = int(input())
      if 0 <= index < len(items):
          items[index] = 1
      """;

  /** The same program without a guard at all. */
  private static final String MODULE_UNGUARDED =
      """
      items = [1, 2, 3, 4]
      index = int(input())
      items[index] = 1
      """;

  /** A module-level name a function of the module reads, and then carries to a command. */
  private static final String MODULE_SHARED =
      """
      import os

      command = os.environ.get("CMD")


      def run():
          os.system(command)


      run()
      """;

  @Test
  @DisplayName("Python: a guard on a module-level name reaches the index")
  void aGuardOnAModuleLevelNameReachesTheIndex() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("module_guarded.py", MODULE_GUARDED);

    assertThat(ndjson)
        .as(
            "the module proved the index is not negative, and the index is the very variable the"
                + " guard was about, so there is nothing to report")
        .doesNotContain(BOUNDS_RULE);
  }

  @Test
  @DisplayName("Python: a chained comparison on a module-level name reaches the index")
  void aChainedComparisonOnAModuleLevelNameReachesTheIndex() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("module_chained.py", MODULE_CHAINED);

    assertThat(ndjson)
        .as(
            "Python writes '0 <= index < len(items)' as ONE guard, so both halves of it have to"
                + " reach the index")
        .doesNotContain(BOUNDS_RULE);
  }

  @Test
  @DisplayName("Python: an unguarded module-level index is still reported")
  void anUnguardedModuleLevelIndexIsStillReported() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("module_unguarded.py", MODULE_UNGUARDED);

    assertThat(ndjson)
        .as(
            "nothing proved the index to be in range, so the rule has something to say -- without"
                + " this case the silence above could be a checker that never ran")
        .contains(BOUNDS_RULE);
  }

  @Test
  @DisplayName("Python: a name a function reads is still kept in the module's scope")
  void aNameAFunctionReadsIsStillKeptInTheModulesScope() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("module_shared.py", MODULE_SHARED);

    assertThat(ndjson)
        .as(
            "the function reads the name as a global, so the value has to cross into it -- and it"
                + " does, because the name is still kept in the module's scope")
        .contains(COMMAND_RULE);
  }

  /**
   * Runs a scan over one source file, with everything but the boundary and the taint checkers on.
   *
   * @param fileName the file's name -- its extension selects the front end
   * @param source the source text
   * @return the NDJSON the scan produced
   */
  private static String scan(String fileName, String source) throws Exception {
    Path dir = Files.createTempDirectory("plumb-python-module-scope");
    Path input = dir.resolve(fileName);
    Files.writeString(input, source);
    Path outFile = dir.resolve("out.ndjson");
    try {
      ScanConfig cfg = new ScanConfig();
      cfg.inputs.add(input);
      cfg.outputPath = outFile;
      cfg.outputFormat = ScanConfig.OutputFormat.NDJSON;
      // Every check family is off except the two these claims are about. The families are
      // switched off by NAME rather than one flag at a time, because a flag added later defaults
      // to ON: a style rule that fires on the fixture would put a CWE of its own in the NDJSON, and
      // the claim would be reading somebody else's finding.
      for (var field : cfg.getClass().getFields()) {
        if (field.getType() == boolean.class && field.getName().startsWith("run")) {
          field.setBoolean(cfg, false);
        }
      }
      // The boundary checkers live behind the taint gate, and the array-bounds rule behind the
      // array-bounds one, so both have to be on for the rule under test to run at all.
      cfg.runTaint = true;
      cfg.runArrayBounds = true;
      int rc = new ScanRunner(cfg).run();
      assertThat(rc).as("the scan must succeed").isEqualTo(0);
      return Files.exists(outFile) ? Files.readString(outFile) : "";
    } finally {
      deleteRecursively(dir);
    }
  }

  /** Whether the Python front end can run here. */
  private static boolean pythonAvailable() {
    return PythonSidecarClient.locatePython() != null
        && PythonSidecarClient.locateScript(null) != null;
  }

  /** Deletes a directory tree, best effort. */
  private static void deleteRecursively(Path root) {
    try (var walk = Files.walk(root)) {
      var paths = walk.sorted(Comparator.reverseOrder()).toList();
      for (Path path : paths) {
        try {
          Files.deleteIfExists(path);
        } catch (Exception ignored) {
          // best effort: a file that cannot be deleted must not fail the test
        }
      }
    } catch (Exception ignored) {
      // best effort
    }
  }
}
