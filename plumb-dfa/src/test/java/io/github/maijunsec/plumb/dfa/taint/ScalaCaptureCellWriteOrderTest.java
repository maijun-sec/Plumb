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

import io.github.maijunsec.plumb.dfa.checkers.taint.CommandInjectionChecker;
import io.github.maijunsec.plumb.dfa.config.ConfigLoader;
import io.github.maijunsec.plumb.dfa.config.EngineConfig;
import io.github.maijunsec.plumb.dfa.engine.DfaEngine;
import io.github.maijunsec.plumb.dfa.engine.FindingReporter;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.tac.frontend.CompileContext;
import io.github.maijunsec.plumb.tac.frontend.SymbolTable;
import io.github.maijunsec.plumb.tac.frontend.TacFrontend;
import io.github.maijunsec.plumb.tac.frontend.scala.ScalaTacFrontend;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacProgram;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * A variable a closure captures and writes: which value does the enclosing method read?
 *
 * <h2>The shape</h2>
 *
 * <p>A Scala {@code for} comprehension is a closure: the body runs in a function of its own, and a
 * variable the body assigns is a CAPTURED variable. The front end lowers the capture into a field
 * of a synthetic holder, so the write in the closure and the read in the enclosing method are two
 * writes to one field in two functions.
 *
 * <p>The enclosing method initialises the captured variable -- a CLEAN write -- and the closure
 * overwrites it with a tainted value. The closure runs after the initialisation, so the field holds
 * the tainted value, and the read after the loop sees it.
 *
 * <h2>Why the engine used to report nothing</h2>
 *
 * <p>A clean write in the reading function shadows the class-level answer, and the class-level
 * answer is the only cross-function path here (the closure is not called by name from the enclosing
 * method, so no summary is folded across the boundary). The shadow says "this function wrote the
 * field cleanly", which is true -- and says nothing about the OTHER write, which came later.
 *
 * <h2>What is asserted</h2>
 *
 * <ul>
 *   <li>the closure writes a tainted value and the enclosing method reads it afterwards &#8594; the
 *       field holds the tainted value &#8594; reported;
 *   <li>the enclosing method writes a clean value AFTER the closure ran &#8594; the field holds the
 *       literal &#8594; NOT reported.
 * </ul>
 */
class ScalaCaptureCellWriteOrderTest {

  /** The closure writes a tainted value; the enclosing method reads the captured variable. */
  private static final String CAPTURE_WRITTEN_TAINTED =
      """
      package mini

      object CaptureWrittenTainted {
        def run(): Unit = {
          var cmd = "ls"
          for (_ <- 0 until 3) {
            cmd = System.getenv("CMD")
          }
          Runtime.getRuntime().exec(cmd)
        }
      }
      """;

  /** The enclosing method writes a clean value after the closure ran. */
  private static final String CAPTURE_CLEANED_AFTER =
      """
      package mini

      object CaptureCleanedAfter {
        def run(): Unit = {
          var cmd = "ls"
          for (_ <- 0 until 3) {
            cmd = System.getenv("CMD")
          }
          cmd = "ls"
          Runtime.getRuntime().exec(cmd)
        }
      }
      """;

  @TempDir Path tmp;

  @Test
  void aCapturedVariableWrittenByTheClosureIsTaintedAfterTheLoop() throws Exception {
    String dir = "a" + uid();
    List<Finding> findings =
        scan(List.of(translate(dir + "/CaptureWrittenTainted.scala", CAPTURE_WRITTEN_TAINTED)));

    assertThat(inFile(findings, "CaptureWrittenTainted.scala"))
        .as(
            "the closure runs after the enclosing method initialised the captured variable, so the"
                + " captured variable holds the tainted value when the method reads it")
        .hasSize(1);
  }

  @Test
  void aCapturedVariableCleanedAfterTheClosureIsNotTainted() throws Exception {
    String dir = "b" + uid();
    List<Finding> findings =
        scan(List.of(translate(dir + "/CaptureCleanedAfter.scala", CAPTURE_CLEANED_AFTER)));

    assertThat(inFile(findings, "CaptureCleanedAfter.scala"))
        .as(
            "the enclosing method writes the literal after the closure ran, so the captured"
                + " variable holds the literal -- the later write is the one the field holds")
        .isEmpty();
  }

  /** The findings a scan reported for one file of the program. */
  private static List<Finding> inFile(List<Finding> findings, String fileName) {
    List<Finding> out = new ArrayList<>();
    for (Finding f : findings) {
      if ((f.filePath() == null ? "" : f.filePath()).contains(fileName)) out.add(f);
    }
    return out;
  }

  private List<Finding> scan(List<TacProgram> programs) {
    // Mirror ScanRunner.runUnifiedCheckers' EngineConfig exactly, for the reason spelled out
    // in ContainerContentFollowsTheCallSiteTest: a different config would assert against a
    // configuration no user ever runs.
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
        new DfaEngine(cfg, List.of(new CommandInjectionChecker()), "global", null)
            .runWithGlobalStore(programs, 0);
    List<Finding> out = new ArrayList<>();
    for (Finding f : reporter.all()) {
      if ("dfa-taint-command-injection".equals(f.ruleId())) out.add(f);
    }
    return out;
  }

  private TacProgram translate(String relPath, String source) throws Exception {
    Path file = tmp.resolve(relPath);
    Files.createDirectories(file.getParent());
    Files.writeString(file, source);
    ScalaTacFrontend frontend = new ScalaTacFrontend();
    TacFrontend.ParseResult result = frontend.parse(source, file, moduleContext(tmp));
    TacProgram program = new TacProgram(file, file.getFileName().toString());
    for (TacFunction fn : result.functions()) {
      program.addFunction(fn);
    }
    return program;
  }

  /**
   * A compile context over one module whose source root is the directory the file lives in.
   *
   * @param root the module's source root
   * @return the context
   */
  private static CompileContext moduleContext(Path root) {
    return new ModuleContext(root);
  }

  /** A compile context over one module, with no classpath and no cross-language symbols. */
  private static final class ModuleContext implements CompileContext {

    /** The module's source root. */
    private final Path root;

    ModuleContext(Path root) {
      this.root = root;
    }

    @Override
    public List<Module> modules() {
      return List.of(new Module("demo", root, List.of(), List.of(), List.of(), null));
    }

    @Override
    public List<Path> classpath() {
      return List.of();
    }

    @Override
    public SymbolTable symbols() {
      return new SymbolTable() {
        @Override
        public void register(String ownerType, String methodName, int arity, String signature) {}

        @Override
        public Optional<String> lookup(String ownerType, String methodName, int arity) {
          return Optional.empty();
        }

        @Override
        public List<String> lookupByName(String methodName, int arity) {
          return List.of();
        }
      };
    }

    @Override
    public <T> T computeIfAbsent(String key, java.util.function.Function<String, T> factory) {
      return factory.apply(key);
    }

    @Override
    public void close() {}
  }

  /** Per-call suffix so each test gets its own package, keeping @TempDir dirs independent. */
  private static String uid() {
    return java.util.UUID.randomUUID().toString().substring(0, 8);
  }
}
