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
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * A lambda body is code, and a project of many files must analyse all of them.
 *
 * <h2>Why this test exists</h2>
 *
 * <p>A lambda body is lowered to a synthetic function, and the merge of several files keys a
 * function on {@code "<enclosing class> :: <signature>"}. The lambda carried NO enclosing class, so
 * its key was the bare signature -- and the signature's name is a per-FILE counter, so the first
 * lambda of every file was called {@code lambda$0}. Every file's first lambda wanted the same key,
 * and the merge kept one of them and dropped the rest.
 *
 * <p>So the number of files that carried a lambda decided how many lambda bodies the analysis saw:
 * a project of two files saw ONE of the two bodies, and the file whose body was dropped was
 * reported clean. A file that runs an untrusted value into a command inside a lambda is a finding
 * the tool cannot make -- and the report says the file is clean.
 *
 * <p>The measured cost on the Java corpus was 225 dropped lambda bodies across six suites, ten of
 * them holding a sink.
 */
@DisplayName("Java: every file's lambda body reaches the analysis")
class LambdaBodyIsAnalysedTest {

  @TempDir Path tmp;

  /**
   * A class whose lambda runs the environment into a command.
   *
   * <p>The value is CAPTURED by the lambda, which is what puts it inside the lambda's body: a
   * compiler lowers a capture into a parameter of the lowered function, and the lowering here does
   * the same.
   */
  private static String sourceIn(String packageName) {
    return "package "
        + packageName
        + ";\n\n"
        + "public class Helper {\n"
        + "  void run() throws Exception {\n"
        + "    String input = System.getenv(\"PATH\");\n"
        + "    java.util.function.Consumer<String> c = s -> { Runtime.getRuntime().exec(input);"
        + " };\n"
        + "    c.accept(input);\n"
        + "  }\n"
        + "}\n";
  }

  @Test
  @DisplayName("two files with a lambda each are both reported")
  void twoFilesWithALambdaEachAreBothReported() throws Exception {
    List<String> findings = run(sourceIn("alpha"), sourceIn("beta"));

    assertThat(findings)
        .as(
            "the two files declare the same lambda name and the same signature, so only the"
                + " declaring class tells them apart -- without it one body is dropped and one"
                + " file is reported clean while it runs a command")
        .hasSize(2);
    assertThat(findings)
        .as("each file's own body is the one reported")
        .anySatisfy(f -> assertThat(f).contains("alpha"))
        .anySatisfy(f -> assertThat(f).contains("beta"));
  }

  @Test
  @DisplayName("one file with a lambda is reported")
  void oneFileWithALambdaIsReported() throws Exception {
    List<String> findings = run(sourceIn("alpha"));

    assertThat(findings)
        .as("the lambda body holds the command, and the value it runs comes from the environment")
        .hasSize(1);
    assertThat(findings.get(0)).contains("command-injection");
  }

  /**
   * Run the engine over the files and report the findings, one line each.
   *
   * @param sources the sources to analyse
   * @return the findings, sorted
   */
  private List<String> run(String... sources) throws Exception {
    List<TacProgram> programs = new ArrayList<>();
    for (String source : sources) {
      // The directory is named after the package, so a finding's file says which file it came
      // from.
      String pkg = source.substring("package ".length(), source.indexOf(';')).trim();
      Path dir = tmp.resolve(pkg);
      Files.createDirectories(dir);
      Path file = dir.resolve("Helper.java");
      Files.writeString(file, source);
      ParsedSource parsed = new JavaSourceParser().parse(file);
      programs.add(new TacTranslator(parsed).translate());
    }
    java.util.function.Supplier<List<DfaChecker>> factory =
        () -> List.of(new CommandInjectionChecker());
    FindingReporter reporter =
        new DfaEngine(
                ConfigLoader.loadFromClasspath(),
                List.of(new CommandInjectionChecker()),
                "global",
                null,
                0,
                factory)
            .runWithGlobalStore(programs, 0);
    List<String> out = new ArrayList<>();
    for (Finding f : reporter.all()) {
      out.add(f.ruleId() + "@" + f.file() + ":" + f.line());
    }
    out.sort(String::compareTo);
    return out;
  }
}
