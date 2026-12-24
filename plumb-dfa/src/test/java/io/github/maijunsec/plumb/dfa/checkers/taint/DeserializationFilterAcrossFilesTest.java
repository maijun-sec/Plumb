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
 * A JEP-290 filter is recognised per BODY, and a body is named by the class that declares it.
 *
 * <h2>Why this test exists</h2>
 *
 * <p>The deserialization-filter tracker answers one question about a lambda filter: "can this
 * lambda's body return {@code REJECTED}?" The answer decides whether the filter is the shipped
 * mitigation, and a mitigation silences the CWE-502 finding.
 *
 * <p>The tracker used to ask the question BY NAME. A lambda's name is a per-FILE counter -- the
 * translator numbers one file's lambdas {@code lambda$0}, {@code lambda$1}, ... -- so the first
 * lambda of every file of a directory is called {@code lambda$0}. A project of two files therefore
 * holds two bodies named {@code lambda$0}, and an index keyed by that name merges their answers: if
 * ONE of them can reject, every {@code lambda$0} looks like it can reject.
 *
 * <p>The consequence is a MISSED FINDING and it is silent. A permissive filter -- one that only
 * ever returns ALLOWED or UNDECIDED, and so restricts nothing -- is taken for the shipped
 * mitigation, the gadget classes still reach their constructors, and the report says the file is
 * clean. The other file's strict filter is what put it there.
 *
 * <p>The identity that does NOT merge is the qualified one: the class that declares the lambda,
 * plus the lambda's name. The translator writes that class into the lambda's own function AND into
 * the call site, so the tracker can ask the body the question, not the name.
 *
 * <p>This test pins the two directions at once, because a tracker that simply stopped recognising
 * filters would pass the permissive case and fail the strict one:
 *
 * <ul>
 *   <li>the file whose filter can REJECT is not reported -- the mitigation is honoured;
 *   <li>the file whose filter cannot reject IS reported -- the mitigation is not invented.
 * </ul>
 */
@DisplayName("Java: a JEP-290 filter is recognised per body, not per name")
class DeserializationFilterAcrossFilesTest {

  private static final String RULE_ID = "dfa-taint-unsafe-deserialize";

  /** The status a filter that REFUSES a class returns. */
  private static final String REJECTS = "REJECTED";

  /** The status a filter that only allows returns -- it restricts nothing. */
  private static final String ALLOWS_ONLY = "UNDECIDED";

  @TempDir Path tmp;

  @Test
  @DisplayName("a strict filter in one file does not silence a permissive filter in another")
  void aStrictFilterDoesNotSilenceAnotherFile() throws Exception {
    List<String> findings =
        run(
            sourceIn("alpha", "StrictFilter", REJECTS),
            sourceIn("beta", "PermissiveFilter", ALLOWS_ONLY));

    assertThat(findings)
        .as(
            "the two files' lambdas share the name lambda$0, and a tracker that asks by name"
                + " hears the strict body's answer for both: the permissive filter restricts"
                + " nothing, so its finding must stand")
        .hasSize(1);
    assertThat(findings.get(0))
        .as("the finding is the permissive file's, not the strict file's")
        .contains("beta");
  }

  @Test
  @DisplayName("a permissive filter alone is reported")
  void aPermissiveFilterAloneIsReported() throws Exception {
    List<String> findings = run(sourceIn("beta", "PermissiveFilter", ALLOWS_ONLY));

    assertThat(findings).as("a filter that only allows restricts nothing").hasSize(1);
  }

  @Test
  @DisplayName("a strict filter alone is not reported")
  void aStrictFilterAloneIsNotReported() throws Exception {
    List<String> findings = run(sourceIn("alpha", "StrictFilter", REJECTS));

    assertThat(findings).as("a filter that can REJECT is the shipped mitigation").isEmpty();
  }

  /**
   * A class whose filter ends in the given status.
   *
   * @param pkg the package the class is declared in
   * @param className the class's name
   * @param finalStatus the status the filter returns for a class it does not allow
   * @return the source
   */
  private static String sourceIn(String pkg, String className, String finalStatus) {
    return "package "
        + pkg
        + ";\n\n"
        + "import java.io.ByteArrayInputStream;\n"
        + "import java.io.ObjectInputFilter;\n"
        + "import java.io.ObjectInputStream;\n\n"
        + "public class "
        + className
        + " {\n"
        + "  public Object read(byte[] payload) throws Exception {\n"
        + "    ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(payload));\n"
        + "    ois.setObjectInputFilter(info -> {\n"
        + "      if (info.serialClass() == null) {\n"
        + "        return ObjectInputFilter.Status.UNDECIDED;\n"
        + "      }\n"
        + "      String name = info.serialClass().getName();\n"
        + "      if (name.startsWith(\"com.example.safe.\")) {\n"
        + "        return ObjectInputFilter.Status.ALLOWED;\n"
        + "      }\n"
        + "      return ObjectInputFilter.Status."
        + finalStatus
        + ";\n"
        + "    });\n"
        + "    return ois.readObject();\n"
        + "  }\n"
        + "}\n";
  }

  /**
   * The class a source declares.
   *
   * <p>Read off the source rather than passed alongside it, so the file the source is written to is
   * named after the class it declares -- the name a Java reader would expect.
   *
   * @param source the source
   * @return the declared class's simple name
   */
  private static String classNameOf(String source) {
    int at = source.indexOf("public class ");
    if (at < 0) {
      throw new IllegalArgumentException("the source declares no public class");
    }
    at += "public class ".length();
    int end = at;
    while (end < source.length()) {
      char c = source.charAt(end);
      if (!Character.isLetterOrDigit(c) && c != '_') {
        break;
      }
      end++;
    }
    return source.substring(at, end);
  }

  /**
   * Run the engine over the sources and report the findings, one line each.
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
      Path file = dir.resolve(classNameOf(source) + ".java");
      Files.writeString(file, source);
      ParsedSource parsed = new JavaSourceParser().parse(file);
      programs.add(new TacTranslator(parsed).translate());
    }
    FindingReporter reporter =
        new DfaEngine(
                ConfigLoader.loadFromClasspath(),
                List.of(new UnsafeDeserializationChecker()),
                "global",
                null)
            .runWithGlobalStore(programs, 0);
    List<String> out = new ArrayList<>();
    for (Finding f : reporter.all()) {
      if (RULE_ID.equals(f.ruleId())) {
        out.add(f.ruleId() + "@" + f.file() + ":" + f.line());
      }
    }
    out.sort(String::compareTo);
    return out;
  }
}
