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

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * A call on a base-class reference runs the subclass's method.
 *
 * <p><b>Why a scan and not a unit test.</b> The question is what the engine concludes about a
 * program, and the two ways of getting it wrong look the same from the outside -- "no finding". A
 * unit test over hand-built IR would answer a different question: whether the checker reacts to an
 * instruction it was handed. Only a scan over a real file tells whether the front end's KEYS and
 * the engine's KEYS are the same keys, and that is the whole question here.
 *
 * <p><b>What the defect was.</b> The call named the receiver's STATIC type, and the summary lookup
 * asked under that type alone. A subclass that overrides the method runs its OWN body, so the value
 * that reaches the caller is the subclass's, and the base class's summary said nothing about it.
 *
 * <p><b>What the cases claim.</b> Four programs that differ in one thing each:
 *
 * <ul>
 *   <li>the receiver is a subclass instance -- the subclass's method runs, and its taint reaches
 *       the command;
 *   <li>the receiver is a middle class whose GRANDchild is the tainted one -- the grandchild's
 *       method cannot run, because the object is not a grandchild;
 *   <li>the same program with the grandchild as the receiver -- the grandchild's method runs, and
 *       the taint reaches the command, which is what keeps the previous case honest;
 *   <li>an unrelated class that shares the method's name -- a call cannot reach it, so its taint is
 *       not part of the answer.
 * </ul>
 */
@DisplayName("A call on a base-class reference runs the subclass's method")
class JavaVirtualDispatchE2ETest {

  /** The rule under test, by the id the NDJSON carries. */
  private static final String RULE = "dfa-taint-command-injection";

  /**
   * The static type is the base class, the object is the subclass, and the subclass's method
   * returns the environment.
   *
   * <p>The unrelated class is what makes this a witness: two classes declare a method of the same
   * name, so the key that names no class holds both of them and is not published at all. Without it
   * the bare key could answer the lookup on its own.
   */
  private static final String JAVA_SUBCLASS =
      """
      import java.io.IOException;

      public class DispatchSubclass {
        static class Base {
          String run() {
            return "safe";
          }
        }

        static class Child extends Base {
          @Override
          String run() {
            return System.getenv("CMD");
          }
        }

        static class Alpha {
          String run() {
            return "safe";
          }
        }

        static void handle() {
          Base base = new Child();
          try {
            Runtime.getRuntime().exec(base.run());
          } catch (IOException ignored) {
          }
        }

        public static void main(String[] args) {}
      }
      """;

  /**
   * The static type is the base class, the object is the MIDDLE class, and the tainted method is
   * the grandchild's.
   *
   * <p>The object is not a grandchild, so the grandchild's method is not the one that runs.
   */
  private static final String JAVA_GRANDCHILD =
      """
      import java.io.IOException;

      public class DispatchGrandchild {
        static class Base {
          String run() {
            return "safe";
          }
        }

        static class Middle extends Base {
          @Override
          String run() {
            return "safe";
          }
        }

        static class Leaf extends Middle {
          @Override
          String run() {
            return System.getenv("CMD");
          }
        }

        static void handle() {
          Base base = new Middle();
          try {
            Runtime.getRuntime().exec(base.run());
          } catch (IOException ignored) {
          }
        }

        public static void main(String[] args) {}
      }
      """;

  /** The control for the case above: the same program, but the receiver IS the grandchild. */
  private static final String JAVA_GRANDCHILD_AS_RECEIVER =
      """
      import java.io.IOException;

      public class DispatchLeaf {
        static class Base {
          String run() {
            return "safe";
          }
        }

        static class Middle extends Base {
          @Override
          String run() {
            return "safe";
          }
        }

        static class Leaf extends Middle {
          @Override
          String run() {
            return System.getenv("CMD");
          }
        }

        static void handle() {
          Base base = new Leaf();
          try {
            Runtime.getRuntime().exec(base.run());
          } catch (IOException ignored) {
          }
        }

        public static void main(String[] args) {}
      }
      """;

  /**
   * The unrelated class: it shares the method's name and returns the environment, but it does not
   * inherit from the base class, so a call on a base-class reference cannot reach it.
   *
   * <p>The clean subclass is there on purpose. Without ANY inheritance the class-hierarchy table
   * comes out empty, and an empty table makes the dispatch step return before it dispatches
   * anything -- so the case would read the same in every broken variant and would witness nothing.
   */
  private static final String JAVA_UNRELATED =
      """
      import java.io.IOException;

      public class DispatchUnrelated {
        static class Base {
          String run() {
            return "safe";
          }
        }

        static class Middle extends Base {
          @Override
          String run() {
            return "safe";
          }
        }

        static class Alpha {
          String run() {
            return System.getenv("CMD");
          }
        }

        static void handle() {
          Base base = new Base();
          try {
            Runtime.getRuntime().exec(base.run());
          } catch (IOException ignored) {
          }
        }

        public static void main(String[] args) {}
      }
      """;

  @Test
  @DisplayName("the subclass's method is the one that runs")
  void theSubclasssMethodIsTheOneThatRuns() throws Exception {
    String ndjson = scan("DispatchSubclass.java", JAVA_SUBCLASS);

    assertThat(ndjson)
        .as(
            "the receiver's static type is the base class, but the object is the subclass, and the"
                + " subclass's method is the body that runs -- so the value it returns reaches the"
                + " command")
        .contains(RULE);
    assertThat(ndjson).contains("CWE-78");
  }

  @Test
  @DisplayName("a grandchild's method does not run for a middle-class object")
  void aGrandchildsMethodDoesNotRunForAMiddleClassObject() throws Exception {
    String ndjson = scan("DispatchGrandchild.java", JAVA_GRANDCHILD);

    assertThat(ndjson)
        .as(
            "the object is a Middle, so the Middle's method runs and the Leaf's method -- the one"
                + " that returns the environment -- is not the body that runs")
        .doesNotContain(RULE);
  }

  @Test
  @DisplayName("the grandchild's method runs when the object is the grandchild")
  void theGrandchildsMethodRunsWhenTheObjectIsTheGrandchild() throws Exception {
    String ndjson = scan("DispatchLeaf.java", JAVA_GRANDCHILD_AS_RECEIVER);

    assertThat(ndjson)
        .as(
            "the control for the case above: the same program with the grandchild as the receiver,"
                + " so the grandchild's method runs and its taint reaches the command")
        .contains(RULE);
  }

  @Test
  @DisplayName("a class that does not inherit is not part of the dispatch")
  void aClassThatDoesNotInheritIsNotPartOfTheDispatch() throws Exception {
    String ndjson = scan("DispatchUnrelated.java", JAVA_UNRELATED);

    assertThat(ndjson)
        .as(
            "the Alpha class shares the method's name and returns the environment, but it does not"
                + " inherit from the base class, so the call on a base-class reference cannot reach"
                + " it")
        .doesNotContain(RULE);
  }

  /**
   * Runs a scan over one source file, with everything but the taint checkers on.
   *
   * @param fileName the file's name -- its extension selects the front end
   * @param source the source text
   * @return the NDJSON the scan produced
   */
  private static String scan(String fileName, String source) throws Exception {
    Path dir = Files.createTempDirectory("plumb-java-virtual-dispatch");
    Path input = dir.resolve(fileName);
    Files.writeString(input, source);
    Path outFile = dir.resolve("out.ndjson");
    try {
      ScanConfig cfg = new ScanConfig();
      cfg.inputs.add(input);
      cfg.outputPath = outFile;
      cfg.outputFormat = ScanConfig.OutputFormat.NDJSON;
      // Every check family is off except the taint one these claims are about. The families are
      // switched off by NAME rather than one flag at a time, because a flag added later defaults
      // to ON: a style rule that fires on the fixture would put a CWE of its own in the NDJSON,
      // and the claim would be reading somebody else's finding.
      for (var field : cfg.getClass().getFields()) {
        if (field.getType() == boolean.class && field.getName().startsWith("run")) {
          field.setBoolean(cfg, false);
        }
      }
      cfg.runTaint = true;
      int rc = new ScanRunner(cfg).run();
      assertThat(rc).as("the scan must succeed").isEqualTo(0);
      return Files.exists(outFile) ? Files.readString(outFile) : "";
    } finally {
      deleteRecursively(dir);
    }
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
