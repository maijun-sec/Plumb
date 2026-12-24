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
 * A class that extends a base class AND implements an interface inherits from both.
 *
 * <p><b>Why a scan and not a unit test.</b> The question is what the engine concludes about a
 * program, and the two ways of getting it wrong look the same from the outside -- "no finding".
 * Only a scan over a real file tells whether the front end's KEYS and the engine's KEYS are the
 * same keys, and whether the hierarchy the front end reports is the hierarchy the engine walks.
 *
 * <p><b>What the defect was.</b> The hierarchy table holds ONE parent per class -- the class it
 * extends -- and the upward walks followed that single chain. A class that extends a class AND
 * implements an interface has TWO supertypes and one slot, so the interface was on no chain the
 * walk could follow: the method the interface declares was invisible, the lookup fell through to
 * the bare key, and the value that method returned never reached the caller's sink.
 *
 * <p><b>What the cases claim.</b> One program per shape, each with the tainted body in the
 * supertype that the parent slot does NOT name:
 *
 * <ul>
 *   <li>the receiver's static type is the CLASS, and the class extends a base and implements an
 *       interface whose default method returns the environment -- the interface edge is the only
 *       way to that body;
 *   <li>the same hierarchy, but the receiver's static type is the INTERFACE -- the parent slot does
 *       not name it either, but the walk starts from the interface itself;
 *   <li>the class has NO base class, so the interface is the only supertype and the parent slot
 *       names it -- the control for the case above;
 *   <li>the base class implements the interface and declares the tainted body -- the parent slot
 *       names the base, so the old chain reached it, and the case keeps that honest;
 *   <li>the Python shape of the first case: a class whose SECOND base declares the tainted body,
 *       which the side car reports as an interface;
 *   <li>the Python control: the FIRST base declares it, so the old chain reached it.
 * </ul>
 *
 * <p><b>The shape of the fixture matters.</b> An unrelated class declares a method of the same name
 * in every case, so the key that names no class holds more than one method and the engine publishes
 * nothing under it: the answer has to come from the hierarchy, or there is no answer.
 */
@DisplayName("A class that extends a base and implements an interface inherits from both")
class InterfaceGraphDispatchE2ETest {

  /** The rule under test, by the id the NDJSON carries. */
  private static final String RULE = "dfa-taint-command-injection";

  /**
   * The receiver's static type is the CLASS, and the class extends a base AND implements an
   * interface whose default method returns the environment.
   *
   * <p>The parent slot names the base, so only the interface edge names the class that declares the
   * method that runs.
   */
  private static final String JAVA_CLASS_RECEIVER =
      """
      import java.io.IOException;

      public class DispatchInterface {
        interface Runner {
          default String run() {
            return System.getenv("CMD");
          }
        }

        static class Base {
        }

        static class Impl extends Base implements Runner {
        }

        static class Alpha {
          String run() {
            return "safe";
          }
        }

        static void handle(Impl impl) {
          try {
            Runtime.getRuntime().exec(impl.run());
          } catch (IOException ignored) {
          }
        }

        public static void main(String[] args) {}
      }
      """;

  /**
   * The same hierarchy, but the receiver's static type is the INTERFACE.
   *
   * <p>The walk starts from the interface itself, so the parent slot never mattered here.
   */
  private static final String JAVA_INTERFACE_RECEIVER =
      """
      import java.io.IOException;

      public class DispatchInterfaceTyped {
        interface Runner {
          default String run() {
            return System.getenv("CMD");
          }
        }

        static class Base {
        }

        static class Impl extends Base implements Runner {
        }

        static class Alpha {
          String run() {
            return "safe";
          }
        }

        static void handle(Runner runner) {
          try {
            Runtime.getRuntime().exec(runner.run());
          } catch (IOException ignored) {
          }
        }

        public static void main(String[] args) {}
      }
      """;

  /**
   * The class has NO base class, so the interface is the only supertype and the parent slot names
   * it.
   *
   * <p>This is the control for the case above: it was already reported, and it has to stay
   * reported.
   */
  private static final String JAVA_NO_BASE =
      """
      import java.io.IOException;

      public class DispatchInterfaceOnly {
        interface Runner {
          default String run() {
            return System.getenv("CMD");
          }
        }

        static class Impl implements Runner {
        }

        static class Alpha {
          String run() {
            return "safe";
          }
        }

        static void handle(Impl impl) {
          try {
            Runtime.getRuntime().exec(impl.run());
          } catch (IOException ignored) {
          }
        }

        public static void main(String[] args) {}
      }
      """;

  /**
   * The base class implements the interface and declares the tainted body, and the class extends
   * the base.
   *
   * <p>The parent slot names the base, so the chain the old walk followed already reached the body.
   * This case keeps that honest.
   */
  private static final String JAVA_BASE_IMPLEMENTS =
      """
      import java.io.IOException;

      public class DispatchBaseImplements {
        interface Runner {
          String run();
        }

        static class Base implements Runner {
          public String run() {
            return System.getenv("CMD");
          }
        }

        static class Impl extends Base {
        }

        static class Alpha {
          String run() {
            return "safe";
          }
        }

        static void handle(Impl impl) {
          try {
            Runtime.getRuntime().exec(impl.run());
          } catch (IOException ignored) {
          }
        }

        public static void main(String[] args) {}
      }
      """;

  /**
   * The Python shape: a class whose SECOND base declares the tainted body.
   *
   * <p>The side car reports the first base as the superclass and the rest as interfaces, so the
   * parent slot names the first base and only the interface edge names the class that declares the
   * method that runs.
   */
  private static final String PYTHON_SECOND_BASE =
      """
      import os


      class Runner:
          def run(self):
              return os.environ.get('CMD')


      class Base:
          pass


      class Impl(Base, Runner):
          pass


      class Alpha:
          def run(self):
              return 'safe'


      def handle(impl: Impl):
          os.system(impl.run())
      """;

  /**
   * The Python control: the FIRST base declares the tainted body, so the chain the old walk
   * followed already reached it.
   */
  private static final String PYTHON_FIRST_BASE =
      """
      import os


      class Runner:
          def run(self):
              return os.environ.get('CMD')


      class Base(Runner):
          pass


      class Impl(Base):
          pass


      class Alpha:
          def run(self):
              return 'safe'


      def handle(impl: Impl):
          os.system(impl.run())
      """;

  @Test
  @DisplayName("the interface's method is the one that runs when the receiver is the class")
  void theInterfacesMethodIsTheOneThatRunsWhenTheReceiverIsTheClass() throws Exception {
    String ndjson = scan("DispatchInterface.java", JAVA_CLASS_RECEIVER);

    assertThat(ndjson)
        .as(
            "the receiver's static type is the class, and the class extends a base and implements"
                + " an interface -- so the method it inherits may be the base's or the interface's,"
                + " and only the interface's returns the environment")
        .contains(RULE);
    assertThat(ndjson).contains("CWE-78");
  }

  @Test
  @DisplayName("the interface's method is the one that runs when the receiver is the interface")
  void theInterfacesMethodIsTheOneThatRunsWhenTheReceiverIsTheInterface() throws Exception {
    String ndjson = scan("DispatchInterfaceTyped.java", JAVA_INTERFACE_RECEIVER);

    assertThat(ndjson)
        .as(
            "the receiver's static type is the interface, and the interface's method returns the"
                + " environment -- so the value it returns reaches the command")
        .contains(RULE);
  }

  @Test
  @DisplayName("the interface's method is the one that runs when there is no base class")
  void theInterfacesMethodIsTheOneThatRunsWhenThereIsNoBaseClass() throws Exception {
    String ndjson = scan("DispatchInterfaceOnly.java", JAVA_NO_BASE);

    assertThat(ndjson)
        .as(
            "the interface is the class's only supertype, so the parent slot names it -- this case"
                + " was already reported and has to stay reported")
        .contains(RULE);
  }

  @Test
  @DisplayName(
      "the base class's method is the one that runs when the base implements the interface")
  void theBaseClasssMethodIsTheOneThatRunsWhenTheBaseImplementsTheInterface() throws Exception {
    String ndjson = scan("DispatchBaseImplements.java", JAVA_BASE_IMPLEMENTS);

    assertThat(ndjson)
        .as(
            "the base class implements the interface and declares the method, and the parent slot"
                + " names the base -- so the old chain reached it, and it has to keep reaching it")
        .contains(RULE);
  }

  @Test
  @DisplayName("the second base's method is the one that runs")
  void theSecondBasesMethodIsTheOneThatRuns() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("dispatch_second_base.py", PYTHON_SECOND_BASE);

    assertThat(ndjson)
        .as(
            "the class's first base is the parent the slot names and its second base is the one"
                + " that declares the method -- so only the interface edge leads to the body that"
                + " returns the environment")
        .contains(RULE);
  }

  @Test
  @DisplayName("the first base's method is the one that runs")
  void theFirstBasesMethodIsTheOneThatRuns() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("dispatch_first_base.py", PYTHON_FIRST_BASE);

    assertThat(ndjson)
        .as(
            "the control for the case above: the first base declares the method, so the chain the"
                + " old walk followed already reached it")
        .contains(RULE);
  }

  /**
   * Runs a scan over one source file, with everything but the taint checkers on.
   *
   * @param fileName the file's name -- its extension selects the front end
   * @param source the source text
   * @return the NDJSON the scan produced
   */
  private static String scan(String fileName, String source) throws Exception {
    Path dir = Files.createTempDirectory("plumb-interface-graph-dispatch");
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
