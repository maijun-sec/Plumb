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

import io.github.maijunsec.plumb.tac.frontend.php.PhpSidecarClient;
import io.github.maijunsec.plumb.tac.frontend.python.PythonSidecarClient;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * A member of a member is a location, and so is a member of a container element.
 *
 * <p><b>Why this claim lives here.</b> A program that logs {@code holder.inner.value} has named a
 * location with TWO steps: first the object {@code holder.inner} reaches, then the member of THAT
 * object. The second step is only a location if the engine can say which object the first step
 * reaches -- and the ways it can reach one are different: the object may be a member written by a
 * constructor, an element pushed into a container, or a PARAMETER the caller passed an object
 * through.
 *
 * <p><b>Why a scan and not a unit test.</b> The question is what the engine concludes about a
 * program, and the two ways of getting it wrong look the same from the outside: "no finding". Only
 * a scan over a real file tells the two apart, and only a scan tells a missing finding from a
 * missing rule.
 *
 * <p><b>What the cases claim.</b> For each language and each of the shapes, a program whose
 * environment value lands in the member of a member (or of an element) and is logged from there.
 * Each claim is paired with the program that holds a constant instead, which MUST stay silent: a
 * fix that made the second step reachable by reporting everything would satisfy the first claim and
 * invent findings.
 *
 * <p><b>The pair that differs in kind.</b> Two of the cases carry an UNTRUSTED value and MUST still
 * stay silent, because the value lands in one member and the sink reads another: the two members of
 * one object are two locations, and a value written into one of them must not reach the other. This
 * is the guard on the other side of the fix -- binding an object to the class that fills it makes
 * every write land on a real object, and from then on the writes have to be told apart.
 */
@DisplayName("A member of a member is a location")
class NestedMemberPathE2ETest {

  /** TypeScript: the environment value lands in a member of a member. */
  private static final String TS_NESTED_MEMBER =
      """
      export class TsDeepInner {
        value: string = '';
      }

      export class TsDeepOuter {
        inner: TsDeepInner = new TsDeepInner();
      }

      export function tsNestedMember(): void {
        const holder = new TsDeepOuter();
        holder.inner.value = process.env.HEADLINE as string;
        console.log(holder.inner.value);
      }
      """;

  /** TypeScript: the same shape with a constant -- the control. */
  private static final String TS_NESTED_MEMBER_CLEAN =
      """
      export class TsFlatInner {
        value: string = '';
      }

      export class TsFlatOuter {
        inner: TsFlatInner = new TsFlatInner();
      }

      export function tsNestedMemberClean(): void {
        const holder = new TsFlatOuter();
        holder.inner.value = 'a constant headline';
        console.log(holder.inner.value);
      }
      """;

  /** TypeScript: the environment value lands in a member of a container element. */
  private static final String TS_ELEMENT_MEMBER =
      """
      export class TsSlotBox {
        value: string = '';
      }

      export function tsElementMember(): void {
        const boxes: TsSlotBox[] = [];
        boxes.push(new TsSlotBox());
        boxes[0].value = process.env.HEADLINE as string;
        console.log(boxes[0].value);
      }
      """;

  /** TypeScript: the same shape with a constant -- the control. */
  private static final String TS_ELEMENT_MEMBER_CLEAN =
      """
      export class TsPlainSlotBox {
        value: string = '';
      }

      export function tsElementMemberClean(): void {
        const boxes: TsPlainSlotBox[] = [];
        boxes.push(new TsPlainSlotBox());
        boxes[0].value = 'a constant headline';
        console.log(boxes[0].value);
      }
      """;

  /** Java: the same shape, where a member is a FIELD rather than a keyed entry. */
  private static final String JAVA_NESTED_MEMBER =
      """
      import java.util.logging.Logger;

      public class JavaNestedMember {

        private static final Logger LOG = Logger.getLogger(JavaNestedMember.class.getName());

        static class DeepInner {
          private String value = "";
        }

        static class DeepOuter {
          private DeepInner inner = new DeepInner();
        }

        public static void logNestedMember() {
          DeepOuter holder = new DeepOuter();
          holder.inner.value = System.getenv("HEADLINE");
          LOG.info(holder.inner.value);
        }
      }
      """;

  /** Java: the same shape with a constant -- the control. */
  private static final String JAVA_NESTED_MEMBER_CLEAN =
      """
      import java.util.logging.Logger;

      public class JavaNestedMemberClean {

        private static final Logger LOG =
            Logger.getLogger(JavaNestedMemberClean.class.getName());

        static class FlatInner {
          private String value = "";
        }

        static class FlatOuter {
          private FlatInner inner = new FlatInner();
        }

        public static void logNestedMemberClean() {
          FlatOuter holder = new FlatOuter();
          holder.inner.value = "a constant headline";
          LOG.info(holder.inner.value);
        }
      }
      """;

  /** Python: the same shape, where the constructor's receiver is `self` -- a PARAMETER. */
  private static final String PY_NESTED_MEMBER =
      """
      import os


      class PyDeepInner:
          def __init__(self):
              self.value = ''


      class PyDeepOuter:
          def __init__(self):
              self.inner = PyDeepInner()


      def py_nested_member():
          holder = PyDeepOuter()
          holder.inner.value = os.environ.get('HEADLINE', '')
          print(holder.inner.value)
      """;

  /** Python: the same shape with a constant -- the control. */
  private static final String PY_NESTED_MEMBER_CLEAN =
      """
      import os


      class PyFlatInner:
          def __init__(self):
              self.value = ''


      class PyFlatOuter:
          def __init__(self):
              self.inner = PyFlatInner()


      def py_nested_member_clean():
          holder = PyFlatOuter()
          holder.inner.value = 'a constant headline'
          print(holder.inner.value)
      """;

  /** Python: the environment value lands in a member of an appended element. */
  private static final String PY_ELEMENT_MEMBER =
      """
      import os


      class PySlotBox:
          def __init__(self):
              self.value = ''


      def py_element_member():
          boxes = []
          boxes.append(PySlotBox())
          boxes[0].value = os.environ.get('HEADLINE', '')
          print(boxes[0].value)
      """;

  /** Python: the same shape with a constant -- the control. */
  private static final String PY_ELEMENT_MEMBER_CLEAN =
      """
      import os


      class PyPlainSlotBox:
          def __init__(self):
              self.value = ''


      def py_element_member_clean():
          boxes = []
          boxes.append(PyPlainSlotBox())
          boxes[0].value = 'a constant headline'
          print(boxes[0].value)
      """;

  /**
   * TypeScript: the environment value lands in ONE member of an object and the sink reads ANOTHER
   * member of the same object.
   */
  private static final String TS_TWO_MEMBERS =
      """
      export class TsTwoMembersInner {
        value: string = '';
      }

      export class TsTwoMembersHolder {
        first: TsTwoMembersInner = new TsTwoMembersInner();
        second: TsTwoMembersInner = new TsTwoMembersInner();
      }

      export function tsTwoMembers(): void {
        const holder = new TsTwoMembersHolder();
        holder.first.value = process.env.HEADLINE as string;
        console.log(holder.second.value);
      }
      """;

  /** Python: the same shape, where the members are ATTRIBUTES. */
  private static final String PY_TWO_MEMBERS =
      """
      import os


      class PyTwoMembersInner:
          def __init__(self):
              self.value = ''


      class PyTwoMembersHolder:
          def __init__(self):
              self.first = PyTwoMembersInner()
              self.second = PyTwoMembersInner()


      def py_two_members():
          holder = PyTwoMembersHolder()
          holder.first.value = os.environ.get('HEADLINE', '')
          print(holder.second.value)
      """;

  /** PHP: the same shape, where the receiver of the constructor is `this`. */
  private static final String PHP_NESTED_MEMBER =
      """
      <?php

      class PhpNestedInner
      {
          public $value = '';
      }

      class PhpNestedOuter
      {
          public $inner;

          public function __construct()
          {
              $this->inner = new PhpNestedInner();
          }
      }

      function php_nested_member()
      {
          $holder = new PhpNestedOuter();
          $holder->inner->value = getenv('HEADLINE');
          error_log($holder->inner->value);
      }
      """;

  /** PHP: the same shape with a constant -- the control. */
  private static final String PHP_NESTED_MEMBER_CLEAN =
      """
      <?php

      class PhpFlatInner
      {
          public $value = '';
      }

      class PhpFlatOuter
      {
          public $inner;

          public function __construct()
          {
              $this->inner = new PhpFlatInner();
          }
      }

      function php_nested_member_clean()
      {
          $holder = new PhpFlatOuter();
          $holder->inner->value = 'a constant headline';
          error_log($holder->inner->value);
      }
      """;

  /** Java: the member of an ARRAY SLOT, where the element was written through an index. */
  private static final String JAVA_ELEMENT_MEMBER =
      """
      import java.util.logging.Logger;

      public class JavaElementMember {

        private static final Logger LOG = Logger.getLogger(JavaElementMember.class.getName());

        static class SlotBox {
          private String value = "";
        }

        public static void logElementMember() {
          SlotBox[] boxes = new SlotBox[1];
          boxes[0] = new SlotBox();
          boxes[0].value = System.getenv("HEADLINE");
          LOG.info(boxes[0].value);
        }
      }
      """;

  /** Java: the same shape with a constant -- the control. */
  private static final String JAVA_ELEMENT_MEMBER_CLEAN =
      """
      import java.util.logging.Logger;

      public class JavaElementMemberClean {

        private static final Logger LOG =
            Logger.getLogger(JavaElementMemberClean.class.getName());

        static class PlainSlotBox {
          private String value = "";
        }

        public static void logElementMemberClean() {
          PlainSlotBox[] boxes = new PlainSlotBox[1];
          boxes[0] = new PlainSlotBox();
          boxes[0].value = "a constant headline";
          LOG.info(boxes[0].value);
        }
      }
      """;

  @Test
  @DisplayName("a TypeScript member of a member is reported")
  void typeScriptMemberOfMemberIsReported() throws Exception {
    assumeTrue(nodeAvailable(), "the TypeScript front end needs Node on the PATH");
    String ndjson = scan("TsNested.ts", TS_NESTED_MEMBER);

    assertThat(ndjson)
        .as(
            "the value passes through two access steps: `holder.inner` names the object the"
                + " constructor filled, and the member of THAT object is the location the sink"
                + " reads")
        .contains("CWE-117");
  }

  @Test
  @DisplayName("a TypeScript member of a member holding a constant stays silent")
  void typeScriptMemberOfMemberConstantStaysSilent() throws Exception {
    assumeTrue(nodeAvailable(), "the TypeScript front end needs Node on the PATH");
    String ndjson = scan("TsNestedClean.ts", TS_NESTED_MEMBER_CLEAN);

    assertThat(ndjson)
        .as(
            "the control for the case above: the member of the member holds a literal, so the"
                + " second access step being reachable must not turn into a finding")
        .doesNotContain("CWE-117");
  }

  @Test
  @DisplayName("a TypeScript member of a pushed element is reported")
  void typeScriptMemberOfElementIsReported() throws Exception {
    assumeTrue(nodeAvailable(), "the TypeScript front end needs Node on the PATH");
    String ndjson = scan("TsElement.ts", TS_ELEMENT_MEMBER);

    assertThat(ndjson)
        .as(
            "the element was pushed in, so the engine has to know which object `boxes[0]` reaches"
                + " -- a push does not say which index it will occupy, so the value is written to"
                + " the container's catch-all cell and the read has to consult it")
        .contains("CWE-117");
  }

  @Test
  @DisplayName("a TypeScript member of a pushed element holding a constant stays silent")
  void typeScriptMemberOfElementConstantStaysSilent() throws Exception {
    assumeTrue(nodeAvailable(), "the TypeScript front end needs Node on the PATH");
    String ndjson = scan("TsElementClean.ts", TS_ELEMENT_MEMBER_CLEAN);

    assertThat(ndjson)
        .as("the control for the case above: the element's member holds a literal")
        .doesNotContain("CWE-117");
  }

  @Test
  @DisplayName("a Java member of a member is reported")
  void javaMemberOfMemberIsReported() throws Exception {
    String ndjson = scan("JavaNested.java", JAVA_NESTED_MEMBER);

    assertThat(ndjson)
        .as(
            "the same shape in Java, where a member is a FIELD: the field the constructor wrote"
                + " is the one the value lands in, so the constructor's receiver has to name the"
                + " object the allocation produced")
        .contains("CWE-117");
  }

  @Test
  @DisplayName("a Java member of a member holding a constant stays silent")
  void javaMemberOfMemberConstantStaysSilent() throws Exception {
    String ndjson = scan("JavaNestedClean.java", JAVA_NESTED_MEMBER_CLEAN);

    assertThat(ndjson)
        .as("the control for the case above: the field of the field holds a literal")
        .doesNotContain("CWE-117");
  }

  @Test
  @DisplayName("a Python member of a member is reported")
  void pythonMemberOfMemberIsReported() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("py_nested.py", PY_NESTED_MEMBER);

    assertThat(ndjson)
        .as(
            "the same shape in Python, where the constructor's receiver is `self` -- the first"
                + " PARAMETER rather than a local -- so the object the constructor filled lands"
                + " on a different kind of variable")
        .contains("CWE-117");
  }

  @Test
  @DisplayName("a Python member of a member holding a constant stays silent")
  void pythonMemberOfMemberConstantStaysSilent() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("py_nested_clean.py", PY_NESTED_MEMBER_CLEAN);

    assertThat(ndjson)
        .as("the control for the case above: the attribute of the attribute holds a literal")
        .doesNotContain("CWE-117");
  }

  @Test
  @DisplayName("a Python member of an appended element is reported")
  void pythonMemberOfElementIsReported() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("py_element.py", PY_ELEMENT_MEMBER);

    assertThat(ndjson)
        .as(
            "the element was appended rather than pushed in, and the two languages spell the"
                + " same act differently -- the engine has to recognise both")
        .contains("CWE-117");
  }

  @Test
  @DisplayName("a Python member of an appended element holding a constant stays silent")
  void pythonMemberOfElementConstantStaysSilent() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("py_element_clean.py", PY_ELEMENT_MEMBER_CLEAN);

    assertThat(ndjson)
        .as("the control for the case above: the element's member holds a literal")
        .doesNotContain("CWE-117");
  }

  @Test
  @DisplayName("two members of one TypeScript object stay two locations")
  void typeScriptTwoMembersOfOneObjectStaySilent() throws Exception {
    assumeTrue(nodeAvailable(), "the TypeScript front end needs Node on the PATH");
    String ndjson = scan("TsTwoMembers.ts", TS_TWO_MEMBERS);

    assertThat(ndjson)
        .as(
            "the value lands in `holder.first.value` and the sink reads `holder.second.value` --"
                + " two members of one object, so two locations. A key that is a STRING names an"
                + " entry and a key that is an INTEGER names a position, and reading the second"
                + " member as the position zero is what made the two the same slot")
        .doesNotContain("CWE-117");
  }

  @Test
  @DisplayName("two members of one Python object stay two locations")
  void pythonTwoMembersOfOneObjectStaySilent() throws Exception {
    assumeTrue(pythonAvailable(), "the Python front end needs a Python 3 interpreter");
    String ndjson = scan("py_two_members.py", PY_TWO_MEMBERS);

    assertThat(ndjson)
        .as("the control for the case above: the two attributes are two locations")
        .doesNotContain("CWE-117");
  }

  @Test
  @DisplayName("a PHP member of a member is reported")
  void phpMemberOfMemberIsReported() throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs its sidecar and Node on the PATH");
    String ndjson = scan("PhpNestedMember.php", PHP_NESTED_MEMBER);

    assertThat(ndjson)
        .as(
            "the same shape in PHP, where the receiver of the constructor is `this` -- and where"
                + " `this` has to be declared as a local of the method. Without the declaration the"
                + " engine had no receiver to bind, so the constructor's write landed on no"
                + " object and the member of that member was not a location")
        .contains("CWE-117");
  }

  @Test
  @DisplayName("a PHP member of a member holding a constant stays silent")
  void phpMemberOfMemberConstantStaysSilent() throws Exception {
    assumeTrue(phpAvailable(), "the PHP front end needs its sidecar and Node on the PATH");
    String ndjson = scan("PhpNestedMemberClean.php", PHP_NESTED_MEMBER_CLEAN);

    assertThat(ndjson)
        .as("the control for the case above: the member of the member holds a literal")
        .doesNotContain("CWE-117");
  }

  @Test
  @DisplayName("a Java member of an array slot is reported")
  void javaMemberOfElementIsReported() throws Exception {
    String ndjson = scan("JavaElement.java", JAVA_ELEMENT_MEMBER);

    assertThat(ndjson)
        .as(
            "the element was WRITTEN through an index rather than pushed in: `boxes[0] = new"
                + " SlotBox()`. The engine has to know which object `boxes[0]` reaches here too")
        .contains("CWE-117");
  }

  @Test
  @DisplayName("a Java member of an array slot holding a constant stays silent")
  void javaMemberOfElementConstantStaysSilent() throws Exception {
    String ndjson = scan("JavaElementClean.java", JAVA_ELEMENT_MEMBER_CLEAN);

    assertThat(ndjson)
        .as("the control for the case above: the slot's member holds a literal")
        .doesNotContain("CWE-117");
  }

  /**
   * Runs a scan over one source file, with everything but the taint checkers on.
   *
   * @param fileName the file's name -- its extension selects the front end
   * @param source the source text
   * @return the NDJSON the scan produced
   */
  private static String scan(String fileName, String source) throws Exception {
    Path dir = Files.createTempDirectory("plumb-nested-member-path");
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

  /** Whether the TypeScript front end can run here. */
  private static boolean nodeAvailable() {
    return io.github.maijunsec.plumb.tac.frontend.sidecar.NodeRuntime.locate() != null;
  }

  /** Whether the PHP front end can run here. */
  private static boolean phpAvailable() {
    return PhpSidecarClient.locateScript(null) != null && PhpSidecarClient.locateNode() != null;
  }

  /** Deletes a directory tree, best effort. */
  private static void deleteRecursively(Path root) {
    try (var walk = Files.walk(root)) {
      List<Path> paths = walk.sorted(Comparator.reverseOrder()).toList();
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
