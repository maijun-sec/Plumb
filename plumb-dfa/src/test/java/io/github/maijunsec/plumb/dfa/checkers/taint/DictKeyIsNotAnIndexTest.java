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
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.github.maijunsec.plumb.dfa.config.ConfigLoader;
import io.github.maijunsec.plumb.dfa.config.EngineConfig;
import io.github.maijunsec.plumb.dfa.engine.DfaEngine;
import io.github.maijunsec.plumb.dfa.engine.FindingReporter;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.tac.frontend.TacFrontend;
import io.github.maijunsec.plumb.tac.frontend.python.PythonTacFrontend;
import io.github.maijunsec.plumb.tac.frontend.sidecar.PythonRuntime;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacProgram;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * CWE-129: a key that names an entry is not a position.
 *
 * <p><b>What was wrong.</b> {@code table[key] = 9}, where {@code table} is a dictionary and {@code
 * key} came from the user, was reported as an unchecked ARRAY INDEX. A dictionary's key is a NAME
 * and not a POSITION, so there is no index that can leave the array -- and CWE-129 says nothing
 * about a mapping.
 *
 * <p><b>Why the key decides.</b> The points-to solver already draws the line: a subscript whose key
 * is a STRING names an entry, and a subscript whose key is an INTEGER names a position. They are
 * different locations. This rule draws the same line, and in Python the line is certain: a list is
 * indexed by integers, so a string key is either a mapping's key or a TypeError, and neither of
 * those is an index.
 *
 * <p><b>Why the side car has to carry the kind.</b> The rule asks whether the key is a string, and
 * the key is a NAME the program bound to a value: {@code key = input()}. The side car knew the
 * value was a string all along -- the call's result was typed -- and the name did not carry the
 * type over. So the name was UNKNOWN, the rule could not say anything, and it reported.
 *
 * <p><b>What the cases claim.</b> The dictionary write and the dictionary read are silent; a LIST
 * written with a string key is silent too, because a string is not a position there either; an
 * INTEGER key is still a position and is reported; a key whose kind the analysis does not know is
 * still a position, because the analysis cannot rule it out; and a Java array is still an array.
 */
@DisplayName("A key that names an entry is not a position")
class DictKeyIsNotAnIndexTest {

  /** The rule under test, by the id it reports under. */
  private static final String RULE = "dfa-taint-unchecked-array-index";

  /** A dictionary written with a key that came from the user. */
  private static final String PYTHON_DICT_WRITE =
      """
      table = {"a": 1}
      key = input()
      table[key] = 9
      """;

  /** The same dictionary, read instead of written. */
  private static final String PYTHON_DICT_READ =
      """
      table = {"a": 1}
      key = input()
      value = table[key]
      print(value)
      """;

  /** A list written with a key that came from the user. */
  private static final String PYTHON_LIST_WRITE =
      """
      items = [1, 2, 3]
      key = input()
      items[key] = 9
      """;

  /** A list written with an INTEGER that came from the user. */
  private static final String PYTHON_LIST_INTEGER_INDEX =
      """
      items = [1, 2, 3]
      index = int(input())
      items[index] = 9
      """;

  /** A key whose kind the analysis cannot work out. */
  private static final String PYTHON_UNKNOWN_KEY =
      """
      def ask():
          return input()

      items = [1, 2, 3]
      items[ask()] = 9
      """;

  /** A Java array written with an index that came from the user. */
  private static final String JAVA_ARRAY_WRITE =
      """
      class Prog {
        void go(int[] items) {
          int index = Integer.parseInt(read());
          items[index] = 9;
        }
        String read() throws Exception {
          return new java.io.BufferedReader(new java.io.InputStreamReader(System.in)).readLine();
        }
      }
      """;

  @TempDir Path tmp;

  @Test
  @DisplayName("Python: the key of a dictionary is not an index")
  void pythonTheKeyOfADictionaryIsNotAnIndex() throws Exception {
    List<Finding> found = scanPython(PYTHON_DICT_WRITE, "dict_write.py");

    assertThat(found)
        .as(
            "the key names an entry of the dictionary, and a name is not a position -- so there is"
                + " no index that can leave the array")
        .isEmpty();
  }

  @Test
  @DisplayName("Python: the key of a dictionary is not an index when it is read")
  void pythonTheKeyOfADictionaryIsNotAnIndexWhenItIsRead() throws Exception {
    List<Finding> found = scanPython(PYTHON_DICT_READ, "dict_read.py");

    assertThat(found)
        .as("reading an entry of the dictionary is not reading past the end of anything")
        .isEmpty();
  }

  @Test
  @DisplayName("Python: a string is not a position in a list either")
  void pythonAStringIsNotAPositionInAListEither() throws Exception {
    List<Finding> found = scanPython(PYTHON_LIST_WRITE, "list_write.py");

    assertThat(found)
        .as(
            "a list is indexed by integers, so a string key is a TypeError -- and a type error is"
                + " not an index that leaves the array")
        .isEmpty();
  }

  @Test
  @DisplayName("Python: an integer key is still a position")
  void pythonAnIntegerKeyIsStillAPosition() throws Exception {
    List<Finding> found = scanPython(PYTHON_LIST_INTEGER_INDEX, "list_integer.py");

    assertThat(found)
        .as("the key is an integer, so it IS a position, and the analysis cannot rule out that it")
        .isNotEmpty();
  }

  @Test
  @DisplayName("Python: a key whose kind is unknown is still a position")
  void pythonAKeyWhoseKindIsUnknownIsStillAPosition() throws Exception {
    List<Finding> found = scanPython(PYTHON_UNKNOWN_KEY, "unknown_key.py");

    assertThat(found)
        .as(
            "the analysis cannot work out what the key holds, so it cannot rule out that the key is"
                + " an integer -- and a position it cannot rule out is a position")
        .isNotEmpty();
  }

  @Test
  @DisplayName("Java: an array is still indexed by an index")
  void javaAnArrayIsStillIndexedByAnIndex() throws Exception {
    List<Finding> found = scanJava(JAVA_ARRAY_WRITE, "ArrayWrite.java");

    assertThat(found)
        .as("a Java array is indexed by an integer, and the index came from outside the program")
        .isNotEmpty();
  }

  /**
   * Runs a Python source through the front end and then through the rule.
   *
   * @param source the source text
   * @param name the file's name
   * @return the findings the rule reported
   */
  private List<Finding> scanPython(String source, String name) throws Exception {
    assumeTrue(PythonRuntime.locate() != null, "the Python front end needs a Python 3 interpreter");
    Path file = tmp.resolve(name);
    Files.writeString(file, source);
    TacFrontend.ParseResult result = new PythonTacFrontend().parse(source, file, null);
    assertThat(result.problems()).as("the source must lower without a problem").isEmpty();
    TacProgram program = new TacProgram(file, "app");
    for (TacFunction function : result.functions()) {
      program.addFunction(function);
    }
    return run(program);
  }

  /**
   * Runs a Java source through the front end and then through the rule.
   *
   * @param source the source text
   * @param name the file's name
   * @return the findings the rule reported
   */
  private List<Finding> scanJava(String source, String name) throws Exception {
    Path file = tmp.resolve(name);
    Files.writeString(file, source);
    TacProgram program =
        new io.github.maijunsec.plumb.tac.translate.TacTranslator(
                new io.github.maijunsec.plumb.parser.JavaSourceParser().parse(file))
            .translate();
    return run(program);
  }

  /**
   * Runs a program through the engine with the rule on and nothing else.
   *
   * @param program the program
   * @return the findings the rule reported
   */
  private static List<Finding> run(TacProgram program) {
    EngineConfig config = ConfigLoader.loadFromClasspath();
    FindingReporter reporter =
        new DfaEngine(config, List.of(new ArrayIndexChecker()), "global", null)
            .runWithGlobalStore(List.of(program), 0);
    List<Finding> out = new ArrayList<>();
    for (Finding finding : reporter.all()) {
      if (RULE.equals(finding.ruleId())) {
        out.add(finding);
      }
    }
    return out;
  }
}
