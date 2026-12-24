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
 * CWE-129: a mapping is not a sequence, so its key is not a position.
 *
 * <p><b>What was wrong.</b> A dictionary written with an INTEGER key that came from the user was
 * reported as an unchecked ARRAY INDEX. A dictionary's key names an ENTRY and not a POSITION, so
 * there is no index that can leave anything -- and CWE-129 says nothing about a mapping.
 *
 * <p><b>Why the key's kind was not enough.</b> The rule already asks whether the key is a string,
 * and a string key is a name. An INTEGER key is a different question: an integer key names an entry
 * of a dictionary just as well as a string one does. What tells the two apart is the CONTAINER: a
 * list is indexed by position, a dictionary is not.
 *
 * <p><b>Why the container's kind has to be carried.</b> The TAC has no MAPPING kind, and adding one
 * would mean changing the wire protocol and every side car. A dictionary is a CLASS instead --
 * which is what it IS: a reference to an object, and not an array -- so the side car says the name
 * holds a mapping and the rule asks the container.
 *
 * <p><b>What the cases claim.</b> The dictionary written with an integer key is silent, and so is
 * the dictionary the constructor makes and the dictionary read instead of written. A LIST written
 * with an integer key is still reported, because a list IS indexed by position. A container whose
 * kind could not be worked out is still reported, because a position the analysis cannot rule out
 * is a position. A TEXT is still reported, because a string is a sequence too. And a Java array is
 * still an array.
 */
@DisplayName("A mapping is not a sequence, so its key is not a position")
class MappingIsNotASequenceTest {

  /** The rule under test, by the id it reports under. */
  private static final String RULE = "dfa-taint-unchecked-array-index";

  /** A dictionary written with an INTEGER that came from the user. */
  private static final String PYTHON_DICT_INTEGER_KEY =
      """
      table = {1: "a"}
      key = int(input())
      table[key] = 9
      """;

  /** The same dictionary, made by the constructor. */
  private static final String PYTHON_CONSTRUCTED_DICT_INTEGER_KEY =
      """
      table = dict()
      key = int(input())
      table[key] = 9
      """;

  /** The same dictionary, read instead of written. */
  private static final String PYTHON_DICT_INTEGER_KEY_READ =
      """
      table = {1: "a"}
      key = int(input())
      value = table[key]
      print(value)
      """;

  /** A list written with an INTEGER that came from the user. */
  private static final String PYTHON_LIST_INTEGER_INDEX =
      """
      items = [1, 2, 3]
      index = int(input())
      items[index] = 9
      """;

  /** A container whose kind the analysis cannot work out. */
  private static final String PYTHON_UNKNOWN_CONTAINER =
      """
      def store(table):
          key = int(input())
          table[key] = 9
      """;

  /** A text indexed by an INTEGER that came from the user. */
  private static final String PYTHON_TEXT_INTEGER_INDEX =
      """
      text = "abc"
      index = int(input())
      value = text[index]
      print(value)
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
  @DisplayName("Python: the integer key of a dictionary is not an index")
  void pythonTheIntegerKeyOfADictionaryIsNotAnIndex() throws Exception {
    List<Finding> found = scanPython(PYTHON_DICT_INTEGER_KEY, "dict_integer_key.py");

    assertThat(found)
        .as(
            "the container is a mapping, so the key names an entry -- and an entry is not a"
                + " position, so there is no index that can leave anything")
        .isEmpty();
  }

  @Test
  @DisplayName("Python: the integer key of a constructed dictionary is not an index")
  void pythonTheIntegerKeyOfAConstructedDictionaryIsNotAnIndex() throws Exception {
    List<Finding> found = scanPython(PYTHON_CONSTRUCTED_DICT_INTEGER_KEY, "constructed_dict.py");

    assertThat(found)
        .as("the constructor makes a dictionary, and a dictionary is a mapping and not a sequence")
        .isEmpty();
  }

  @Test
  @DisplayName("Python: the integer key of a dictionary is not an index when it is read")
  void pythonTheIntegerKeyOfADictionaryIsNotAnIndexWhenItIsRead() throws Exception {
    List<Finding> found = scanPython(PYTHON_DICT_INTEGER_KEY_READ, "dict_integer_read.py");

    assertThat(found)
        .as("reading an entry of the mapping is not reading past the end of anything")
        .isEmpty();
  }

  @Test
  @DisplayName("Python: an integer index in a list is still an index")
  void pythonAnIntegerIndexInAListIsStillAnIndex() throws Exception {
    List<Finding> found = scanPython(PYTHON_LIST_INTEGER_INDEX, "list_integer.py");

    assertThat(found)
        .as("a list IS indexed by position, and the index came from outside the program")
        .isNotEmpty();
  }

  @Test
  @DisplayName("Python: a container whose kind is unknown is still indexed by position")
  void pythonAContainerWhoseKindIsUnknownIsStillIndexedByPosition() throws Exception {
    List<Finding> found = scanPython(PYTHON_UNKNOWN_CONTAINER, "unknown_container.py");

    assertThat(found)
        .as(
            "the analysis cannot work out whether the container is a mapping or a sequence, so it"
                + " cannot rule out that the key is a position -- and a position it cannot rule out"
                + " is a position")
        .isNotEmpty();
  }

  @Test
  @DisplayName("Python: an integer index in a text is still an index")
  void pythonAnIntegerIndexInATextIsStillAnIndex() throws Exception {
    List<Finding> found = scanPython(PYTHON_TEXT_INTEGER_INDEX, "text_integer.py");

    assertThat(found)
        .as("a text is a sequence as well, and it is indexed by position")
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
