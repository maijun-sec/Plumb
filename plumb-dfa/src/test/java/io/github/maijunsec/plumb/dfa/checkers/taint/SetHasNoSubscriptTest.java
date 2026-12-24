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
 * CWE-129: a set has no subscript at all.
 *
 * <p><b>What was wrong.</b> A set written with an index that came from the user was reported as an
 * unchecked ARRAY INDEX. A set is neither a mapping nor a sequence: it has no {@code __getitem__}
 * at all, so {@code items[index]} is a TypeError and not an index that can leave anything. CWE-129
 * is about an array index, and a set is not an array.
 *
 * <p><b>Why the front end had to change with it.</b> The rule asks the CONTAINER's kind, and the
 * front end is the one that knows it. A set is an object -- a reference to one -- so it carries the
 * same kind a dictionary carries, and the rule's question ("is this container indexed by
 * position?") answers itself.
 *
 * <p><b>What the cases claim.</b> The set the constructor makes, the set literal, the frozen set
 * and the set that is read instead of written are all silent. The list, the tuple and the text are
 * reported: they ARE indexed by position. The dictionary is silent too, and it was silent before
 * this: it is a mapping, and a mapping's subscript names an entry.
 */
@DisplayName("A set has no subscript at all")
class SetHasNoSubscriptTest {

  /** The rule under test, by the id it reports under. */
  private static final String RULE = "dfa-taint-unchecked-array-index";

  /** A set the constructor made, written with an index that came from the user. */
  private static final String PYTHON_SET_INTEGER_INDEX =
      """
      items = set()
      index = int(input())
      items[index] = 9
      """;

  /** The same set, written out as a literal. */
  private static final String PYTHON_SET_LITERAL_INTEGER_INDEX =
      """
      items = {1, 2, 3}
      index = int(input())
      items[index] = 9
      """;

  /** A frozen set: also not a sequence. */
  private static final String PYTHON_FROZENSET_INTEGER_INDEX =
      """
      items = frozenset()
      index = int(input())
      items[index] = 9
      """;

  /** The same set, read instead of written. */
  private static final String PYTHON_SET_INTEGER_INDEX_READ =
      """
      items = set()
      index = int(input())
      value = items[index]
      print(value)
      """;

  /** A list written with an index that came from the user. */
  private static final String PYTHON_LIST_INTEGER_INDEX =
      """
      items = [1, 2, 3]
      index = int(input())
      items[index] = 9
      """;

  /** A tuple written with an index that came from the user. */
  private static final String PYTHON_TUPLE_INTEGER_INDEX =
      """
      items = (1, 2, 3)
      index = int(input())
      items[index] = 9
      """;

  /** A text indexed by an integer that came from the user. */
  private static final String PYTHON_TEXT_INTEGER_INDEX =
      """
      text = "abc"
      index = int(input())
      value = text[index]
      print(value)
      """;

  /** A dictionary written with an integer key: a mapping, and silent already. */
  private static final String PYTHON_DICT_INTEGER_KEY =
      """
      table = {1: "a"}
      key = int(input())
      table[key] = 9
      """;

  @TempDir Path tmp;

  @Test
  @DisplayName("Python: a set the constructor made has no subscript")
  void pythonASetTheConstructorMadeHasNoSubscript() throws Exception {
    List<Finding> found = scanPython(PYTHON_SET_INTEGER_INDEX, "set_integer.py");

    assertThat(found)
        .as("a set has no __getitem__ at all, so there is no position that can leave anything")
        .isEmpty();
  }

  @Test
  @DisplayName("Python: a set literal has no subscript")
  void pythonASetLiteralHasNoSubscript() throws Exception {
    List<Finding> found = scanPython(PYTHON_SET_LITERAL_INTEGER_INDEX, "set_literal.py");

    assertThat(found)
        .as("the literal makes a set, and a set is an object and not an array")
        .isEmpty();
  }

  @Test
  @DisplayName("Python: a frozen set has no subscript")
  void pythonAFrozenSetHasNoSubscript() throws Exception {
    List<Finding> found = scanPython(PYTHON_FROZENSET_INTEGER_INDEX, "frozenset_integer.py");

    assertThat(found).as("a frozen set is a set too, and it has no subscript either").isEmpty();
  }

  @Test
  @DisplayName("Python: a set that is read has no subscript")
  void pythonASetThatIsReadHasNoSubscript() throws Exception {
    List<Finding> found = scanPython(PYTHON_SET_INTEGER_INDEX_READ, "set_read.py");

    assertThat(found).as("reading a set by a subscript is a TypeError, not an index").isEmpty();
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
  @DisplayName("Python: an integer index in a tuple is still an index")
  void pythonAnIntegerIndexInATupleIsStillAnIndex() throws Exception {
    List<Finding> found = scanPython(PYTHON_TUPLE_INTEGER_INDEX, "tuple_integer.py");

    assertThat(found).as("a tuple IS indexed by position").isNotEmpty();
  }

  @Test
  @DisplayName("Python: an integer index in a text is still an index")
  void pythonAnIntegerIndexInATextIsStillAnIndex() throws Exception {
    List<Finding> found = scanPython(PYTHON_TEXT_INTEGER_INDEX, "text_integer.py");

    assertThat(found).as("a text IS indexed by position").isNotEmpty();
  }

  @Test
  @DisplayName("Python: the integer key of a dictionary is not an index")
  void pythonTheIntegerKeyOfADictionaryIsNotAnIndex() throws Exception {
    List<Finding> found = scanPython(PYTHON_DICT_INTEGER_KEY, "dict_integer.py");

    assertThat(found)
        .as(
            "a dictionary is a mapping, and a mapping's subscript names an entry and not a"
                + " position")
        .isEmpty();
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
