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
package io.github.maijunsec.plumb.dfa.engine;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.maijunsec.plumb.dfa.checkers.taint.SqlInjectionChecker;
import io.github.maijunsec.plumb.dfa.config.ConfigLoader;
import io.github.maijunsec.plumb.dfa.config.EngineConfig;
import io.github.maijunsec.plumb.parser.JavaSourceParser;
import io.github.maijunsec.plumb.parser.ParsedSource;
import io.github.maijunsec.plumb.reporter.Finding;
import io.github.maijunsec.plumb.tac.ir.TacProgram;
import io.github.maijunsec.plumb.tac.translate.TacTranslator;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * A constructor's arguments decide whether the object it builds can be proven to hold nothing the
 * attacker controls.
 *
 * <h2>What was wrong</h2>
 *
 * <p>The content pre-pass answered "not provable" for EVERY object built by a constructor that
 * takes arguments, because a constructor may store one of them. That is coarser than the question
 * every other rule in the pre-pass asks: {@code new Vector<Integer>(5)} and {@code new
 * ArrayList<>(16)} take a CAPACITY, and a capacity is never stored into the container.
 *
 * <p>The cost was not precision for its own sake. A parameter is a trust boundary by default, so a
 * container whose contents were "not provable" made the CALLEE's parameter a source -- and a
 * program that filled a container with a constant and handed it to a helper was reported at the
 * helper's sink. Juliet's variant 72 constructs every one of its Vectors with a capacity, so every
 * good path of that variant was reported, while the same program written with a LinkedList (whose
 * constructor takes no argument) was not.
 *
 * <h2>What is asserted</h2>
 *
 * <ul>
 *   <li>a container built with a capacity and filled with a constant stays silent across a call;
 *   <li>a capacity built from a provably clean VARIABLE is a proof too;
 *   <li>a tainted element stored into such a container still reaches the sink -- the rule must not
 *       cost a true positive;
 *   <li>a copy of a container that holds attacker input is NOT proven clean: a clean reference to a
 *       dirty collection is not a clean copy.
 * </ul>
 */
class ConstructorContentCleanlinessTest {

  @TempDir Path tmp;

  @Test
  void aCapacityArgumentDoesNotMakeTheContentsUnprovable() throws Exception {
    List<Finding> found =
        scan(
            "CapacityCaller.java",
            """
            class Caller {
              void go() throws Exception {
                java.util.Vector<String> dataVector = new java.util.Vector<String>(5);
                dataVector.add(0, "constant");
                dataVector.add(1, "constant");
                dataVector.add(2, "constant");
                (new Callee()).sink(dataVector);
              }
            }
            """,
            "CapacityCallee.java",
            """
            class Callee {
              void sink(java.util.Vector<String> dataVector) throws Exception {
                String data = dataVector.remove(2);
                String sql = "SELECT * FROM t WHERE c = '" + data + "'";
                java.sql.Statement st = null;
                st.executeQuery(sql);
              }
            }
            """);

    assertThat(found)
        .as(
            "the capacity is never stored into the container, so a Vector that holds only a"
                + " constant is provably clean and the callee's parameter is not a source")
        .isEmpty();
  }

  @Test
  void aCapacityFromAProvablyCleanVariableIsAProofToo() throws Exception {
    List<Finding> found =
        scan(
            "VariableCapacityCaller.java",
            """
            class Caller {
              void go() throws Exception {
                int capacity = 5;
                java.util.ArrayList<String> list = new java.util.ArrayList<String>(capacity);
                list.add("constant");
                (new Callee()).sink(list);
              }
            }
            """,
            "VariableCapacityCallee.java",
            """
            class Callee {
              void sink(java.util.ArrayList<String> list) throws Exception {
                String data = list.get(0);
                String sql = "SELECT * FROM t WHERE c = '" + data + "'";
                java.sql.Statement st = null;
                st.executeQuery(sql);
              }
            }
            """);

    assertThat(found)
        .as("a variable whose every definition is a literal is a proof, the same as the literal")
        .isEmpty();
  }

  @Test
  void aTaintedElementStillCrossesTheCall() throws Exception {
    List<Finding> found =
        scan(
            "TaintedCapacityCaller.java",
            """
            class Caller {
              void go(String userInput) throws Exception {
                java.util.Vector<String> dataVector = new java.util.Vector<String>(5);
                dataVector.add(0, userInput);
                (new Callee()).sink(dataVector);
              }
            }
            """,
            "TaintedCapacityCallee.java",
            """
            class Callee {
              void sink(java.util.Vector<String> dataVector) throws Exception {
                String data = dataVector.remove(0);
                String sql = "SELECT * FROM t WHERE c = '" + data + "'";
                java.sql.Statement st = null;
                st.executeQuery(sql);
              }
            }
            """);

    assertThat(found)
        .as("the store of a tainted element dirties the contents whatever the constructor took")
        .isNotEmpty();
  }

  @Test
  void aCopyOfAContainerThatHoldsInputIsNotProvenClean() throws Exception {
    List<Finding> found =
        scan(
            "CopyCaller.java",
            """
            class Caller {
              void go(String userInput) throws Exception {
                java.util.ArrayList<String> source = new java.util.ArrayList<String>();
                source.add(userInput);
                java.util.ArrayList<String> copy = new java.util.ArrayList<String>(source);
                (new Callee()).sink(copy);
              }
            }
            """,
            "CopyCallee.java",
            """
            class Callee {
              void sink(java.util.ArrayList<String> list) throws Exception {
                String data = list.get(0);
                String sql = "SELECT * FROM t WHERE c = '" + data + "'";
                java.sql.Statement st = null;
                st.executeQuery(sql);
              }
            }
            """);

    assertThat(found)
        .as(
            "a copy constructor copies the ELEMENTS: a clean reference to a container that holds"
                + " attacker input is not a clean copy")
        .isNotEmpty();
  }

  private List<Finding> scan(
      String firstName, String firstSource, String secondName, String secondSource)
      throws Exception {
    List<TacProgram> programs = new ArrayList<>();
    programs.add(translate(firstName, firstSource));
    programs.add(translate(secondName, secondSource));
    EngineConfig config = ConfigLoader.loadFromClasspath();
    FindingReporter reporter =
        new DfaEngine(config, List.of(new SqlInjectionChecker()), "global", null)
            .runWithGlobalStore(programs, 0);
    List<Finding> out = new ArrayList<>();
    for (Finding f : reporter.all()) {
      if (f.ruleId() != null && f.ruleId().startsWith("dfa-taint-")) out.add(f);
    }
    return out;
  }

  private TacProgram translate(String name, String source) throws Exception {
    Path file = tmp.resolve(name);
    Files.writeString(file, source);
    ParsedSource ps = new JavaSourceParser().parse(file);
    return new TacTranslator(ps).translate();
  }
}
