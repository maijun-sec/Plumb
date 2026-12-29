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

import io.github.maijunsec.plumb.dfa.checkers.taint.SqlInjectionChecker;
import io.github.maijunsec.plumb.dfa.config.ConfigLoader;
import io.github.maijunsec.plumb.dfa.config.EngineConfig;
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
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * A Vector is a container, and it was the one container of the JDK's own family that no rule
 * reached.
 *
 * <h2>What was wrong</h2>
 *
 * <p>The catalogue matches a container by the TAIL of its owner's simple name: {@code LinkedList}
 * and {@code ArrayList} end in {@code list}, {@code HashSet} in {@code set}, {@code HashMap} in
 * {@code map}. {@code Vector} ends in neither, so both directions missed it: an element written
 * into a Vector was not part of the Vector's state, and an element read back out of one was not
 * derived from it. A program that collected attacker input into a Vector and read it back looked
 * clean, while the same program written with a LinkedList was reported.
 *
 * <h2>What is asserted</h2>
 *
 * <ul>
 *   <li>the catalogue's two directions name the Vector's own spellings, not only {@code add} and
 *       {@code get};
 *   <li>a Vector that collects attacker input and reads it back reaches the sink, in one function
 *       and across a call into another class;
 *   <li>a Vector that only ever holds a constant stays silent -- the directions only add taint.
 * </ul>
 */
class VectorContainerFlowTest {

  @TempDir Path tmp;

  @Test
  void theWriteDirectionNamesTheVectorsOwnSpellings() {
    assertThat(AccumulatorCatalog.isMutator("java.util.Vector.add/2"))
        .as("a Vector's add writes an element into the Vector")
        .isTrue();
    assertThat(AccumulatorCatalog.isMutator("java.util.Vector.addElement/1"))
        .as("addElement is the Vector's own spelling of the same write")
        .isTrue();
    assertThat(AccumulatorCatalog.isMutator("java.util.Vector.insertElementAt/2"))
        .as("insertElementAt writes an element at a position")
        .isTrue();
    assertThat(AccumulatorCatalog.isMutator("java.util.Vector.setElementAt/2"))
        .as("setElementAt replaces the element at a position")
        .isTrue();
  }

  @Test
  void theReadDirectionNamesTheVectorsOwnSpellings() {
    assertThat(AccumulatorCatalog.isAccumulatorRead("java.util.Vector.get/1"))
        .as("a Vector's get hands back what the Vector holds")
        .isTrue();
    assertThat(AccumulatorCatalog.isAccumulatorRead("java.util.Vector.remove/1"))
        .as("and so does remove, which returns the element it took out")
        .isTrue();
    assertThat(AccumulatorCatalog.isAccumulatorRead("java.util.Vector.elementAt/1"))
        .as("elementAt is the Vector's own spelling of the same read")
        .isTrue();
    assertThat(AccumulatorCatalog.isAccumulatorRead("java.util.Vector.firstElement/0"))
        .as("firstElement reads the Vector's state too")
        .isTrue();
    assertThat(AccumulatorCatalog.isAccumulatorRead("java.util.Vector.lastElement/0"))
        .as("and so does lastElement")
        .isTrue();
  }

  @Test
  void aVectorThatCollectsInputAndReadsItBackReachesTheSink() throws Exception {
    List<Finding> found =
        scan(
            "VectorInOneFunction.java",
            """
            class T {
              void go(String userInput) throws Exception {
                java.util.Vector<String> parts = new java.util.Vector<String>();
                parts.add(0, userInput);
                String sql = "SELECT * FROM t WHERE c = '" + parts.elementAt(0) + "'";
                java.sql.Statement st = null;
                st.executeQuery(sql);
              }
            }
            """);

    assertThat(found)
        .as("the taint enters the Vector at the add and comes back out at the elementAt")
        .isNotEmpty();
  }

  @Test
  void aVectorThatCrossesACallIntoAnotherClassStillCarriesItsElements() throws Exception {
    List<Finding> found =
        scan(
            "VectorCaller.java",
            """
            class Caller {
              void go(String userInput) throws Exception {
                java.util.Vector<String> dataVector = new java.util.Vector<String>(5);
                dataVector.add(0, userInput);
                dataVector.add(1, userInput);
                dataVector.add(2, userInput);
                (new Callee()).sink(dataVector);
              }
            }
            """,
            "VectorCallee.java",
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
            "the caller fills the Vector and the callee reads an element out of it; the element"
                + " the callee reads is one the caller stored")
        .isNotEmpty();
  }

  @Test
  void aVectorThatOnlyHoldsAConstantStaysSilent() throws Exception {
    List<Finding> found =
        scan(
            "CleanVector.java",
            """
            class T {
              void go() throws Exception {
                java.util.Vector<String> parts = new java.util.Vector<String>();
                parts.add(0, "constant");
                String sql = "SELECT * FROM t WHERE c = '" + parts.elementAt(0) + "'";
                java.sql.Statement st = null;
                st.executeQuery(sql);
              }
            }
            """);

    assertThat(found)
        .as(
            "the directions only ever ADD taint: a Vector that never held anything tainted is"
                + " clean")
        .isEmpty();
  }

  private List<Finding> scan(String firstName, String firstSource) throws Exception {
    return scan(firstName, firstSource, null, null);
  }

  /** The taint findings of a program of one or two files. */
  private List<Finding> scan(
      String firstName, String firstSource, String secondName, String secondSource)
      throws Exception {
    List<TacProgram> programs = new ArrayList<>();
    programs.add(translate(firstName, firstSource));
    if (secondName != null) {
      programs.add(translate(secondName, secondSource));
    }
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
