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
package io.github.maijunsec.plumb.dfa.cg;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.maijunsec.plumb.dfa.checkers.taint.NumericTruncationChecker;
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
 * A call site that NAMES its callee's class is wired to that class.
 *
 * <p><b>Why this class exists.</b> The global store keeps one function per SIGNATURE, and a
 * signature does not name a class: two classes that declare a method of the same name and arity
 * share it. The call-graph builder resolved a call to a bare signature and then looked the class up
 * in that single slot, so the class the edge pointed at was decided by the store's slot rather than
 * by the call site. With a sibling class present, the edge pointed at the sibling.
 *
 * <p><b>What the wrong edge costs.</b> The real callee then becomes a node nobody calls, so it is
 * analysed after its caller. The caller's lookup finds no summary for it at all, the taint the
 * callee produces never crosses the call, and the finding is missing from the file that holds the
 * sink. The symptom is not "a wrong finding" but "a finding that is not there".
 *
 * <p><b>What is pinned here.</b> The edge has to point at the class the call names, and the taint
 * the named class produces has to reach the sink. The control without a sibling is here because
 * "the edge points at the right class" and "the finding is reported" look the same when only one
 * class declares the method.
 */
class CrossClassSameNameCallTest {

  private static final String RULE_ID = "dfa-taint-numeric-truncation";

  /**
   * The caller: it names the class it calls, and narrows what that class returns.
   *
   * <p>The cast is the sink. The value comes back from another class, so the finding is only
   * reachable when the taint crosses the call boundary.
   */
  private static final String CALLER =
      """
      package demo;

      public class Caller {
        public void run() {
          int data = (new Source()).produceValue();
          byte b = (byte) data;
          System.out.println(b);
        }
      }
      """;

  /** The class the caller names: it reads the environment, so what it returns is tainted. */
  private static final String SOURCE =
      """
      package demo;

      public class Source {
        public int produceValue() {
          int data = Integer.parseInt(System.getenv("DEMO_VALUE").trim());
          return data;
        }
      }
      """;

  /**
   * The sibling: a different class that declares the SAME method with the SAME signature.
   *
   * <p>Its body is a constant, so it produces no taint. It is here for its NAME: without it the
   * store holds a single function for that signature, and the defect cannot happen.
   */
  private static final String SIBLING =
      """
      package demo;

      public class Sibling {
        public int produceValue() {
          return 42;
        }
      }
      """;

  @TempDir Path tmp;

  private TacProgram program(String source, String name) throws Exception {
    Path file = tmp.resolve(name);
    Files.writeString(file, source);
    ParsedSource ps = new JavaSourceParser().parse(file);
    return new TacTranslator(ps).translate();
  }

  private List<Finding> scan(List<TacProgram> programs) {
    EngineConfig base = ConfigLoader.loadFromClasspath();
    FindingReporter reporter =
        new DfaEngine(base, List.of(new NumericTruncationChecker()), "global", null)
            .runWithGlobalStore(programs, 0);
    List<Finding> out = new ArrayList<>();
    for (Finding f : reporter.all()) {
      if (RULE_ID.equals(f.ruleId())) out.add(f);
    }
    return out;
  }

  /**
   * The call site is wired to the class it names, even when a sibling declares the same method.
   *
   * <p>This is the direct statement of the defect: the edge's target is the CLASS the call named,
   * not the class the store happened to hold for that signature.
   */
  @Test
  void theCallSiteIsWiredToTheClassItNames() throws Exception {
    TacProgram caller = program(CALLER, "Caller.java");
    TacProgram source = program(SOURCE, "Source.java");
    TacProgram sibling = program(SIBLING, "Sibling.java");
    CallGraph cg = GlobalCallGraphBuilder.buildFromPrograms(List.of(caller, source, sibling));

    List<String> targets = new ArrayList<>();
    for (CallSite cs : cg.callsFrom(new FunctionNode("demo.Caller :: run():void"))) {
      targets.add(cs.callee().signature());
    }
    assertThat(targets)
        .as("调用点写明了 Source，读到的必须是 Source 的那个方法，不能是同名兄弟类的方法")
        .contains("demo.Source :: produceValue():int");
    assertThat(targets)
        .as("兄弟类的方法不是调用点要的那个，不能成为这条边的目标")
        .doesNotContain("demo.Sibling :: produceValue():int");
  }

  /** The taint the named class produces reaches the sink in the caller's file. */
  @Test
  void aTaintFromTheNamedClassReachesTheSink() throws Exception {
    TacProgram caller = program(CALLER, "Caller.java");
    TacProgram source = program(SOURCE, "Source.java");
    TacProgram sibling = program(SIBLING, "Sibling.java");

    List<Finding> found = scan(List.of(caller, source, sibling));
    assertThat(found).as("被点名的类把外部读进来的值返回出来，调用方收窄它就是 CWE-197，必须报").hasSize(1);
    assertThat(found.get(0).cwe()).as("规则 id 与 CWE 必须一致").isEqualTo("CWE-197");
  }

  /**
   * The control: the same call, without a sibling class.
   *
   * <p>Without this one, "the edge points at the right class" and "the finding is reported" look
   * the same when only one class declares the method.
   */
  @Test
  void theSameCallIsWiredToTheNamedClassWithoutASibling() throws Exception {
    TacProgram caller = program(CALLER, "Caller.java");
    TacProgram source = program(SOURCE, "Source.java");

    List<Finding> found = scan(List.of(caller, source));
    assertThat(found).as("没有兄弟类时这条形状本来就要报，说明报出的原因是兄弟类而不是形状本身").hasSize(1);
  }

  /**
   * The sibling's own method is not reachable through the caller's call site.
   *
   * <p>The sibling returns a constant, so a finding that claimed the caller's value came from the
   * sibling would be a finding about the wrong method. The control is here so that a future change
   * cannot make the sibling's summary answer the caller's call.
   */
  @Test
  void theSiblingsMethodIsNotWhatTheCallerCalls() throws Exception {
    TacProgram caller = program(CALLER, "Caller.java");
    TacProgram source = program(SOURCE, "Source.java");
    TacProgram sibling = program(SIBLING, "Sibling.java");
    CallGraph cg = GlobalCallGraphBuilder.buildFromPrograms(List.of(caller, source, sibling));

    List<CallSite> intoSibling = cg.callsTo(new FunctionNode("demo.Sibling :: produceValue():int"));
    assertThat(intoSibling).as("兄弟类的那个方法谁也没调用，它的常量不该顺着调用方的调用流过去").isEmpty();
  }
}
