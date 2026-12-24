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

import io.github.maijunsec.plumb.tac.ir.IrPrecision;
import io.github.maijunsec.plumb.tac.ir.MergedProgram;
import io.github.maijunsec.plumb.tac.ir.SourceLanguage;
import io.github.maijunsec.plumb.tac.ir.SourceOrigin;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import io.github.maijunsec.plumb.tac.ir.TacProgram;
import io.github.maijunsec.plumb.tac.ir.TacType;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * A call the front end could not model is still a call, when the project declares the callee.
 *
 * <h2>Why this is pinned</h2>
 *
 * <p>The global call graph used to walk {@code CALL} instructions only. An {@code UNINTERPRETED}
 * instruction is a call the front end could not MODEL -- and the front end of a script language
 * only knows the declarations of the file it is lowering, so a call to a function declared in
 * another file arrives as UNINTERPRETED. The global store knows the whole project, so it can tell
 * that call from a third-party call, and the global graph is the one place that knows.
 *
 * <p>Without the edge, the callee is not in the graph at all: the analysis order does not know
 * about it, and the parallel worklist has no dependency to wait on, so the caller is analysed
 * beside the callee whose summary it has to read.
 *
 * <h2>What this pins</h2>
 *
 * <p>That a black-box call naming a function of this project becomes an edge whose node id is the
 * merged key, and that a black-box call naming a third-party function does NOT become one -- a
 * third-party callee has no body here, so there is nothing to analyse and nothing to wait for.
 */
@DisplayName("A call the front end could not model is still a call")
class PhpBlackBoxCallEdgeTest {

  /** The class the caller belongs to. */
  private static final String CALLER_CLASS = "App\\Http\\Controller";

  /** The class the callee belongs to -- a different file, in the same project. */
  private static final String CALLEE_CLASS = "App\\Support\\Helper";

  private static final String CALLEE_SIGNATURE = "App\\Support\\Helper::make(string):string";

  /** The callee as the front end writes it at a call site: the qualified name and the arity. */
  private static final String CALLEE_AS_BLACK_BOX = "App\\Support\\Helper::make/1";

  /** A third-party call: a PHP built-in, which no project declares. */
  private static final String LIBRARY_AS_BLACK_BOX = "\\system/1";

  /** A caller whose black-box call names a function of this project. */
  private static TacFunction callerCallingProjectCode() {
    return caller("handle", CALLEE_AS_BLACK_BOX);
  }

  /** A caller whose black-box call names a PHP built-in. */
  private static TacFunction callerCallingTheLibrary() {
    return caller("handle", LIBRARY_AS_BLACK_BOX);
  }

  /** The callee, declared in another file of the same project. */
  private static TacFunction callee() {
    TacOperand.TacVar argument = new TacOperand.TacVar("@parameter-1", TacType.STRING, false);
    return new TacFunction(
        "make",
        CALLEE_SIGNATURE,
        TacType.STRING,
        List.of(argument),
        List.of(argument),
        List.of(),
        List.of(),
        List.of(),
        Map.of(),
        Map.of(),
        CALLEE_CLASS,
        SourceOrigin.SOURCE,
        List.of(),
        SourceLanguage.PHP,
        IrPrecision.SOURCE_FULL);
  }

  /** A caller with one black-box call. */
  private static TacFunction caller(String name, String calleeSig) {
    TacOperand.TacVar argument = new TacOperand.TacVar("@parameter-1", TacType.STRING, false);
    TacInstruction call =
        TacInstruction.builder(TacInstruction.Kind.UNINTERPRETED)
            .calleeSig(calleeSig)
            .args(List.<TacOperand>of(argument))
            .line(11)
            .build();
    return new TacFunction(
        name,
        "App\\Http\\Controller::handle(string):string",
        TacType.VOID,
        List.of(argument),
        List.of(argument),
        List.of(call),
        List.of(),
        List.of(),
        Map.of(),
        Map.of(),
        CALLER_CLASS,
        SourceOrigin.SOURCE,
        List.of(),
        SourceLanguage.PHP,
        IrPrecision.SOURCE_FULL);
  }

  /** A program holding one function. */
  private static TacProgram programOf(TacFunction function, String fileName) {
    TacProgram program = new TacProgram(Path.of(fileName), fileName);
    program.addFunctionByKey(MergedProgram.mergedKey(function), function);
    return program;
  }

  /** A store holding the given functions. */
  private static GlobalTACStore storeOf(TacFunction... functions) {
    GlobalTACStore store = new GlobalTACStore();
    for (TacFunction function : functions) {
      store.addProgram(programOf(function, "php-" + function.name() + ".php"));
    }
    store.freeze();
    return store;
  }

  @Test
  @DisplayName("a black-box call that names a function of this project becomes an edge")
  void aBlackBoxCallThatNamesAFunctionOfThisProjectBecomesAnEdge() {
    TacFunction callee = callee();
    GlobalTACStore store = storeOf(callerCallingProjectCode(), callee);

    CallGraph graph = new GlobalCallGraphBuilder(store).build();

    assertThat(graph.allCallSites())
        .as(
            "the callee is declared in this project, so the call is one of ours and the edge has"
                + " to exist")
        .hasSize(1);
    assertThat(graph.allCallSites().get(0).callee().signature())
        .as("the callee node id must be the merged key, so the engine can resolve the function")
        .isEqualTo(MergedProgram.mergedKey(callee));
  }

  @Test
  @DisplayName("a black-box call that names a third-party function does not become an edge")
  void aBlackBoxCallThatNamesAThirdPartyFunctionDoesNotBecomeAnEdge() {
    GlobalTACStore store = storeOf(callerCallingTheLibrary(), callee());

    CallGraph graph = new GlobalCallGraphBuilder(store).build();

    assertThat(graph.allCallSites())
        .as(
            "a third-party callee has no body here: there is nothing to analyse and nothing to"
                + " wait for")
        .isEmpty();
  }
}
