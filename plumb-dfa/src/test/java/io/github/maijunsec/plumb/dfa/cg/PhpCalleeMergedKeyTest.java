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
 * A PHP callee has to be filed under the MERGED key, because that is the key the engine looks it up
 * by.
 *
 * <p><b>What breaks without it.</b> The global call graph names a node by {@code enclosingClass + "
 * :: " + signature}. The engine's analysis order walks that graph and resolves each node id back to
 * a function through {@code MergedProgram.function(id)}, which indexes by the merged key. A node id
 * that is a bare signature therefore resolves to {@code null}: the callee is not in the analysis
 * order at the position the graph gives it, it only turns up later in the fallback sweep that walks
 * the program in source order. The callee is then analysed AFTER its caller, and the bottom-up
 * cross-function summary fold misses the propagation.
 *
 * <p><b>Why PHP is the language that breaks.</b> The builder used to decide "is this id already a
 * merged key?" by looking for {@code "::"} in it. PHP writes a member of a class as {@code
 * Ns\Class::member} -- two colons, NO spaces -- so every PHP signature was read as an already
 * merged key and was left un-normalized. The merged key separator is {@code " :: "}, with spaces;
 * that is the whole difference between a PHP function and a merged key.
 *
 * <p><b>What this pins.</b> That a PHP callee's node id is the merged key, and that the engine's
 * own lookup finds the function under it.
 */
@DisplayName("A PHP callee has to be filed under the merged key")
class PhpCalleeMergedKeyTest {

  /** The class the caller belongs to, the way PHP spells a namespace and a class. */
  private static final String CALLER_CLASS = "App\\Http\\Controller";

  /** The caller's signature, the way the PHP front end spells it. */
  private static final String CALLER_SIGNATURE = "App\\Http\\Controller::handle(string):string";

  /** The class the callee belongs to. */
  private static final String CALLEE_CLASS = "App\\Support\\Helper";

  /** The callee's signature: the namespace, the class, the member, the parameter list. */
  private static final String CALLEE_SIGNATURE = "App\\Support\\Helper::make(string):string";

  /** The callee as a CALL instruction names it: the qualified name and the arity. */
  private static final String CALLEE_AS_CALL = "App\\Support\\Helper::make/1";

  /** The Java-shaped control: a class name, a method name, an arity. */
  private static final String JAVA_CALLEE_CLASS = "org.example.Helper";

  private static final String JAVA_CALLEE_SIGNATURE = "help(String):void";
  private static final String JAVA_CALLEE_AS_CALL = "org.example.Helper.help/1";

  /**
   * A PHP caller: one parameter, and one call to the callee.
   *
   * @return the function
   */
  private static TacFunction phpCaller() {
    TacOperand.TacVar argument = new TacOperand.TacVar("@parameter-1", TacType.STRING, false);
    TacInstruction call =
        TacInstruction.builder(TacInstruction.Kind.CALL)
            .calleeSig(CALLEE_AS_CALL)
            .args(List.<TacOperand>of(argument))
            .line(11)
            .build();
    return phpFunction("handle", CALLER_SIGNATURE, CALLER_CLASS, List.of(argument), List.of(call));
  }

  /** A PHP callee: one parameter, no body of its own. */
  private static TacFunction phpCallee() {
    TacOperand.TacVar argument = new TacOperand.TacVar("@parameter-1", TacType.STRING, false);
    return phpFunction("make", CALLEE_SIGNATURE, CALLEE_CLASS, List.of(argument), List.of());
  }

  /** The Java-shaped control pair. */
  private static TacFunction javaCaller() {
    TacOperand.TacVar argument = new TacOperand.TacVar("@parameter-1", TacType.STRING, false);
    TacInstruction call =
        TacInstruction.builder(TacInstruction.Kind.CALL)
            .calleeSig(JAVA_CALLEE_AS_CALL)
            .args(List.<TacOperand>of(argument))
            .line(11)
            .build();
    return phpFunction(
        "handle", "handle(String):void", "org.example.Caller", List.of(argument), List.of(call));
  }

  private static TacFunction javaCallee() {
    TacOperand.TacVar argument = new TacOperand.TacVar("@parameter-1", TacType.STRING, false);
    return phpFunction(
        "help", JAVA_CALLEE_SIGNATURE, JAVA_CALLEE_CLASS, List.of(argument), List.of());
  }

  /** A PHP-shaped function: the language, the origin and the class all spelled the PHP way. */
  private static TacFunction phpFunction(
      String name,
      String signature,
      String enclosingClass,
      List<TacOperand.TacVar> params,
      List<TacInstruction> instructions) {
    return new TacFunction(
        name,
        signature,
        TacType.STRING,
        params,
        params,
        instructions,
        List.of(),
        List.of(),
        Map.of(),
        Map.of(),
        enclosingClass,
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
  @DisplayName("a PHP callee node id is the merged key")
  void aPhpCalleeNodeIdIsTheMergedKey() {
    TacFunction callee = phpCallee();
    GlobalTACStore store = storeOf(phpCaller(), callee);

    CallGraph graph = new GlobalCallGraphBuilder(store).build();

    assertThat(graph.allCallSites())
        .as("the call inside the caller must be an edge the analysis can follow")
        .hasSize(1);
    assertThat(graph.allCallSites().get(0).callee().signature())
        .as(
            "the callee node id must be the merged key: the engine resolves a node id through"
                + " MergedProgram.function(id), which indexes by merged key")
        .isEqualTo(MergedProgram.mergedKey(callee));
  }

  @Test
  @DisplayName("the engine's own lookup finds a PHP callee under its node id")
  void theEnginesLookupFindsAPhpCalleeUnderItsNodeId() {
    TacFunction callee = phpCallee();
    GlobalTACStore store = storeOf(phpCaller(), callee);

    CallGraph graph = new GlobalCallGraphBuilder(store).build();
    String calleeId = graph.allCallSites().get(0).callee().signature();

    MergedProgram merged =
        new MergedProgram(
            List.of(programOf(phpCaller(), "php-handle.php"), programOf(callee, "php-make.php")));

    assertThat(merged.function(calleeId))
        .as(
            "a lookup that misses reads as \"this call has no callee in the scan\", and the callee"
                + " is then analysed after its caller")
        .isNotNull();
    assertThat(store.functionByMergedKey(calleeId))
        .as("the store files the same function under the same key")
        .isPresent();
  }

  @Test
  @DisplayName("a Java-shaped callee keeps the merged key it always had")
  void aJavaShapedCalleeKeepsTheMergedKey() {
    TacFunction callee = javaCallee();
    GlobalTACStore store = storeOf(javaCaller(), callee);

    CallGraph graph = new GlobalCallGraphBuilder(store).build();

    assertThat(graph.allCallSites().get(0).callee().signature())
        .as("the Java-shaped case is the control: it must not move")
        .isEqualTo(MergedProgram.mergedKey(callee));
  }
}
