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
package io.github.maijunsec.plumb.dfa.points;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.github.maijunsec.plumb.tac.frontend.TacFrontend;
import io.github.maijunsec.plumb.tac.frontend.ts.TsSidecarClient;
import io.github.maijunsec.plumb.tac.frontend.ts.TsTacFrontend;
import io.github.maijunsec.plumb.tac.ir.SourceLanguage;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import io.github.maijunsec.plumb.tac.ir.TacProgram;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Set;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * A call that hands its argument back must make the destination point at that argument's object.
 *
 * <h2>Why this is pinned</h2>
 *
 * <p>{@code Object.freeze(o)} returns {@code o}. The heap model had no way to say that, so the
 * destination of the call pointed at NOTHING, and the object a program wrote into and the object it
 * read out of were two different locations. A taint written into a frozen object was invisible to
 * the read that fetched it: the taint stopped between the write and the read.
 *
 * <p>The alias is an ALIAS and not a copy, and that is the whole point: the fields written through
 * the argument have to be the same fields read through the destination. A copy would be a second
 * object, and the taint would still stop between the two.
 *
 * <h2>Why the table is pinned row by row</h2>
 *
 * <p>A row in the table is a claim that a call's result IS its argument. The table is only as good
 * as those claims, so each row is named here, and a call that merely READS its argument is named as
 * one that is not in the table -- claiming that one hands its argument back would merge two objects
 * a program deliberately kept apart.
 */
class ReturnsItsArgumentTest {

  @TempDir Path tmp;

  /** The shape the corpus uses: a value written into a frozen object, then read out of it. */
  private static final String FROZEN_OBJECT =
      """
      async function handler(req, res) {
        const userInput = req.headers["x-forwarded-for"] || "";
        const frozen = Object.freeze({ payload: userInput });
        const data = frozen.payload;
        res.json({ done: data });
      }
      """;

  @Test
  @DisplayName("the calls that hand their argument back are named")
  void theCallsThatHandTheirArgumentBackAreNamed() {
    assertThat(ReturnsItsArgument.argumentIndex("ObjectConstructor.freeze/1"))
        .as("freeze hands back the object it was given")
        .isEqualTo(0);
    assertThat(ReturnsItsArgument.argumentIndex("ObjectConstructor.seal/1"))
        .as("seal hands back the object it was given")
        .isEqualTo(0);
    assertThat(ReturnsItsArgument.argumentIndex("ObjectConstructor.preventExtensions/1"))
        .as("preventExtensions hands back the object it was given")
        .isEqualTo(0);
    assertThat(ReturnsItsArgument.argumentIndex("Object.freeze/1"))
        .as("the owner is spelled the other way round in some front ends")
        .isEqualTo(0);
  }

  @Test
  @DisplayName("a call that only reads its argument is not in the table")
  void aCallThatOnlyReadsItsArgumentIsNotInTheTable() {
    assertThat(ReturnsItsArgument.argumentIndex("JSON.parse/1"))
        .as("a parser builds a new value; it does not hand its argument back")
        .isNull();
    assertThat(ReturnsItsArgument.argumentIndex("String.String/1"))
        .as("a rendering builds a new value; it does not hand its argument back")
        .isNull();
    assertThat(ReturnsItsArgument.argumentIndex(null)).as("no callee, no claim").isNull();
    assertThat(ReturnsItsArgument.argumentIndex("")).as("no callee, no claim").isNull();
  }

  @Test
  @DisplayName("the arity is stripped, and only an arity is stripped")
  void theArityIsStrippedAndOnlyAnArityIsStripped() {
    assertThat(ReturnsItsArgument.argumentIndex("ObjectConstructor.freeze"))
        .as("the signature may come without its arity")
        .isEqualTo(0);
    assertThat(ReturnsItsArgument.argumentIndex("ObjectConstructor.freeze/1"))
        .as("and with it")
        .isEqualTo(0);
    assertThat(ReturnsItsArgument.argumentIndex("some/module.freeze/1"))
        .as("a call that is not in the table stays out of it")
        .isNull();
  }

  @Test
  @DisplayName("the destination of the call points at the object it was given")
  void theDestinationOfTheCallPointsAtTheObjectItWasGiven(@TempDir Path directory)
      throws Exception {
    assumeTrue(scriptAvailable(), "the script front end needs Node and the typescript package");

    TacProgram program = translate(FROZEN_OBJECT, directory.resolve("app.js"));

    PointsToSolver solver = new PointsToSolver(AbstractObject.Policy.CALL_SITE);
    solver.solve(program.functions());

    TacFunction owner = null;
    TacInstruction call = null;
    for (TacFunction function : program.functions()) {
      for (TacInstruction ins : function.instructions()) {
        if (ins.kind == TacInstruction.Kind.CALL
            && "ObjectConstructor.freeze/1".equals(ins.calleeSig)) {
          owner = function;
          call = ins;
        }
      }
    }
    assertThat(call).as("the front end emits the freeze call").isNotNull();
    assertThat(owner).as("and it is inside a function").isNotNull();

    TacOperand.TacVar argument = (TacOperand.TacVar) call.args.get(1);
    TacOperand.TacVar destination = (TacOperand.TacVar) call.dest;

    Set<AbstractObject.Obj> argumentObjects = solver.pointsTo(owner.signature(), argument);
    assertThat(argumentObjects).as("the frozen object is an object the solver knows").isNotEmpty();

    assertThat(solver.pointsTo(owner.signature(), destination))
        .as("the destination holds the very object the argument held")
        .containsAll(argumentObjects);
  }

  /** Lowers a source into a program. */
  private TacProgram translate(String source, Path file) throws Exception {
    Files.writeString(file, source);
    TacFrontend frontend = new TsTacFrontend(SourceLanguage.JAVASCRIPT);
    TacFrontend.ParseResult result = frontend.parse(source, file, null);
    assertThat(result.problems()).as("the source must lower without a problem").isEmpty();
    TacProgram program = new TacProgram(file, "app");
    for (TacFunction function : result.functions()) {
      program.addFunction(function);
    }
    return program;
  }

  /**
   * Whether the script front end can run here.
   *
   * <p>Three things have to be there: Node, the sidecar's script, and the package the script
   * imports. The third is the one that is easy to miss, and its absence would make the sidecar die
   * on its first request -- which would look like a broken product rather than a missing
   * dependency.
   */
  private static boolean scriptAvailable() {
    Path node = TsSidecarClient.locateNode();
    Path script = TsSidecarClient.locateScript(null);
    if (node == null || script == null) {
      return false;
    }
    Path project = script.getParent();
    if (project == null) {
      return false;
    }
    Path root = project.getParent();
    return root != null && Files.isDirectory(root.resolve("node_modules").resolve("typescript"));
  }
}
