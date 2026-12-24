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

import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * A callee whose owner holds a slash is still found, named and read.
 *
 * <p><b>Why the shape matters.</b> Two front ends put a slash of their own in front of the class
 * name. A script front end names the class behind the directory the file lives in, so a call inside
 * a module reads as {@code "modA/store.UserStore.run/1"}. A Go type is named {@code
 * import/path.Name}, so a package-level function in a nested package reads as {@code
 * "database/sql.Open/1"} and a method of {@code *sql.DB} reads as {@code
 * "database/sql.DB.Close/0"}. In both cases the arity separator is the LAST slash, and the owner
 * holds slashes of its own. A reader that cuts at the first slash reads the module name -- or the
 * package path -- as the method name, and three separate things break at once.
 *
 * <ul>
 *   <li>the call is not resolved, so the arguments are never bound to the callee's formals and the
 *       flow across the call is not followed;
 *   <li>the constructor is not bound to its class, so the constructor's own summary is not applied
 *       to what it builds;
 *   <li>a call whose receiver is not a container is handed a bare name anyway, so a caller that
 *       reads the bare name cannot tell a container operation from any other call.
 * </ul>
 *
 * <p><b>What the case claims.</b> The three answers are the right ones, and the shapes without a
 * slash are not affected.
 */
@DisplayName("A callee whose receiver carries a module is still found, named and read")
class PointsToSolverCalleeKeySlashTest {

  private static final String DECLARED_NAME = "modA/store.UserStore.run";
  private static final String DECLARED_SIGNATURE = "modA/store.UserStore.run(int):void";
  private static final String GO_DECLARED_NAME = "database/sql.Open";
  private static final String GO_DECLARED_SIGNATURE = "database/sql.Open(string):void";

  @Test
  @DisplayName("a call that names a module-qualified callee resolves to the declaration")
  void aCallThatNamesAModuleQualifiedCalleeResolvesToTheDeclaration() {
    PointsToSolver solver = solver();

    assertThat(solver.resolveCallee(call("modA/store.UserStore.run/1")))
        .as("the callee is found, so the arguments can be bound to its formals")
        .isEqualTo(DECLARED_SIGNATURE);
  }

  @Test
  @DisplayName("a call to a package-level function in a nested package resolves")
  void aCallToAPackageLevelFunctionInANestedPackageResolves() {
    // A Go package is named by its import path, so `sql.Open` is called
    // "database/sql.Open/1" -- TWO slashes, and the first one is not the arity separator.
    PointsToSolver solver = solver();

    assertThat(solver.resolveCallee(call("database/sql.Open/1")))
        .as("the callee is found, so the arguments can be bound to its formals")
        .isEqualTo(GO_DECLARED_SIGNATURE);
  }

  @Test
  @DisplayName("a constructor behind a module names its class")
  void aConstructorBehindAModuleNamesItsClass() {
    PointsToSolver solver = solver();

    assertThat(solver.constructedClassName(call("modA/store.UserStore.<init>/1")))
        .as("the class is read from the qualified name, so the constructor binds to it")
        .isEqualTo("UserStore");
  }

  @Test
  @DisplayName("a constructor in a nested package names its class")
  void aConstructorInANestedPackageNamesItsClass() {
    PointsToSolver solver = solver();

    assertThat(solver.constructedClassName(call("database/sql.DB.<init>/1")))
        .as("the package path is not the class's name")
        .isEqualTo("DB");
  }

  @Test
  @DisplayName("a container class behind a module is still a container")
  void aContainerClassBehindAModuleIsStillAContainer() {
    PointsToSolver solver = solver();

    assertThat(PointsToSolver.bareName("modA/store.Map.put/2"))
        .as("the module path does not hide the container operation")
        .isEqualTo("put");
  }

  @Test
  @DisplayName("a call whose receiver is not a container has no bare name")
  void aCallWhoseReceiverIsNotAContainerHasNoBareName() {
    PointsToSolver solver = solver();

    assertThat(PointsToSolver.bareName("modA/store.UserStore.run/1"))
        .as("a name read off a receiver that is not a container would name nothing")
        .isNull();
  }

  @Test
  @DisplayName("a call without a module is not affected")
  void aCallWithoutAModuleIsNotAffected() {
    PointsToSolver solver = solver();

    assertThat(PointsToSolver.bareName("UserStore.run/1"))
        .as("the shape without a module reads the same way")
        .isNull();
  }

  /** A solver that knows one declaration in a module and one in a nested package. */
  private static PointsToSolver solver() {
    PointsToSolver solver = new PointsToSolver(AbstractObject.Policy.CONTEXT_INSENSITIVE);
    solver.solve(
        List.of(
            function(DECLARED_NAME, DECLARED_SIGNATURE),
            function(GO_DECLARED_NAME, GO_DECLARED_SIGNATURE)));
    return solver;
  }

  /** A function with the given name and signature, and one parameter. */
  private static TacFunction function(String name, String signature) {
    return new TacFunction(
        name,
        signature,
        null,
        List.of(new TacOperand.TacVar("x", null, false)),
        List.of(),
        List.of());
  }

  /** A call to the given callee. */
  private static TacInstruction call(String calleeSig) {
    return TacInstruction.builder(TacInstruction.Kind.CALL)
        .dest(new TacOperand.TacVar("t_t0", null, true))
        .calleeSig(calleeSig)
        .args(List.of(new TacOperand.TacVar("recv", null, false)))
        .line(7)
        .column(3)
        .build();
  }
}
