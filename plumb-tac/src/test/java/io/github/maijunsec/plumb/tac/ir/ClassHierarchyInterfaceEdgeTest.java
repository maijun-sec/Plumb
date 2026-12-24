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
package io.github.maijunsec.plumb.tac.ir;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * A class that extends one class AND implements an interface.
 *
 * <p><b>Why the children table takes every edge.</b> The hierarchy holds one parent per class --
 * the class it extends -- and a class that implements an interface has two supertypes. The parent
 * slot keeps the first, because the upward walks follow it and the superclass is the more
 * meaningful of the two.
 *
 * <p>The children table is the other direction, and it is the one the virtual dispatch walks: it
 * asks which classes are BELOW the class a call names, and takes the answer as the set of classes
 * whose method may run the call. An implementing class IS below the interface, so the edge belongs
 * there. It used not to: the children table was only written for the class that won the parent
 * slot, so the interface edge was lost and a call through the interface dispatched to nothing.
 *
 * <p><b>Why the edge has to survive the merge.</b> The engine reads the MERGED program, and the
 * merge used to copy the parent slot alone. The interface edge is exactly the edge that does not
 * win that slot, so the merge dropped it -- and the dispatch, which walks the merged view downward,
 * found nothing below the interface.
 *
 * <p>The cases claim:
 *
 * <ul>
 *   <li>the class is a child of its superclass AND of the interface it implements;
 *   <li>the parent slot still names the superclass;
 *   <li>an edge declared twice lists the child once;
 *   <li>every edge is kept, so the merge can carry them all;
 *   <li>the merged program still holds the interface edge.
 * </ul>
 */
@DisplayName("A class that extends one class and implements an interface is below both")
class ClassHierarchyInterfaceEdgeTest {

  @TempDir Path tmp;

  @Test
  @DisplayName("the class is a child of the interface it implements")
  void theClassIsAChildOfTheInterfaceItImplements() {
    TacProgram program = new TacProgram(tmp.resolve("Demo.java"), "");

    program.registerClassParent("Impl", "Base");
    program.registerClassParent("Impl", "Runner");

    assertThat(program.classToChildren().get("Runner"))
        .as("an implementing class is below the interface, and the dispatch walks this table")
        .containsExactly("Impl");
    assertThat(program.classToChildren().get("Base")).containsExactly("Impl");
  }

  @Test
  @DisplayName("the parent slot still names the superclass")
  void theParentSlotStillNamesTheSuperclass() {
    TacProgram program = new TacProgram(tmp.resolve("Demo.java"), "");

    program.registerClassParent("Impl", "Base");
    program.registerClassParent("Impl", "Runner");

    assertThat(program.classToParent().get("Impl"))
        .as("the upward walks follow the superclass: it is the more meaningful supertype")
        .isEqualTo("Base");
  }

  @Test
  @DisplayName("an edge declared twice lists the child once")
  void anEdgeDeclaredTwiceListsTheChildOnce() {
    TacProgram program = new TacProgram(tmp.resolve("Demo.java"), "");

    program.registerClassParent("Impl", "Runner");
    program.registerClassParent("Impl", "Runner");

    assertThat(program.classToChildren().get("Runner"))
        .as("the children list is a list of classes, not a list of declarations")
        .containsExactly("Impl");
  }

  @Test
  @DisplayName("every edge is kept, not only the one that won the parent slot")
  void everyEdgeIsKeptNotOnlyTheOneThatWonTheParentSlot() {
    TacProgram program = new TacProgram(tmp.resolve("Demo.java"), "");

    program.registerClassParent("Impl", "Base");
    program.registerClassParent("Impl", "Runner");

    assertThat(program.classEdges().get("Impl"))
        .as("the parent slot holds one supertype; the edges hold them all")
        .containsExactly("Base", "Runner");
  }

  @Test
  @DisplayName("the merged program still holds the interface edge")
  void theMergedProgramStillHoldsTheInterfaceEdge() {
    TacProgram file = new TacProgram(tmp.resolve("Impl.java"), "");
    file.registerClassParent("Impl", "Base");
    file.registerClassParent("Impl", "Runner");

    TacProgram merged = new MergedProgram(List.of(file)).asProgram();

    assertThat(merged.classToChildren().get("Runner"))
        .as("the engine reads the merged view, and the dispatch walks it downward")
        .containsExactly("Impl");
    assertThat(merged.classToParent().get("Impl"))
        .as("the superclass still wins the parent slot after the merge")
        .isEqualTo("Base");
  }
}
