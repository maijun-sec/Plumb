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
package io.github.maijunsec.plumb.tac.frontend.sidecar;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.github.maijunsec.plumb.tac.frontend.ts.TsSidecarClient;
import io.github.maijunsec.plumb.tac.frontend.ts.TsTacFrontend;
import io.github.maijunsec.plumb.tac.ir.SourceLanguage;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacInstruction;
import io.github.maijunsec.plumb.tac.ir.TacOperand;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * A numeric constant keeps its value on the way in from the side car.
 *
 * <h2>Why this is pinned</h2>
 *
 * <p>The side cars write a constant's value on the wire, and a number may be written either way: as
 * a JSON number ({@code "value": 0}) or as its text ({@code "value": "0"}). They are the same
 * constant, and the reader has to understand both.
 *
 * <p>It did not. The reader asked for the member as a string, so a value that arrived as a JSON
 * number came back as nothing at all -- and the constant became the empty string. An array index
 * was the first thing to go: the engine saw an array whose elements were all stored under the key
 * {@code ""}, so it could not tell one element from another, and a collection built out of
 * constants looked empty.
 *
 * <p>That is a hole in the FRONT end, and a hole in the front end is invisible from the outside:
 * the engine does not see a program it cannot read, it sees a program that says nothing.
 *
 * <h2>Why the index is the thing to look at</h2>
 *
 * <p>An array literal is stored element by element, and each store carries the index it writes at.
 * The index is the only place where the number has to survive for the engine to know which element
 * is which -- so the test looks at exactly that.
 */
@DisplayName("TAC: a numeric constant keeps its value")
class NumericConstantFidelityTest {

  /** A program whose array literal is stored element by element. */
  private static final String TS_ARRAY_LITERAL =
      """
      export function handler(value: string): string {
        const names = ["config.json", "index.html", "readme.md"];
        const picked = names[1];
        return picked + value;
      }
      """;

  /** The same program in JavaScript. */
  private static final String JS_ARRAY_LITERAL =
      """
      function handler(value) {
        const names = ["config.json", "index.html", "readme.md"];
        const picked = names[1];
        return picked + value;
      }
      module.exports = { handler };
      """;

  /**
   * The index an array store writes at.
   *
   * @param instructions the function's instructions
   * @return the index, or null when the stores carry none
   */
  private static Integer indexOfFirstStore(List<TacInstruction> instructions) {
    for (TacInstruction instruction : instructions) {
      if (instruction.kind != TacInstruction.Kind.ARRAYSTORE) continue;
      if (!(instruction.lhs2 instanceof TacOperand.Const key)) continue;
      if (key.kind() != TacOperand.Const.Kind.INT) continue;
      if (!(key.value() instanceof Integer index)) continue;
      return index;
    }
    return null;
  }

  /** The index an array store writes at, as it arrives from the side car. */
  @Test
  @DisplayName("the index of an array literal survives the side car in TypeScript")
  void theIndexOfAnArrayLiteralSurvivesTheSidecarInTypeScript(@TempDir Path directory) {
    assumeTrue(tsAvailable(), "the TypeScript front end needs Node and its compiler dependency");

    List<TacFunction> functions =
        parse(TS_ARRAY_LITERAL, directory.resolve("app.ts"), SourceLanguage.TYPESCRIPT);

    assertThat(functions).as("the program must lower into functions").isNotEmpty();
    List<Integer> indexes = new ArrayList<>();
    for (TacFunction function : functions) {
      Integer index = indexOfFirstStore(function.instructions());
      if (index != null) indexes.add(index);
    }
    assertThat(indexes)
        .as("the stores carry the index they write at, so the elements stay apart")
        .isNotEmpty();
    assertThat(indexes).contains(0);
  }

  /** The same proof, in JavaScript. */
  @Test
  @DisplayName("the index of an array literal survives the side car in JavaScript")
  void theIndexOfAnArrayLiteralSurvivesTheSidecarInJavaScript(@TempDir Path directory) {
    assumeTrue(tsAvailable(), "the TypeScript front end needs Node and its compiler dependency");

    List<TacFunction> functions =
        parse(JS_ARRAY_LITERAL, directory.resolve("app.js"), SourceLanguage.JAVASCRIPT);

    assertThat(functions).as("the program must lower into functions").isNotEmpty();
    List<Integer> indexes = new ArrayList<>();
    for (TacFunction function : functions) {
      Integer index = indexOfFirstStore(function.instructions());
      if (index != null) indexes.add(index);
    }
    assertThat(indexes)
        .as("the stores carry the index they write at, so the elements stay apart")
        .isNotEmpty();
    assertThat(indexes).contains(0);
  }

  /**
   * Lower a program with the script-language front end.
   *
   * @param source the source text
   * @param file the file the source came from
   * @param language the language the source is written in
   * @return the functions the program lowered into
   */
  private static List<TacFunction> parse(String source, Path file, SourceLanguage language) {
    try {
      java.nio.file.Files.writeString(file, source);
    } catch (java.io.IOException ex) {
      throw new java.io.UncheckedIOException(ex);
    }
    TsTacFrontend frontend = new TsTacFrontend(language);
    return frontend.parse(source, file, null).functions();
  }

  /**
   * Whether the TypeScript front end can run here.
   *
   * <p>The side car needs Node, its own script and the compiler package it imports; the absence of
   * any of them is a missing environment rather than a broken product.
   */
  private static boolean tsAvailable() {
    return TsSidecarClient.locateNode() != null && TsSidecarClient.locateScript(null) != null;
  }
}
