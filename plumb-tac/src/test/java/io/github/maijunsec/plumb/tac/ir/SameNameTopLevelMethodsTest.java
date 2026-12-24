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

import io.github.maijunsec.plumb.parser.JavaSourceParser;
import io.github.maijunsec.plumb.parser.ParsedSource;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Collectors;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * A file that holds two top-level classes which declare a method of the same name.
 *
 * <p><b>Why the methods used to disappear.</b> A top-level class's method signature does not carry
 * the class name: {@code handle(String)} is the signature of {@code First.handle} and of {@code
 * Second.handle} alike. Keyed by the signature alone, the second method replaced the first in the
 * program's function table -- and the first method's BODY was never analysed. A sink inside it is a
 * finding that is never reported, and nothing in the scan says the file was only half read: the
 * file looks analysed and clean.
 *
 * <p><b>Why the key carries the class.</b> The merged program already keyed its functions by the
 * declaring class AND the signature, because the merge happens after the per-file program has
 * already dropped one of the two -- so the merge never saw it. The per-file program uses the same
 * key now, and the two views agree.
 *
 * <p><b>Why a lookup by signature still answers.</b> The key of a function changed, and a lot of
 * code looks a function up by its signature (the call-graph builders use it as the predicate "does
 * the program contain this callee?"). The lookup answers with the LAST writer, exactly as it did
 * before, so nothing that asks by signature changes its answer.
 */
class SameNameTopLevelMethodsTest {

  @TempDir Path tmp;

  private static final String SOURCE =
      """
      package app;

      public class First {
        void handle(String value) {
          System.out.println(value);
        }
      }

      class Second {
        void handle(String value) {
          System.out.println(value);
        }
      }
      """;

  @Test
  @DisplayName("both top-level classes keep their own method")
  void bothTopLevelClassesKeepTheirOwnMethod() throws Exception {
    TacProgram program = translate();

    List<String> owners =
        program.functions().stream()
            .filter(fn -> "handle(String):void".equals(fn.signature()))
            .map(TacFunction::enclosingClass)
            .map(SameNameTopLevelMethodsTest::simpleName)
            .collect(Collectors.toList());

    assertThat(owners)
        .as("a file's own program must not drop one of two same-named methods")
        .containsExactlyInAnyOrder("First", "Second");
  }

  @Test
  @DisplayName("a lookup by signature still answers")
  void aLookupBySignatureStillAnswers() throws Exception {
    TacProgram program = translate();

    TacFunction found = program.function("handle(String):void");

    assertThat(found).as("a lookup by signature must still find the method").isNotNull();
    assertThat(found.signature()).isEqualTo("handle(String):void");
  }

  @Test
  @DisplayName("the merged program holds both as well")
  void theMergedProgramHoldsBothAsWell() throws Exception {
    TacProgram program = translate();

    MergedProgram merged = new MergedProgram(List.of(program));

    List<String> owners =
        merged.functions().stream()
            .filter(fn -> "handle(String):void".equals(fn.signature()))
            .map(TacFunction::enclosingClass)
            .map(SameNameTopLevelMethodsTest::simpleName)
            .collect(Collectors.toList());

    assertThat(owners)
        .as("the merged view must agree with the per-file view")
        .containsExactlyInAnyOrder("First", "Second");
  }

  /**
   * The short name of a class: the last dot-separated segment.
   *
   * <p>The IR spells a class with its package ({@code app.First}), and the package is part of the
   * class's identity -- two classes of the same name in two packages are two classes. The witness
   * asks about the METHOD, though, and the method's name is what the short form carries.
   */
  private static String simpleName(String qualified) {
    if (qualified == null || qualified.isEmpty()) {
      return qualified;
    }
    int dot = qualified.lastIndexOf('.');
    return dot < 0 ? qualified : qualified.substring(dot + 1);
  }

  // ---- the harness ---------------------------------------------------------------------------

  /** Translate the source and return the program under test. */
  private TacProgram translate() throws Exception {
    Path file = tmp.resolve("SameName.java");
    Files.writeString(file, SOURCE);
    ParsedSource parsed = new JavaSourceParser().parse(file);
    return new io.github.maijunsec.plumb.tac.translate.TacTranslator(parsed).translate();
  }
}
