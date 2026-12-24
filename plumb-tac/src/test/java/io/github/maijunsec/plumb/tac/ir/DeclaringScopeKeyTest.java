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
import java.util.Map;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * A TOP-LEVEL function's identity carries the SCOPE that declares it.
 *
 * <p><b>Why the scope is part of the identity.</b> A function's signature does not name the class
 * that declares it, so the declaring class is what tells two same-named methods apart -- and the
 * merged program keys its functions by the class AND the signature for exactly that reason. A
 * top-level function has no class, so nothing told two files' {@code run()} apart: they were one
 * entry in every table keyed by the signature, the merge kept one of them and dropped the other,
 * and the dropped file's body was never analysed. A sink inside it was a finding that was never
 * reported, and the file looked analysed and clean.
 *
 * <p><b>What the scope is.</b> The scope that declares a function no class declares: the file that
 * holds it. A file declares one function of a name, so the scope names one function where the
 * signature names two.
 *
 * <p><b>Why the class still wins.</b> A method's owner is its class, and a method carries no scope:
 * a front end that filled one in for a method would be naming the file the method lives in, which
 * is not what an owner's key is.
 */
@DisplayName("A top-level function's identity carries the scope that declares it")
class DeclaringScopeKeyTest {

  /** The signature two files' top-level functions share. */
  private static final String SIGNATURE = "\\run(any):any";

  @Test
  @DisplayName("a top-level function is keyed by its scope and its signature")
  void aTopLevelFunctionIsKeyedByItsScopeAndItsSignature() {
    TacFunction function = function(null, "a.php");

    assertThat(TacProgram.mergedKey(function))
        .as("the scope is the owner of a function no class declares")
        .isEqualTo("a.php :: " + SIGNATURE);
  }

  @Test
  @DisplayName("two files' functions of the same name are two keys")
  void twoFilesFunctionsOfTheSameNameAreTwoKeys() {
    TacFunction first = function(null, "a.php");
    TacFunction second = function(null, "b.php");

    assertThat(TacProgram.mergedKey(first))
        .as("the two functions must not share one key, or the merge drops one of them")
        .isNotEqualTo(TacProgram.mergedKey(second));
  }

  @Test
  @DisplayName("the merged program keeps both of them")
  void theMergedProgramKeepsBothOfThem() {
    TacProgram first = program("a.php", function(null, "a.php"));
    TacProgram second = program("b.php", function(null, "b.php"));

    MergedProgram merged = new MergedProgram(List.of(first, second));

    assertThat(merged.functions())
        .as("both bodies have to survive the merge, or one file is never analysed")
        .hasSize(2);
  }

  @Test
  @DisplayName("a method is keyed by its class, not by a scope")
  void aMethodIsKeyedByItsClassNotByAScope() {
    TacFunction method = function("App\\Service", "a.php");

    assertThat(TacProgram.mergedKey(method))
        .as("the owner of a method is its class")
        .isEqualTo("App\\Service :: " + SIGNATURE);
  }

  @Test
  @DisplayName("a function with no class and no scope is keyed by its signature")
  void aFunctionWithNoClassAndNoScopeIsKeyedByItsSignature() {
    TacFunction function = function(null, null);

    assertThat(TacProgram.mergedKey(function))
        .as("a front end that declares no scope leaves the key as it was")
        .isEqualTo(SIGNATURE);
  }

  /**
   * A top-level function of one file.
   *
   * @param enclosingClass the class that declares it, or null
   * @param scope the scope that declares it, or null
   * @return the function
   */
  private static TacFunction function(String enclosingClass, String scope) {
    return new TacFunction(
        "run",
        SIGNATURE,
        TacType.VOID,
        List.of(),
        List.of(),
        List.of(),
        List.of(),
        List.of(),
        Map.of(),
        Map.of(),
        enclosingClass,
        SourceOrigin.SOURCE,
        List.of(),
        SourceLanguage.PHP,
        IrPrecision.SOURCE_FULL,
        false,
        Map.of(),
        null,
        List.of(),
        TacMemberKind.METHOD,
        List.of(),
        scope);
  }

  /**
   * A program holding one function.
   *
   * @param fileName the file the function came from
   * @param function the function
   * @return the program
   */
  private static TacProgram program(String fileName, TacFunction function) {
    TacProgram program = new TacProgram(Path.of(fileName), fileName);
    program.addFunction(function);
    return program;
  }
}
