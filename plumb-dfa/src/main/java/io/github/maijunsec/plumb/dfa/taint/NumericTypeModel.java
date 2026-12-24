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

import io.github.maijunsec.plumb.tac.ir.SourceLanguage;
import io.github.maijunsec.plumb.tac.ir.TacType;

/**
 * What a numeric type in the TAC says -- and what it does NOT say.
 *
 * <h2>The problem</h2>
 *
 * <p>The script front ends have ONE numeric type. A TypeScript or JavaScript number comes back from
 * the side car as {@code double Floating(11,53)}, because the language has no integer type: every
 * number in it is an IEEE-754 double, and the front end has nothing finer to say. But the TAC's
 * {@code double} is ALSO what a Java {@code double} is, and there the type IS a claim: the program
 * wrote a floating-point value.
 *
 * <p>A checker that reads the type alone cannot tell the two apart, and it gets the answer wrong in
 * the direction that loses findings: the integer-overflow family asks "is this arithmetic on an
 * integer type", and a script's {@code double} says no -- so the whole family was structurally dead
 * in JavaScript and TypeScript, no matter what the program wrote.
 *
 * <h2>What the language tells us</h2>
 *
 * <p>The question "is this {@code double} a claim or the absence of one?" is not a question about
 * the type; it is a question about the TYPE MODEL of the language the code was written in. Java has
 * eight primitive types and the program picks one; a script has one number type and the front end
 * could not have said more. So the language answers it, and the answer is a property of the front
 * end rather than of the program.
 *
 * <h2>What this does NOT claim</h2>
 *
 * <p>It does not claim that a script number is an integer. It claims the opposite: that the front
 * end could not tell, so a rule that asks about integers must ask about the script's numbers rather
 * than skip them. Whether the VALUE is dangerous is still the rule's own question, with its own
 * evidence -- a bound the program wrote, a guard the program wrote.
 */
public final class NumericTypeModel {

  /**
   * The languages whose front end has a single numeric type.
   *
   * <p>TypeScript, JavaScript and ArkTS are the same language for this purpose: a number is a
   * number, and the front end has no way to say more.
   */
  private static boolean hasOneNumericType(SourceLanguage language) {
    if (language == null) {
      return false;
    }
    return language == SourceLanguage.JAVASCRIPT
        || language == SourceLanguage.TYPESCRIPT
        || language == SourceLanguage.ARKTS;
  }

  /**
   * Whether the type is one an integer-arithmetic hazard can live on.
   *
   * <p>The integral types are hazards by themselves. A script's {@code double} is one too, because
   * the language's number IS what the front end could not narrow further -- and a rule that skipped
   * it would skip every number in the language.
   *
   * @param type the destination type of the arithmetic
   * @param language the language the code was written in
   * @return true when the arithmetic on this type can overflow
   */
  public static boolean isArithmeticHazardType(TacType type, SourceLanguage language) {
    if (type == TacType.BYTE
        || type == TacType.SHORT
        || type == TacType.INT
        || type == TacType.LONG
        || type == TacType.UNKNOWN) {
      return true;
    }
    if (type == null) {
      return false;
    }
    // A floating-point value in a language with more than one numeric type is a claim the
    // program made, and a float does not overflow the way an integer does.
    //
    // The KIND is asked rather than the instance, because the script front ends attach a
    // value domain to their numbers: the type in the IR is `double Floating(11,53)`, which
    // is NOT the shared `TacType.DOUBLE` instance, and comparing instances would have said
    // "no" to every number in the language.
    if (type.kind() == TacType.Kind.DOUBLE) {
      return hasOneNumericType(language);
    }
    return false;
  }

  private NumericTypeModel() {}
}
