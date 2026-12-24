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
package io.github.maijunsec.plumb.dfa.config;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * A receiver that carries a module still matches the family that names the class.
 *
 * <p><b>Why this claim lives here.</b> The catalogue names library classes by their own name, but a
 * callee's receiver may carry a module in front of the class: {@code "modA/store.UserStore.run/1"}.
 * The family matches by dropping the module and reading the class name that is left. That reading
 * cuts the signature at its arity slash, and the arity slash is the LAST one -- the module's own
 * path holds slashes too. A reader that cuts at the first slash reads the module name as the class
 * name, and the sink is then MISSED: the scan is green, the rule is registered, and the case it was
 * written for is not reported.
 *
 * <p><b>What the case claims.</b> The family matches the module-qualified receiver, and it still
 * says no for a receiver that names another class -- so a reader that matches everything is not
 * what is being claimed.
 */
@DisplayName("A receiver that carries a module still matches the family that names the class")
class SinkFamilyModuleReceiverTest {

  private static final String CLASS_PATTERN = "^UserStore\\.run";

  @Test
  @DisplayName("a receiver that carries a module still matches")
  void aReceiverThatCarriesAModuleStillMatches() {
    SinkFamily family = family();

    assertThat(family.matchPattern("modA/store.UserStore.run/1"))
        .as("the module is dropped and the class name is read from what is left")
        .isNotNull();
  }

  @Test
  @DisplayName("a receiver without a module still matches")
  void aReceiverWithoutAModuleStillMatches() {
    SinkFamily family = family();

    assertThat(family.matchPattern("UserStore.run/1"))
        .as("the shape without a module is not affected")
        .isNotNull();
  }

  @Test
  @DisplayName("a receiver that names another class does not match")
  void aReceiverThatNamesAnotherClassDoesNotMatch() {
    SinkFamily family = family();

    assertThat(family.matchPattern("modA/store.OtherStore.run/1"))
        .as("the class is named, so the family is not the one that matches")
        .isNull();
  }

  private static SinkFamily family() {
    return new SinkFamily("test.module-receiver", "CWE-89", "HIGH", true, List.of(CLASS_PATTERN));
  }
}
