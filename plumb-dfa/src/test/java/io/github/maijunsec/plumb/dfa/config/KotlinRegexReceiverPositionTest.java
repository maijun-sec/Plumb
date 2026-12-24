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

import io.github.maijunsec.plumb.tac.ir.SourceLanguage;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The Kotlin regex extension: the pattern is the string the call is made on.
 *
 * <p><b>The defect this pins.</b> {@code String.toRegex()} is an EXTENSION function: the source
 * passes it no argument, and the pattern is the RECEIVER -- the string the call is made on. The
 * catalogue's Kotlin entry claimed argument 0, "the first user argument", and a call that passes no
 * user argument has none: the position pointed past the end of the argument list, so the sink was
 * structurally unreachable. The rule was registered, and the coverage report claimed the CWE was
 * handled.
 *
 * <p><b>Why the receiver and not argument 0.</b> The TAC's CALL instruction keeps the receiver in
 * {@code args[0]} and the user arguments from {@code args[1]} onwards, so "the receiver" and "the
 * first user argument" are two different slots -- and for an extension function only the first one
 * holds the pattern.
 *
 * <p><b>Why the other two assertions are here.</b> The Java and Scala entries sit in the same
 * family and take the pattern as their first user argument, and they still do: one entry moved, not
 * the family.
 */
@DisplayName("Catalogue: the Kotlin regex pattern is the receiver")
class KotlinRegexReceiverPositionTest {

  @Test
  @DisplayName("toRegex takes the pattern from the string it is called on")
  void toRegexTakesThePatternFromTheReceiver() {
    EngineConfig config = ConfigLoader.loadFromClasspath();

    assertThat(
            config
                .sinkFamilies()
                .byName("regex.sinks")
                .orElseThrow()
                .argIndexesFor("kotlin.text.toRegex/0", SourceLanguage.KOTLIN))
        .as("toRegex() takes no argument: the pattern is the string it is called on")
        .containsExactly(SinkFamily.RECEIVER_ARG_INDEX);
  }

  @Test
  @DisplayName("the Java and Scala entries still take the pattern as their first argument")
  void theJavaAndScalaEntriesStillTakeTheFirstArgument() {
    EngineConfig config = ConfigLoader.loadFromClasspath();

    assertThat(
            config
                .sinkFamilies()
                .byName("regex.sinks")
                .orElseThrow()
                .argIndexesFor("java.util.regex.Pattern.compile/1", SourceLanguage.JAVA))
        .as("Pattern.compile's first argument is the pattern")
        .containsExactly(0);

    assertThat(
            config
                .sinkFamilies()
                .byName("regex.sinks")
                .orElseThrow()
                .argIndexesFor("java.util.regex.Pattern.compile/1", SourceLanguage.SCALA))
        .as("and the Scala front end names the same call, so the same position holds")
        .containsExactly(0);
  }
}
