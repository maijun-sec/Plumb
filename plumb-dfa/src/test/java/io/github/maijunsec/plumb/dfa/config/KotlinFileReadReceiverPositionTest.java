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
 * The Kotlin file read: the file the caller chose is the receiver.
 *
 * <p><b>The defect this pins.</b> {@code File.readText()} and {@code File.readBytes()} are
 * extension functions: the source passes them no argument at all, and the file -- the path the
 * caller chose -- is the receiver. The catalogue's Kotlin entries claimed argument 0, "the first
 * user argument", and a call that passes no user argument has none: the position pointed past the
 * end of the argument list, so the sink was structurally unreachable. The rule was registered, and
 * the coverage report claimed the CWE was handled.
 *
 * <p><b>Why the receiver and not argument 0.</b> The TAC's CALL instruction keeps the receiver in
 * {@code args[0]} and the user arguments from {@code args[1]} onwards, so "the receiver" and "the
 * first user argument" are two different slots -- and for a call that takes no argument only the
 * first one holds anything.
 *
 * <p><b>Why the third assertion is here.</b> The Kotlin path factory takes the path as an argument,
 * and it still does: one entry moved, not the language.
 */
@DisplayName("Catalogue: the Kotlin file read takes the file from the receiver")
class KotlinFileReadReceiverPositionTest {

  @Test
  @DisplayName("readText and readBytes take the file the call is made on")
  void readTextAndReadBytesTakeTheFileFromTheReceiver() {
    EngineConfig config = ConfigLoader.loadFromClasspath();

    assertThat(
            config
                .sinkFamilies()
                .byName("file-path.sinks")
                .orElseThrow()
                .argIndexesFor("kotlin.io.readText/0", SourceLanguage.KOTLIN))
        .as("readText() takes no argument: the file is the string it is called on")
        .containsExactly(SinkFamily.RECEIVER_ARG_INDEX);

    assertThat(
            config
                .sinkFamilies()
                .byName("insecure-comms.sinks")
                .orElseThrow()
                .argIndexesFor("kotlin.io.readBytes/0", SourceLanguage.KOTLIN))
        .as("and the same is true of readBytes() in the family that names it there")
        .containsExactly(SinkFamily.RECEIVER_ARG_INDEX);
  }

  @Test
  @DisplayName("the Kotlin path factory still takes the path as its argument")
  void theKotlinPathFactoryStillTakesThePathAsItsArgument() {
    EngineConfig config = ConfigLoader.loadFromClasspath();

    assertThat(
            config
                .sinkFamilies()
                .byName("file-path.sinks")
                .orElseThrow()
                .argIndexesFor("kotlin.io.path.Path/1", SourceLanguage.KOTLIN))
        .as("Path(path) is given the path")
        .containsExactly(0);
  }
}
