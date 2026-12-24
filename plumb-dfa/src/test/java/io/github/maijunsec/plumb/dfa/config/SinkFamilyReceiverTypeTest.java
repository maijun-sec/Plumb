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

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The receiver type of a callee signature is read whole.
 *
 * <p><b>Why the two answers matter.</b> A script front end puts the directory the file lives in in
 * front of the class, so a receiver reads as {@code "modA/store.UserStore"} -- a module path and a
 * class name in one string. Two contracts read it:
 *
 * <ul>
 *   <li>the bare-class pattern check asks for the receiver type, and it has to be the WHOLE type: a
 *       pattern that names {@code UserStore} must not match a receiver that is something else;
 *   <li>the relaxed-variant gate asks whether the receiver is a SIMPLE name, and a simple name is a
 *       type with no dot in it. The gate decides whether the prefix-optional form of a pattern is
 *       consulted at all, and it is the fallback that keeps a framework sink reachable when the
 *       symbol solver could not resolve the receiver.
 * </ul>
 *
 * <p><b>Why the cut has to be the last slash.</b> The arity separator is the last slash, and the
 * module path holds slashes of its own. A reader that cuts at the first slash reads the module name
 * as the qualified name, and then the receiver type is gone -- the type is read as no type at all.
 *
 * <p><b>What the case claims.</b> The type is read whole, and a simple name stays a simple name
 * even when a module path sits in front of it.
 */
@DisplayName("The receiver type of a callee signature is read whole")
class SinkFamilyReceiverTypeTest {

  @Test
  @DisplayName("the receiver type keeps its module path")
  void theReceiverTypeKeepsItsModulePath() {
    assertThat(SinkFamily.SinkPattern.receiverTypeOf("modA/store.UserStore.run/1"))
        .as("the type is what is left of the qualified name")
        .isEqualTo("modA/store.UserStore");
  }

  @Test
  @DisplayName("the receiver type keeps a Go package path")
  void theReceiverTypeKeepsAGoPackagePath() {
    // A Go type is named "import/path.Name", so a method of *sql.DB is called
    // "database/sql.DB.Close/0" -- TWO slashes, and the first one is not the arity separator.
    assertThat(SinkFamily.SinkPattern.receiverTypeOf("database/sql.DB.Close/0"))
        .as("the type is what is left of the qualified name")
        .isEqualTo("database/sql.DB");
  }

  @Test
  @DisplayName("a receiver that carries no module is read as it is")
  void aReceiverThatCarriesNoModuleIsReadAsItIs() {
    assertThat(SinkFamily.SinkPattern.receiverTypeOf("UserStore.run/1"))
        .as("the shape without a module reads the same way")
        .isEqualTo("UserStore");
  }

  @Test
  @DisplayName("a simple name behind a module path is still a simple name")
  void aSimpleNameBehindAModulePathIsStillASimpleName() {
    assertThat(SinkFamily.hasSimpleNameReceiver("modA/UserStore.run/1"))
        .as("the relaxed variant stays reachable for a receiver the solver could not resolve")
        .isTrue();
  }

  @Test
  @DisplayName("a qualified receiver is not a simple name")
  void aQualifiedReceiverIsNotASimpleName() {
    assertThat(SinkFamily.hasSimpleNameReceiver("modA/store.UserStore.run/1"))
        .as("a qualified receiver must not reach the relaxed variant")
        .isFalse();
  }
}
