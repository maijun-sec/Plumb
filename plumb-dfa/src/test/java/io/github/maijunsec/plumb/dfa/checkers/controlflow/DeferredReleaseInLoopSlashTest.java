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
package io.github.maijunsec.plumb.dfa.checkers.controlflow;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The rule reads the method name of the callee it is handed.
 *
 * <p><b>What the rule does.</b> A release that a loop defers to the end of the function holds a
 * resource for every iteration. The rule finds the releases by their METHOD NAME, because that is
 * the part of the callee signature that says what the call does.
 *
 * <p><b>Why the method name is not the whole signature.</b> A signature's qualified name may hold a
 * slash of its own. A Go type is named {@code import/path.Name}, so a deferred {@code db.Close()}
 * on a {@code *sql.DB} is called {@code "database/sql.DB.Close/0"} -- TWO slashes -- and the method
 * name is the part after the LAST dot of the qualified name, while the qualified name ends at the
 * LAST slash. A reader that cuts at the first slash reads the package path as the method name, and
 * then the rule does not recognise the release it was written for: the finding is not reported, and
 * the scan is green.
 *
 * <p><b>What is NOT claimed here.</b> This is the READING. The rule's own reachability has its own
 * witness ({@code DeferredReleaseInLoopCheckerTest}), and the Go front end that emits the deferred
 * call is a sidecar this machine cannot run.
 */
@DisplayName("The rule reads the method name of the callee it is handed")
class DeferredReleaseInLoopSlashTest {

  @Test
  @DisplayName("a deferred release on a type in a nested package is recognised")
  void aDeferredReleaseOnATypeInANestedPackageIsRecognised() {
    assertThat(DeferredReleaseInLoopChecker.isRelease("database/sql.DB.Close/0"))
        .as("the method name is read from the qualified name, not from the package path")
        .isTrue();
  }

  @Test
  @DisplayName("a deferred release in a package without a nested path is recognised")
  void aDeferredReleaseInAPackageWithoutANestedPathIsRecognised() {
    assertThat(DeferredReleaseInLoopChecker.isRelease("os.File.Close/0"))
        .as("the shape without a nested path reads the same way")
        .isTrue();
  }

  @Test
  @DisplayName("a call that releases nothing is not a release")
  void aCallThatReleasesNothingIsNotARelease() {
    assertThat(DeferredReleaseInLoopChecker.isRelease("database/sql.DB.Query/0"))
        .as("a query postpones nothing that holds a resource")
        .isFalse();
  }
}
