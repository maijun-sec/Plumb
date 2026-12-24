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
package io.github.maijunsec.plumb.tac.frontend.go;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The Go language version a module declares must reach the sidecar.
 *
 * <h2>Why this is worth pinning</h2>
 *
 * <p>The version decides the scope of a range variable: Go 1.22 and later give every iteration its
 * own variable, and the versions before it share one variable across the iterations. A program
 * built with one rule and modelled with the other is a program the analysis does not describe.
 *
 * <p>The sidecar is told the version by the caller, because the version is a build fact. A capture
 * knows it outright -- the compiler is invoked with {@code -lang=go1.x} -- but a scan with no
 * capture has only the module's own build description. The discovery read that file for the module
 * path and stopped there, so the version stayed unknown and the sidecar modelled every program with
 * the rule of the versions before Go 1.22.
 *
 * <p>The loss is invisible in the findings: it is a program-level loss, and it says "the scope of a
 * range variable is not known", not "a finding is missing". So it is pinned here, on the value that
 * leaves the discovery.
 */
@DisplayName("Go: the language version a module declares reaches the sidecar")
class GoModuleVersionTest {

  @Test
  @DisplayName("a module that declares a version states it")
  void aModuleThatDeclaresAVersionStatesIt(@TempDir Path directory) throws IOException {
    Path moduleRoot = moduleWith(directory, "module example.com/m\n\ngo 1.21\n");

    assertThat(GoProjectDiscovery.goVersionOf(moduleRoot)).isEqualTo("go1.21");
  }

  @Test
  @DisplayName("a patch version is kept as it is declared")
  void aPatchVersionIsKeptAsItIsDeclared(@TempDir Path directory) throws IOException {
    Path moduleRoot = moduleWith(directory, "module example.com/m\n\ngo 1.27.0\n");

    assertThat(GoProjectDiscovery.goVersionOf(moduleRoot)).isEqualTo("go1.27.0");
  }

  @Test
  @DisplayName("a module that declares no version leaves it unknown")
  void aModuleThatDeclaresNoVersionLeavesItUnknown(@TempDir Path directory) throws IOException {
    Path moduleRoot = moduleWith(directory, "module example.com/m\n");

    assertThat(GoProjectDiscovery.goVersionOf(moduleRoot)).isNull();
  }

  @Test
  @DisplayName("a debug directive is not the version directive")
  void aDebugDirectiveIsNotTheVersionDirective(@TempDir Path directory) throws IOException {
    Path moduleRoot =
        moduleWith(directory, "module example.com/m\n\ngo 1.21\n\ngodebug default=go1.21\n");

    assertThat(GoProjectDiscovery.goVersionOf(moduleRoot)).isEqualTo("go1.21");
  }

  @Test
  @DisplayName("a directory without a module file leaves the version unknown")
  void aDirectoryWithoutAModuleFileLeavesTheVersionUnknown(@TempDir Path directory) {
    assertThat(GoProjectDiscovery.goVersionOf(directory)).isNull();
  }

  @Test
  @DisplayName("the version reaches every package of the module")
  void theVersionReachesEveryPackageOfTheModule(@TempDir Path directory) throws IOException {
    Path moduleRoot = moduleWith(directory, "module example.com/m\n\ngo 1.22\n");
    Path nested = Files.createDirectories(moduleRoot.resolve("internal/store"));
    Files.writeString(nested.resolve("store.go"), "package store\n\nfunc Use() {}\n");

    List<GoPackage> packages =
        GoProjectDiscovery.packagesOf(moduleRoot, GoProjectDiscovery.modulePathOf(moduleRoot));

    assertThat(packages).as("both packages of the module are discovered").hasSize(2);
    assertThat(packages)
        .as("every package is told the version the module declares")
        .allSatisfy(pkg -> assertThat(pkg.goVersion()).isEqualTo("go1.22"));
  }

  /**
   * Writes a module file and a Go file into a directory, and returns the module's root.
   *
   * @param directory the directory to write into
   * @param goMod the module file's content
   * @return the module's root
   */
  private static Path moduleWith(Path directory, String goMod) throws IOException {
    Path moduleRoot = Files.createDirectories(directory.resolve("project"));
    Files.writeString(moduleRoot.resolve("go.mod"), goMod);
    Files.writeString(moduleRoot.resolve("main.go"), "package main\n\nfunc main() {}\n");
    return moduleRoot;
  }
}
