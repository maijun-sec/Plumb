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
package io.github.maijunsec.plumb.main;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The on-disk IR cache must not hand back the program of a file that has changed.
 *
 * <h2>Why the key is the CONTENT and not the path</h2>
 *
 * <p>The key used to be the SHA-1 of the canonical source path. Editing a file kept the same key,
 * so the cache handed back the IR of the PREVIOUS content and the scan reported the findings of a
 * version of the file that no longer existed. That is the worst shape a stale cache has: a scanner
 * that stops reporting a vulnerability after the fix, and reports it again once the cache is
 * deleted.
 *
 * <h2>Why the salt is part of the key</h2>
 *
 * <p>The IR of a file also depends on what it was translated against: the classpath, the language,
 * the release level. The same bytes under a different classpath can produce a different IR, so the
 * scan-level identity is mixed into the key. Two scans over the same tree with the same inputs
 * produce the same key -- and a scan with different inputs produces a different one.
 */
public class OutputLayoutProgramCacheTest {

  /** The scan-level identity of one scan: one classpath, one language, one source root. */
  private static final String SALT = "cp=[]|lang=[java]|src=[]";

  /** Another scan's identity: the same tree, a different classpath. */
  private static final String OTHER_SALT = "cp=[]|lang=[java]|src=[]|lvl=17";

  @Test
  @DisplayName("the same file under the same scan gets the same cache entry")
  void sameInputSameKey(@TempDir Path dir) throws Exception {
    Path source = dir.resolve("A.java");
    Files.writeString(source, "class A { void run() {} }", StandardCharsets.UTF_8);
    OutputLayout layout = new OutputLayout(dir.resolve("out"));

    Path first = layout.programCacheFor(source, SALT);
    Path second = layout.programCacheFor(source, SALT);

    assertThat(first).isEqualTo(second);
    assertThat(first.getFileName().toString()).endsWith(".tac");
    assertThat(first.getParent()).isEqualTo(layout.programsDir());
  }

  @Test
  @DisplayName("a changed file is a DIFFERENT cache entry -- the old one is not served")
  void changedContentDifferentKey(@TempDir Path dir) throws Exception {
    Path source = dir.resolve("A.java");
    Files.writeString(source, "class A { void run() {} }", StandardCharsets.UTF_8);
    OutputLayout layout = new OutputLayout(dir.resolve("out"));
    Path before = layout.programCacheFor(source, SALT);

    Files.writeString(source, "class A { void run() { int x = 1; } }", StandardCharsets.UTF_8);
    Path after = layout.programCacheFor(source, SALT);

    assertThat(after).isNotEqualTo(before);
  }

  @Test
  @DisplayName("another scan identity is another cache entry")
  void differentSaltDifferentKey(@TempDir Path dir) throws Exception {
    Path source = dir.resolve("A.java");
    Files.writeString(source, "class A { void run() {} }", StandardCharsets.UTF_8);
    OutputLayout layout = new OutputLayout(dir.resolve("out"));

    assertThat(layout.programCacheFor(source, SALT))
        .isNotEqualTo(layout.programCacheFor(source, OTHER_SALT));
  }

  @Test
  @DisplayName("the same content at another path is another cache entry")
  void differentPathDifferentKey(@TempDir Path dir) throws Exception {
    Path one = dir.resolve("one").resolve("A.java");
    Path two = dir.resolve("two").resolve("A.java");
    Files.createDirectories(one.getParent());
    Files.createDirectories(two.getParent());
    String body = "class A { void run() {} }";
    Files.writeString(one, body, StandardCharsets.UTF_8);
    Files.writeString(two, body, StandardCharsets.UTF_8);
    OutputLayout layout = new OutputLayout(dir.resolve("out"));

    assertThat(layout.programCacheFor(one, SALT)).isNotEqualTo(layout.programCacheFor(two, SALT));
  }

  @Test
  @DisplayName("a file that cannot be read does not collide with a readable one")
  void unreadableFileStillHasAKey(@TempDir Path dir) throws Exception {
    Path source = dir.resolve("A.java");
    Files.writeString(source, "class A { void run() {} }", StandardCharsets.UTF_8);
    OutputLayout layout = new OutputLayout(dir.resolve("out"));
    Path before = layout.programCacheFor(source, SALT);

    Files.delete(source);

    assertThat(layout.programCacheFor(source, SALT)).isNotEqualTo(before);
  }
}
