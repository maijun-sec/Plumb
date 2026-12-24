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
package io.github.maijunsec.plumb.tac.frontend.kotlin;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;
import org.junit.jupiter.api.Test;

/**
 * The standard library that is merged into an archive.
 *
 * <p>These tests pin the SHAPE of the library root, not the contents of a real standard library:
 * what matters is that the library is found where the packaging put it, and that nothing else comes
 * with it.
 */
class MergedKotlinStdlibTest {

  /**
   * The standard library is taken out of the archive that carries it.
   *
   * <p>WHY THIS IS PINNED. The packaged form is one archive, so the standard library is not on the
   * classpath as a jar of its own. A library root is a jar or a directory and a jar cannot be read
   * in part, so the library has to be copied out -- and the copy has to hold the library and
   * nothing else, or the analysed code would resolve against the program's own classes.
   */
  @Test
  void takesTheStandardLibraryOutOfTheArchiveThatCarriesIt() throws IOException {
    Path archive =
        archiveWith(
            "kotlin/Unit.class",
            "kotlin/collections/CollectionsKt.class",
            "io/github/maijunsec/plumb/Other.class");

    Path root = MergedKotlinStdlib.libraryRoot(archive);

    assertThat(root).isNotNull();
    assertThat(entriesOf(root))
        .containsExactlyInAnyOrder("kotlin/Unit.class", "kotlin/collections/CollectionsKt.class");
  }

  /**
   * The copy carries the library's MODULE METADATA.
   *
   * <p>WHY THIS IS PINNED. The session learns what a library provides from the library's module
   * metadata, not from its classes: a library root whose metadata is missing has no packages, so
   * the classes in it resolve to nothing. A copy of the classes alone is a library the session can
   * see and cannot read -- and the copy looks complete, so nothing says what is missing.
   */
  @Test
  void carriesTheModuleMetadataThatSaysWhichPackagesTheLibraryDeclares() throws IOException {
    Path archive =
        archiveWith(
            "kotlin/Unit.class",
            "META-INF/kotlin-stdlib.kotlin_module",
            "META-INF/kotlin-stdlib-jdk8.kotlin_module",
            "META-INF/other-library.kotlin_module");

    Path root = MergedKotlinStdlib.libraryRoot(archive);

    assertThat(root).isNotNull();
    assertThat(entriesOf(root))
        .containsExactlyInAnyOrder(
            "kotlin/Unit.class",
            "META-INF/kotlin-stdlib.kotlin_module",
            "META-INF/kotlin-stdlib-jdk8.kotlin_module");
  }

  /**
   * An archive without the standard library has no library root.
   *
   * <p>WHY THIS IS PINNED. The search walks the classpath, and most of what is on it does not carry
   * the library. An archive that does not carry it must not be mistaken for one that does, or the
   * session would be given a library root with nothing in it.
   */
  @Test
  void anArchiveWithoutTheStandardLibraryHasNoLibraryRoot() throws IOException {
    Path archive = archiveWith("io/github/maijunsec/plumb/Other.class");

    assertThat(MergedKotlinStdlib.libraryRoot(archive)).isNull();
  }

  /**
   * A directory is not an archive.
   *
   * <p>WHY THIS IS PINNED. The classpath holds directories too -- a build output, for one -- and a
   * directory cannot carry a merged library.
   */
  @Test
  void aDirectoryIsNotAnArchive() throws IOException {
    Path directory = Files.createTempDirectory("plumb-merged-stdlib-test");

    assertThat(MergedKotlinStdlib.libraryRoot(directory)).isNull();
  }

  /**
   * The library is taken out once.
   *
   * <p>WHY THIS IS PINNED. Copying an archive's contents is not free, and a run may build more than
   * one session. The second session must get the same root, not a second copy.
   */
  @Test
  void theLibraryIsTakenOutOnlyOnce() throws IOException {
    Path archive = archiveWith("kotlin/Unit.class");

    Path first = MergedKotlinStdlib.libraryRoot(archive);
    Path second = MergedKotlinStdlib.libraryRoot(archive);

    assertThat(second).isEqualTo(first);
  }

  /**
   * Writes an archive with the given entries.
   *
   * @param names the entry names
   * @return the archive
   * @throws IOException when the archive could not be written
   */
  private static Path archiveWith(String... names) throws IOException {
    Path archive = Files.createTempFile("plumb-merged-stdlib-test", ".jar");
    try (OutputStream out = Files.newOutputStream(archive);
        ZipOutputStream zip = new ZipOutputStream(out)) {
      for (String name : names) {
        zip.putNextEntry(new ZipEntry(name));
        zip.write(name.getBytes(StandardCharsets.UTF_8));
        zip.closeEntry();
      }
    }
    return archive;
  }

  /**
   * The entry names of an archive.
   *
   * @param archive the archive to read
   * @return the entry names
   * @throws IOException when the archive could not be read
   */
  private static List<String> entriesOf(Path archive) throws IOException {
    List<String> names = new ArrayList<>();
    try (ZipFile file = new ZipFile(archive.toFile())) {
      Enumeration<? extends ZipEntry> entries = file.entries();
      while (entries.hasMoreElements()) {
        names.add(entries.nextElement().getName());
      }
    }
    return names;
  }
}
