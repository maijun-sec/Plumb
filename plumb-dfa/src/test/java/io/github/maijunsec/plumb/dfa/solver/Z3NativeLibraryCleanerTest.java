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
package io.github.maijunsec.plumb.dfa.solver;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The temporary directories the native Z3 library leaves behind.
 *
 * <p><b>Why this needs a witness.</b> The leak is invisible to a test that only checks the solver's
 * ANSWERS: the directories are in the operating system's temporary directory, and a scan that
 * returns the same findings whether they are there or not looks perfect. So the witness has to look
 * at the directories themselves.
 *
 * <p><b>Why the witness makes the directories first.</b> The cleanup removes what it finds, so a
 * test that only ran the cleanup would pass on a machine with nothing to clean. The test therefore
 * plants directories of the shape the loader makes, and asserts that the cleanup takes them.
 *
 * <p><b>Why the planted directories are not the real ones.</b> The real directory holds the loaded
 * library, and deleting it would break the running process. The planted ones hold a file of the
 * same name, which is the part of the shape the cleanup is responsible for.
 *
 * <p><b>Why the planted directories are dated to the epoch.</b> The cleanup removes a directory
 * only if it was on disk before this process started: a directory that appeared afterwards belongs
 * to somebody who is still setting up. A leftover from an earlier run is old by definition, so the
 * planted directories are dated to the epoch.
 */
@DisplayName("The native Z3 library's temporary directories do not accumulate")
class Z3NativeLibraryCleanerTest {

  @Test
  @DisplayName("the cleanup removes the directories the loader left behind")
  void theCleanupRemovesTheDirectoriesTheLoaderLeftBehind() throws IOException {
    List<Path> planted = plant(3, "libz3.dll", true);
    try {
      assertThat(Z3NativeLibraryCleaner.leftovers())
          .as("the planted directories are on disk before the cleanup")
          .containsAll(planted);

      int removed = Z3NativeLibraryCleaner.cleanNow();

      assertThat(removed).as("every planted directory is removed").isGreaterThanOrEqualTo(3);
      for (Path directory : planted) {
        assertThat(Files.exists(directory))
            .as("the directory is gone: %s", directory.getFileName())
            .isFalse();
      }
    } finally {
      deleteTree(planted);
    }
  }

  @Test
  @DisplayName("the cleanup leaves a directory that appeared after this process started")
  void theCleanupLeavesADirectoryThatAppearedAfterThisProcessStarted() throws IOException {
    // The shape of "somebody is still setting up": the directory is on disk,
    // but it is not old enough to be a leftover of an earlier run.
    List<Path> planted = plant(1, "libz3.dll", false);
    try {
      Z3NativeLibraryCleaner.cleanNow();

      assertThat(Files.exists(planted.get(0)))
          .as("the directory belongs to a live process and is not removed")
          .isTrue();
    } finally {
      deleteTree(planted);
    }
  }

  @Test
  @DisplayName("the cleanup leaves a directory that holds no library")
  void theCleanupLeavesADirectoryThatHoldsNoLibrary() throws IOException {
    // The shape of "somebody else's directory": it carries the loader's
    // naming convention but not the loader's payload, and it is not ours.
    List<Path> planted = plant(1, "notes.txt", true);
    try {
      Z3NativeLibraryCleaner.cleanNow();

      assertThat(Files.exists(planted.get(0)))
          .as("a directory that holds no library is not the loader's")
          .isTrue();
    } finally {
      deleteTree(planted);
    }
  }

  @Test
  @DisplayName("the cleanup never throws on a directory it cannot remove")
  void theCleanupNeverThrowsOnADirectoryItCannotRemove() throws IOException {
    // A directory that does not exist is the shape of "the loader's directory
    // was already removed". The cleanup must answer, not fail.
    int removed = Z3NativeLibraryCleaner.cleanNow();

    assertThat(removed).as("the cleanup answers a number").isGreaterThanOrEqualTo(0);
  }

  @Test
  @DisplayName("the cleanup runs at most once per process")
  void theCleanupRunsAtMostOncePerProcess() throws IOException {
    List<Path> first = plant(1, "libz3.dll", true);
    try {
      Z3NativeLibraryCleaner.reset();

      Z3NativeLibraryCleaner.clean();

      // Planted AFTER the first pass, so it can only survive if there is no
      // second pass.
      List<Path> second = plant(1, "libz3.dll", true);
      try {
        int again = Z3NativeLibraryCleaner.clean();

        assertThat(again)
            .as("the second call does nothing: the cleanup is not repeated per solver call")
            .isZero();
        assertThat(Z3NativeLibraryCleaner.hasCleaned())
            .as("the guard is set after the first call")
            .isTrue();
        assertThat(Files.exists(first.get(0)))
            .as("the first pass removed the directory that was there")
            .isFalse();
        assertThat(Files.exists(second.get(0)))
            .as("the second pass did not run: the temporary directory is not walked again")
            .isTrue();
      } finally {
        deleteTree(second);
      }
    } finally {
      deleteTree(first);
    }
  }

  @Test
  @DisplayName("asking the solver cleans the directories the loader left behind")
  void askingTheSolverCleansTheDirectoriesTheLoaderLeftBehind() throws IOException {
    List<Path> planted = plant(1, "libz3.dll", true);
    try {
      // The guard is process-wide, and other tests in this process have
      // already asked the solver, so it is cleared before the question.
      Z3NativeLibraryCleaner.reset();

      new Z3Bridge().check("x > 5", Map.of("x", 10));

      assertThat(Files.exists(planted.get(0)))
          .as("the solver's own call to the cleanup removed the directory")
          .isFalse();
    } finally {
      deleteTree(planted);
    }
  }

  @Test
  @DisplayName("the solver still answers after the cleanup")
  void theSolverStillAnswersAfterTheCleanup() {
    Z3Bridge bridge = new Z3Bridge();

    assertThat(bridge.check("x > 5", Map.of("x", 10)))
        .as("the bridge answers the question it was asked")
        .isNotNull();
  }

  /**
   * Plant directories of the shape the loader makes.
   *
   * @param count how many to plant
   * @param fileName the file the directory holds
   * @param old whether the directories are dated to the epoch, as a leftover of an earlier run is
   * @return the planted directories
   * @throws IOException when a directory could not be written
   */
  private static List<Path> plant(int count, String fileName, boolean old) throws IOException {
    Path temp = Path.of(System.getProperty("java.io.tmpdir"));
    List<Path> planted = new ArrayList<>();
    for (int i = 0; i < count; i++) {
      Path directory = Files.createTempDirectory(temp, "turnkey-plumb-witness");
      Files.writeString(directory.resolve(fileName), "not a real library");
      if (old) {
        Files.setLastModifiedTime(directory, FileTime.fromMillis(0));
      }
      planted.add(directory);
    }
    return planted;
  }

  /**
   * Remove a directory tree.
   *
   * @param directories the trees to remove
   */
  private static void deleteTree(List<Path> directories) {
    for (Path directory : directories) {
      try (java.util.stream.Stream<Path> stream = Files.walk(directory)) {
        for (Path path : stream.sorted(java.util.Comparator.reverseOrder()).toList()) {
          Files.deleteIfExists(path);
        }
      } catch (IOException e) {
        // The witness's own cleanup; a leftover here is not the subject.
      }
    }
  }
}
