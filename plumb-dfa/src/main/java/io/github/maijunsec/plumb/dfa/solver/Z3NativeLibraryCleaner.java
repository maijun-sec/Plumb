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

import java.io.IOException;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.stream.Stream;

/**
 * The temporary directories the native Z3 library leaves behind.
 *
 * <p><b>What the leak is.</b> The Z3 native library is vendored as {@code tools.aqua:z3-turnkey}.
 * Its loader ({@code tools.aqua.turnkey.support.TurnKey}) unpacks the platform's shared libraries
 * into a fresh temporary directory -- about 18 MB -- and loads them from there. The loader
 * registers the directory and its files with {@link java.io.File#deleteOnExit()}.
 *
 * <p><b>Why they are not removed.</b> A loaded shared library cannot be deleted on Windows: the
 * process holds the file open, so the exit-time deletion fails, and the loader's exit hook does not
 * report the failure. So every process that touches Z3 leaves one directory behind. A corpus run
 * forks one JVM per driver, so a run leaves one directory per driver -- measured: 18 MB each, and
 * the count follows the number of PROCESSES, not the number of solver calls. The loader offers no
 * way out: it calls {@code Files.createTempDirectory("turnkey", ...)} with no property to redirect
 * it, and the native class loads it unconditionally.
 *
 * <p><b>What this class does about it.</b> It removes the directories that earlier processes left
 * behind. Two rules decide which ones those are, and both are about not touching a directory
 * somebody else is using:
 *
 * <ol>
 *   <li><b>The shape.</b> A directory is the loader's only if it is named after the loader AND
 *       holds the library the loader unpacked -- the content check is what makes this safe, because
 *       the name alone is a guess: any program may create a directory called {@code turnkey*}.
 *   <li><b>The age.</b> A directory is a leftover only if it was on disk before this process
 *       started, with a margin wide enough to cover the loader's unpack-to-load window. A directory
 *       that appeared after this process started belongs to somebody who is still setting up.
 * </ol>
 *
 * <p><b>Why the leftovers are safe to remove.</b> A process that has finished has released its
 * library, so the files are unlocked and the directory goes. A process that is still running keeps
 * its library locked on Windows, so the deletion fails and the directory is skipped -- the
 * operating system enforces the rule, this class does not have to guess it.
 *
 * <p><b>Why this is not a hack.</b> The alternative -- leaving the directories to the operating
 * system's own temporary-file cleanup -- means a machine that runs the scanner every day
 * accumulates one directory per run, forever.
 *
 * <p><b>Why it runs once per process.</b> Listing the temporary directory costs about 20 ms on a
 * machine with a few thousand entries in it, and the solver asks its questions one at a time, so a
 * cleanup per question would be a cleanup per question for nothing: the leftovers it removes are
 * the ones a PREVIOUS process left, and they are all gone after the first pass.
 */
public final class Z3NativeLibraryCleaner {

  /** The prefix the loader gives the directory it unpacks into. */
  private static final String DIRECTORY_PREFIX = "turnkey";

  /** The prefixes of the library files the loader unpacks. */
  private static final List<String> LIBRARY_PREFIXES = List.of("libz3");

  /** The suffixes a native library carries on the platforms this scanner runs on. */
  private static final List<String> NATIVE_SUFFIXES = List.of(".dll", ".so", ".dylib");

  /**
   * How long a directory must have been on disk before this process started.
   *
   * <p><b>Why a margin and not "before this process started".</b> The loader creates the directory,
   * unpacks the library into it, and only then loads it. A directory that was created just before
   * this process started may belong to a process that is between the unpacking and the loading --
   * and removing it would leave that process without its native library. The margin is wide enough
   * that such a process has long since loaded it.
   */
  private static final long GRACE_MILLIS = 60_000L;

  /** When this JVM started, or {@code -1} when that cannot be determined. */
  private static final long PROCESS_STARTED_AT = jvmStartMillis();

  /** Whether the cleanup has already run in this process. */
  private static volatile boolean ran;

  private Z3NativeLibraryCleaner() {}

  /**
   * Remove the native library directories that are safe to remove.
   *
   * <p><b>Why it runs before the library is loaded.</b> The loader creates the directory it unpacks
   * into when the library is first used. Running the cleanup before that moment means the directory
   * this process is about to create cannot be one of the candidates -- not by a rule about ages,
   * but by there being nothing there yet.
   *
   * <p>It never throws: a cleanup that fails is a leak that continues, not a failure of the scan.
   *
   * @return the number of directories removed
   */
  public static int clean() {
    if (ran) {
      return 0;
    }
    ran = true;
    return cleanNow();
  }

  /**
   * Remove the native library directories, whatever the once-per-process guard says.
   *
   * <p>This is the entry the witness uses: the guard makes the public {@link #clean()} answer
   * "nothing to do" after the first call, and a witness that could only call it once would depend
   * on which test ran first.
   *
   * @return the number of directories removed
   */
  static int cleanNow() {
    long startedAt = PROCESS_STARTED_AT;
    if (startedAt < 0) {
      // Without the process's start time there is no telling a leftover from
      // this process's own directory, and a directory that belongs to
      // somebody else is not ours to remove.
      return 0;
    }
    Path temp;
    try {
      temp = Path.of(System.getProperty("java.io.tmpdir"));
    } catch (RuntimeException e) {
      return 0;
    }
    if (!Files.isDirectory(temp)) {
      return 0;
    }
    List<Path> candidates = new ArrayList<>();
    try (Stream<Path> stream = Files.list(temp)) {
      stream
          .filter(Z3NativeLibraryCleaner::isNativeLibraryDirectory)
          .filter(directory -> predatesThisProcess(directory, startedAt))
          .forEach(candidates::add);
    } catch (IOException | RuntimeException e) {
      return 0;
    }
    int removed = 0;
    for (Path candidate : candidates) {
      if (deleteTree(candidate)) {
        removed++;
      }
    }
    return removed;
  }

  /**
   * Forget that the cleanup has run.
   *
   * <p><b>Why this exists.</b> The cleanup runs once per process, and a process runs many tests. A
   * witness that has to observe a cleanup HAPPENING cannot rely on being the first caller in the
   * process, so it clears the guard first. Package-private: nothing outside the solver package has
   * a reason to clear it.
   */
  static void reset() {
    ran = false;
  }

  /**
   * Has the once-per-process guard fired?
   *
   * @return whether the cleanup has already run in this process
   */
  static boolean hasCleaned() {
    return ran;
  }

  /**
   * Is this directory one that was already there when this process started?
   *
   * @param directory the directory to read
   * @param startedAt when this process started
   * @return whether the directory is a leftover
   */
  private static boolean predatesThisProcess(Path directory, long startedAt) {
    try {
      long modified = Files.getLastModifiedTime(directory).toMillis();
      return modified <= startedAt - GRACE_MILLIS;
    } catch (IOException | RuntimeException e) {
      // A directory whose age cannot be read is not one to remove.
      return false;
    }
  }

  /**
   * Is this entry one of the loader's directories?
   *
   * <p><b>Why the content check.</b> The name is the loader's convention, but it is only a
   * convention: any program may create a directory called {@code turnkey*}. The library file inside
   * is what makes it the loader's.
   *
   * @param path the entry to read
   * @return whether the entry is a directory the loader made
   */
  private static boolean isNativeLibraryDirectory(Path path) {
    if (!path.getFileName().toString().startsWith(DIRECTORY_PREFIX)) {
      return false;
    }
    if (!Files.isDirectory(path)) {
      return false;
    }
    try (Stream<Path> stream = Files.list(path)) {
      return stream.anyMatch(Z3NativeLibraryCleaner::isNativeLibraryFile);
    } catch (IOException | RuntimeException e) {
      return false;
    }
  }

  /**
   * Is this file one of the libraries the loader unpacks?
   *
   * @param file the file to read
   * @return whether the file is a native library the loader unpacked
   */
  private static boolean isNativeLibraryFile(Path file) {
    String name = file.getFileName().toString();
    boolean library =
        LIBRARY_PREFIXES.stream()
            .anyMatch(
                prefix ->
                    name.startsWith(prefix) && NATIVE_SUFFIXES.stream().anyMatch(name::endsWith));
    return library && Files.isRegularFile(file);
  }

  /**
   * Delete a directory and everything under it.
   *
   * <p><b>Why it stops at the first failure.</b> A file that cannot be deleted is a file in use,
   * and the directory it lives in belongs to the process using it. Deleting the rest of that
   * directory would take away files that process may still need, so the walk gives up and the
   * directory is left for the next run.
   *
   * @param directory the directory to remove
   * @return whether the directory is gone
   */
  private static boolean deleteTree(Path directory) {
    try {
      Files.walkFileTree(
          directory,
          new SimpleFileVisitor<Path>() {
            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attrs)
                throws IOException {
              Files.deleteIfExists(file);
              return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult postVisitDirectory(Path dir, IOException failure)
                throws IOException {
              if (failure != null) {
                throw failure;
              }
              Files.deleteIfExists(dir);
              return FileVisitResult.CONTINUE;
            }
          });
      return true;
    } catch (IOException | RuntimeException e) {
      // The directory is in use -- by this process, or by another one. Either
      // way it is not ours to remove, and the next run will try again.
      return false;
    }
  }

  /**
   * The directories the loader made that are still on disk.
   *
   * @return the directories, for a test to assert on
   */
  static List<Path> leftovers() {
    List<Path> out = new ArrayList<>();
    Path temp = Path.of(System.getProperty("java.io.tmpdir"));
    if (!Files.isDirectory(temp)) {
      return out;
    }
    try (Stream<Path> stream = Files.list(temp)) {
      stream.filter(Z3NativeLibraryCleaner::isNativeLibraryDirectory).forEach(out::add);
    } catch (IOException | RuntimeException e) {
      return out;
    }
    out.sort(Comparator.comparing(p -> p.getFileName().toString()));
    return out;
  }

  /**
   * When this JVM started.
   *
   * @return the start time in epoch milliseconds, or {@code -1} when it cannot be determined
   */
  private static long jvmStartMillis() {
    try {
      return ProcessHandle.current().info().startInstant().map(Instant::toEpochMilli).orElse(-1L);
    } catch (RuntimeException e) {
      return -1L;
    }
  }
}
