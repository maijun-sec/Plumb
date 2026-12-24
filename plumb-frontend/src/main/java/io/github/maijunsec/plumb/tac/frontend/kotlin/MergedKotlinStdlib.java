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

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

/**
 * The Kotlin standard library that is MERGED INTO the archive that carries the program.
 *
 * <h2>Why the library has to be taken out</h2>
 *
 * <p>The packaged form is ONE archive: the standard library is merged into it, so it is not on the
 * classpath as a jar of its own. A library root is a jar or a directory, and a jar cannot be read
 * in part -- so the session cannot see the standard library where it now lives. Every
 * standard-library type then resolves to an error type, and every value of such a type is unknown.
 *
 * <p>That is not a cosmetic difference. A type that does not resolve takes the statement that uses
 * it down with it: the inference of the whole statement fails, and the callee of a call loses its
 * owner. A sink whose owner is lost is not a sink, so the finding that depends on it is absent
 * while the scan reports success.
 *
 * <p>So the standard library is taken OUT of the archive that carries it: the {@code kotlin}
 * package is copied into a jar of its own, and that jar is the library root. The copy is the same
 * thing the development form already has on the classpath, so both forms give the session the same
 * library.
 *
 * <p>Only the {@code kotlin} package is copied, and the module metadata that goes with it. The rest
 * of the archive is the program itself and its other dependencies, and a library root that carried
 * them would let the analysed code resolve against the program's own classes.
 *
 * <p><b>The metadata is not optional.</b> The session learns what a library provides from the
 * library's module metadata, not from its classes: a library root whose metadata is missing has no
 * packages, so the classes in it resolve to nothing. A copy of the classes alone is a library the
 * session can see and cannot read.
 *
 * <h2>Why the copy is made once</h2>
 *
 * <p>Copying an archive's contents is not free, and the session is built once per run -- but a run
 * may build more than one (the tests build several). The copy is therefore kept, by the archive it
 * came from, so the second session pays nothing.
 */
final class MergedKotlinStdlib {

  /**
   * The class that says an archive carries the standard library.
   *
   * <p>{@code kotlin.Unit} is in every version of the standard library, and nothing else puts a
   * class of that name there.
   */
  private static final String MARKER = "kotlin/Unit.class";

  /** The package the standard library lives in. */
  private static final String PACKAGE = "kotlin/";

  /**
   * The metadata that says which packages the standard library declares.
   *
   * <p>The Kotlin Analysis API does not learn what a library provides by reading its classes: it
   * reads the library's MODULE metadata -- the {@code .kotlin_module} files under {@code META-INF}.
   * A library root whose module metadata is missing has no packages, so nothing in it resolves: the
   * classes are there and the analysis cannot see them.
   *
   * <p>The standard library's own files are the ones whose name starts with {@code kotlin-stdlib}.
   */
  private static final String MODULE_PREFIX = "META-INF/kotlin-stdlib";

  /** The suffix of a module metadata file. */
  private static final String MODULE_SUFFIX = ".kotlin_module";

  /** The libraries already taken out, by the archive they came from. */
  private static final Map<String, Path> TAKEN_OUT = new HashMap<>();

  private MergedKotlinStdlib() {}

  /**
   * The library root for the standard library inside an archive.
   *
   * @param archive the archive that may carry the standard library
   * @return the jar holding the standard library, or {@code null} when the archive does not carry
   *     it
   */
  static Path libraryRoot(Path archive) {
    if (archive == null || !Files.isRegularFile(archive)) {
      return null;
    }
    String key = archive.toAbsolutePath().toString();
    synchronized (TAKEN_OUT) {
      if (TAKEN_OUT.containsKey(key)) {
        return TAKEN_OUT.get(key);
      }
      Path root = takeOut(archive);
      TAKEN_OUT.put(key, root);
      return root;
    }
  }

  /**
   * Copies the standard library out of an archive.
   *
   * @param archive the archive that may carry the standard library
   * @return the jar holding the standard library, or {@code null} when there was nothing to copy
   */
  private static Path takeOut(Path archive) {
    try (ZipFile source = new ZipFile(archive.toFile())) {
      if (source.getEntry(MARKER) == null) {
        return null;
      }
      Path directory = Files.createTempDirectory("plumb-kotlin-stdlib");
      Path jar = directory.resolve("kotlin-stdlib.jar");
      if (copy(source, jar) == 0) {
        delete(directory);
        return null;
      }
      // The directory is registered first, so it is deleted second: the jar must be gone before
      // the directory that holds it can go.
      directory.toFile().deleteOnExit();
      jar.toFile().deleteOnExit();
      return jar;
    } catch (IOException | RuntimeException ex) {
      // An archive that cannot be read is an archive without a standard library, and the
      // session says so in its problems. It is not a reason to fail the run.
      return null;
    }
  }

  /**
   * Copies the standard library's own entries into a jar.
   *
   * <p>Two things go into the copy: the {@code kotlin} package's own classes and resources, and the
   * module metadata that says which packages the library declares. The metadata is what makes the
   * classes visible at all -- see {@link #MODULE_PREFIX}.
   *
   * @param source the archive to copy from
   * @param jar the jar to copy into
   * @return the number of entries copied
   * @throws IOException when the copy failed
   */
  private static int copy(ZipFile source, Path jar) throws IOException {
    int copied = 0;
    try (ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(jar))) {
      Enumeration<? extends ZipEntry> entries = source.entries();
      while (entries.hasMoreElements()) {
        ZipEntry entry = entries.nextElement();
        if (entry.isDirectory() || !isLibraryEntry(entry.getName())) {
          continue;
        }
        out.putNextEntry(new ZipEntry(entry.getName()));
        try (InputStream in = source.getInputStream(entry)) {
          in.transferTo(out);
        }
        out.closeEntry();
        copied++;
      }
    }
    return copied;
  }

  /**
   * Whether an entry belongs to the standard library.
   *
   * @param name the entry's name
   * @return true when the entry is part of the library
   */
  private static boolean isLibraryEntry(String name) {
    if (name.startsWith(PACKAGE)) {
      return true;
    }
    return name.startsWith(MODULE_PREFIX) && name.endsWith(MODULE_SUFFIX);
  }

  /**
   * Removes a directory and everything in it.
   *
   * @param directory the directory to remove
   */
  private static void delete(Path directory) {
    try (java.util.stream.Stream<Path> walk = Files.walk(directory)) {
      java.util.List<Path> paths = new java.util.ArrayList<>();
      walk.forEach(paths::add);
      paths.sort(java.util.Comparator.reverseOrder());
      for (Path path : paths) {
        Files.deleteIfExists(path);
      }
    } catch (IOException ex) {
      // Best effort: a directory left behind in the temporary area is not worth a failure.
    }
  }
}
