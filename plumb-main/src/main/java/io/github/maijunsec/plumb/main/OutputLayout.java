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

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Objects;

/**
 * Resolves where to read / write on-disk artifacts given an {@code output-dir}. The layout is:
 *
 * <pre>
 *   &lt;outputDir&gt;/
 *     cache/
 *       programs/
 *         &lt;sha1-of-path-content-salt&gt;.tac   one file per TacProgram
 *       merged.tac                        the full MergedProgram (R-cross-TU)
 *       callgraph.tac                     the global call graph
 *     report/
 *       findings.ndjson                   the canonical findings dump
 *       findings.console                  the human-readable dump (when
 *                                         --format console is used)
 * </pre>
 *
 * <p>Program cache keys are SHA-1 over the canonical source path, the digest of the file's CONTENT
 * and the scan-level salt (classpath, language, release level). Two scans over the same tree with
 * the same inputs produce identical cache keys, so the second scan can short-circuit the parse +
 * translate stage entirely; a scan whose classpath or file contents changed does not.
 */
public final class OutputLayout {

  private final Path root;
  private final Path cacheDir;
  private final Path programsDir;
  private final Path reportDir;
  private final Path mergedCache;
  private final Path callgraphCache;
  private final Path reportFindings;
  private final Path reportConsole;
  private final Path tacDb;

  public OutputLayout(Path outputDir) {
    this.root = Objects.requireNonNull(outputDir, "outputDir");
    this.cacheDir = root.resolve("cache");
    this.programsDir = cacheDir.resolve("programs");
    this.reportDir = root.resolve("report");
    this.mergedCache = cacheDir.resolve("merged.tac");
    this.callgraphCache = cacheDir.resolve("callgraph.tac");
    this.reportFindings = reportDir.resolve("findings.ndjson");
    this.reportConsole = reportDir.resolve("findings.console");
    // The database store. One file holds every program, so copying the store
    // to another machine is one file copy and cannot be half-copied.
    this.tacDb = cacheDir.resolve("tac.db");
  }

  public Path root() {
    return root;
  }

  public Path cacheDir() {
    return cacheDir;
  }

  public Path programsDir() {
    return programsDir;
  }

  public Path reportDir() {
    return reportDir;
  }

  public Path mergedCache() {
    return mergedCache;
  }

  public Path callgraphCache() {
    return callgraphCache;
  }

  public Path reportFindings() {
    return reportFindings;
  }

  public Path reportConsole() {
    return reportConsole;
  }

  /**
   * The TAC store: the database that holds every program.
   *
   * <p>This is the artefact the third stage reads. It is a single file, so moving the analysis to
   * another machine is a file copy.
   */
  public Path tacDb() {
    return tacDb;
  }

  /**
   * Create the directory tree (cache/, cache/programs/, report/) if it does not yet exist. Safe to
   * call repeatedly.
   */
  public void ensureDirectories() throws IOException {
    Files.createDirectories(programsDir);
    Files.createDirectories(reportDir);
  }

  /**
   * Cache file path for a single source file.
   *
   * <p><b>Why the key is the CONTENT and not the path.</b> The key used to be the SHA-1 of the
   * canonical path, so editing a file kept the same key: the cache handed back the IR of the
   * PREVIOUS content, and the scan reported the findings of a version of the file that no longer
   * existed. That is the worst shape a stale cache has -- a scanner that stops reporting a
   * vulnerability and reports it again after the cache is deleted. The key is now the content's
   * digest together with the path, so a changed file is a different key and a miss.
   *
   * <p><b>Why the salt is part of the key.</b> The IR of a file also depends on what it was
   * translated against: the classpath, the language, the release level. The same bytes under a
   * different classpath can produce a different IR, so the scan-level identity is mixed in. Two
   * scans over the same tree with the same classpath produce identical filenames.
   *
   * @param sourceFile the source file
   * @param salt the scan-level identity (classpath, language, release level)
   * @return the cache file for that file under that scan
   */
  public Path programCacheFor(Path sourceFile, String salt) {
    String key =
        sha1(
            sourceFile.toAbsolutePath().normalize().toString()
                + "\n"
                + contentDigest(sourceFile)
                + "\n"
                + (salt == null ? "" : salt));
    return programsDir.resolve(key + ".tac");
  }

  /**
   * The digest of the file's CONTENT, or a marker when it cannot be read.
   *
   * <p>A file that cannot be read is not a cache hit either way: the scan will fail to parse it,
   * and a missing digest keeps that failure from being masked by a stale entry.
   */
  private static String contentDigest(Path sourceFile) {
    try {
      return sha1(Files.readAllBytes(sourceFile));
    } catch (IOException e) {
      return "unreadable";
    }
  }

  /** The digest of a byte array. */
  private static String sha1(byte[] bytes) {
    try {
      MessageDigest md = MessageDigest.getInstance("SHA-1");
      return HexFormat.of().formatHex(md.digest(bytes));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-1 unavailable", e);
    }
  }

  /** Stable hash of an arbitrary key (used for merged + call graph). */
  public static String sha1(String s) {
    try {
      MessageDigest md = MessageDigest.getInstance("SHA-1");
      byte[] bytes = md.digest(s.getBytes(java.nio.charset.StandardCharsets.UTF_8));
      return HexFormat.of().formatHex(bytes);
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-1 unavailable", e);
    }
  }
}
