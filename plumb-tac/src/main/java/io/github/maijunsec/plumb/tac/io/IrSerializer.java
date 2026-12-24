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
package io.github.maijunsec.plumb.tac.io;

import io.github.maijunsec.plumb.tac.ir.MergedProgram;
import io.github.maijunsec.plumb.tac.ir.TacProgram;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.OutputStream;
import java.io.Serializable;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

/**
 * Disk-cache contract for the TAC IR.
 *
 * <p>The IR is intrinsically a tree of small, immutable data classes ({@link TacProgram}, {@link
 * io.github.maijunsec.plumb.tac.ir.TacFunction}, {@link
 * io.github.maijunsec.plumb.tac.ir.TacInstruction}, ...). All of them implement {@link
 * Serializable} with a stable {@code serialVersionUID = 1L}, so the standard Java serialization
 * format is sufficient to persist them to disk and read them back unchanged.
 *
 * <p>The writer uses {@link ObjectOutputStream} wrapped in a {@link BufferedOutputStream}; the
 * reader mirrors the layout. Both are tolerant of the optional GZIP {@code .gz} suffix -- see
 * {@link #isGzip(Path)}.
 *
 * <h2>Why this lives here</h2>
 *
 * <p>The pipeline is staged (<em>parse → style → tac → dfa</em>). For large inputs the TAC stage
 * produces hundreds of MB of in-memory state (programs + call graph) that the DFA stage then walks.
 * Persisting TAC between the two stages keeps the working set bounded -- the DFA stage can page in
 * a {@link MergedProgram} one chunk at a time and the GC can collect the style phase's ASTs
 * immediately.
 *
 * <h2>File naming</h2>
 *
 * <pre>
 *   output-dir/
 *     cache/
 *       programs/
 *         &lt;sha1-of-source-path&gt;.tac         one file per TacProgram
 *       merged.tac                          the full MergedProgram
 *       callgraph.tac                       the global call graph
 *       sources/                            original sources, by hash
 * </pre>
 *
 * <p>When the user re-runs the same scan the cache can short-circuit the parse + translate + style
 * phase if the source files have not changed.
 */
public final class IrSerializer {

  /** Magic bytes prefixing every IR file. Used to fail fast on corruption / version mismatch. */
  public static final int MAGIC = 0x504C_554D; // 'PLUM' (Plumb)

  /**
   * Current format version. Bump on incompatible schema changes (also bump every {@code
   * serialVersionUID} on IR classes).
   *
   * <p><b>Version 2</b>: a program's functions are keyed by the declaring class AND the signature,
   * so that two top-level classes in one file that declare a method of the same name keep their own
   * entry. A file written by version 1 holds a program in which one of them was never translated at
   * all, and reusing it would keep serving the dropped method.
   *
   * <p>This number is the <b>on-disk</b> format's version. It is not the version a sidecar speaks
   * on the wire -- that one is {@code SidecarProtocol.IR_VERSION}, and the two move for different
   * reasons.
   */
  public static final int VERSION = 2;

  private IrSerializer() {}

  // -------- file-level helpers --------

  public static boolean isGzip(Path p) {
    return p.getFileName().toString().toLowerCase().endsWith(".gz");
  }

  // -------- TacProgram --------

  /** Persist a single {@link TacProgram}. */
  public static void writeProgram(TacProgram program, Path file) throws IOException {
    try (OutputStream raw =
            Files.newOutputStream(
                file, StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING);
        OutputStream out = new BufferedOutputStream(maybeGzip(raw, file))) {
      try (ObjectOutputStream oos = new ObjectOutputStream(out)) {
        oos.writeInt(MAGIC);
        oos.writeInt(VERSION);
        oos.writeObject(program);
      }
    }
  }

  /** Read a single {@link TacProgram} previously written by {@link #writeProgram}. */
  public static TacProgram readProgram(Path file) throws IOException {
    try (InputStream raw = Files.newInputStream(file);
        InputStream in = new BufferedInputStream(maybeGunzip(raw, file))) {
      try (ObjectInputStream ois = new ObjectInputStream(in)) {
        int magic = ois.readInt();
        if (magic != MAGIC) {
          throw new IOException("Bad IR magic in " + file + ": 0x" + Integer.toHexString(magic));
        }
        int version = ois.readInt();
        if (version != VERSION) {
          throw new IOException(
              "Unsupported IR version " + version + " in " + file + " (expected " + VERSION + ")");
        }
        Object o = ois.readObject();
        if (!(o instanceof TacProgram p)) {
          throw new IOException(
              "Expected TacProgram in "
                  + file
                  + " but found "
                  + (o == null ? "null" : o.getClass()));
        }
        return p;
      } catch (ClassNotFoundException e) {
        throw new IOException("IR class missing on classpath: " + e.getMessage(), e);
      }
    }
  }

  // -------- MergedProgram --------

  public static void writeMerged(MergedProgram merged, Path file) throws IOException {
    try (OutputStream raw =
            Files.newOutputStream(
                file, StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING);
        OutputStream out = new BufferedOutputStream(maybeGzip(raw, file))) {
      try (ObjectOutputStream oos = new ObjectOutputStream(out)) {
        oos.writeInt(MAGIC);
        oos.writeInt(VERSION);
        oos.writeObject(merged);
      }
    }
  }

  public static MergedProgram readMerged(Path file) throws IOException {
    try (InputStream raw = Files.newInputStream(file);
        InputStream in = new BufferedInputStream(maybeGunzip(raw, file))) {
      try (ObjectInputStream ois = new ObjectInputStream(in)) {
        int magic = ois.readInt();
        if (magic != MAGIC) {
          throw new IOException("Bad IR magic in " + file);
        }
        int version = ois.readInt();
        if (version != VERSION) {
          throw new IOException("Unsupported IR version " + version);
        }
        Object o = ois.readObject();
        if (!(o instanceof MergedProgram m)) {
          throw new IOException("Expected MergedProgram in " + file);
        }
        return m;
      } catch (ClassNotFoundException e) {
        throw new IOException("IR class missing on classpath: " + e.getMessage(), e);
      }
    }
  }

  // -------- generic object (for call graphs, summaries, ...) --------

  public static void writeObject(String tag, Object value, Path file) throws IOException {
    try (OutputStream raw =
            Files.newOutputStream(
                file, StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING);
        OutputStream out = new BufferedOutputStream(maybeGzip(raw, file))) {
      try (ObjectOutputStream oos = new ObjectOutputStream(out)) {
        oos.writeInt(MAGIC);
        oos.writeInt(VERSION);
        oos.writeUTF(tag);
        oos.writeObject(value);
      }
    }
  }

  public static Object readObject(Path file) throws IOException {
    try (InputStream raw = Files.newInputStream(file);
        InputStream in = new BufferedInputStream(maybeGunzip(raw, file))) {
      try (ObjectInputStream ois = new ObjectInputStream(in)) {
        int magic = ois.readInt();
        if (magic != MAGIC) {
          throw new IOException("Bad IR magic in " + file);
        }
        int version = ois.readInt();
        if (version != VERSION) {
          throw new IOException("Unsupported IR version " + version);
        }
        ois.readUTF(); // tag, currently informational only
        try {
          return ois.readObject();
        } catch (ClassNotFoundException e) {
          throw new IOException("IR class missing on classpath: " + e.getMessage(), e);
        }
      }
    }
  }

  // -------- byte-level form (for stores that keep the IR in a database) --------

  /**
   * The byte form of an IR object, with the same header and version check the file form has.
   *
   * <p><b>Why this exists.</b> A store that keeps the IR in a database has to put the IR somewhere,
   * and putting it in a BLOB column is the cheapest thing that can work. But a BLOB that is just
   * the serialized object would carry no version, so a reader could not tell a current IR from an
   * old one -- and the failure would be a confusing {@code ClassNotFoundException} instead of a
   * clear "this was written by a different version".
   *
   * <p>So the byte form is <b>exactly</b> the file form minus the file: the same magic, the same
   * version, the same payload. A blob written here can be dumped to a file and read by {@link
   * #readObject}, and a file written there can be stored here and read by {@link #fromBytes}. The
   * two forms are interchangeable, which is what makes the migration mechanical.
   *
   * @param tag a label for the payload; informational only
   * @param value the object to serialize
   * @return the bytes
   * @throws IOException if the object cannot be serialized
   */
  public static byte[] toBytes(String tag, Object value) throws IOException {
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    try (ObjectOutputStream oos = new ObjectOutputStream(bytes)) {
      oos.writeInt(MAGIC);
      oos.writeInt(VERSION);
      oos.writeUTF(tag == null ? "" : tag);
      oos.writeObject(value);
    }
    return bytes.toByteArray();
  }

  /**
   * Read an object from the byte form.
   *
   * @param bytes the bytes
   * @param expected the class the payload is expected to have
   * @param <T> the payload's type
   * @return the object
   * @throws IOException if the bytes are not a current IR, or do not hold the expected class
   */
  public static <T> T fromBytes(byte[] bytes, Class<T> expected) throws IOException {
    if (bytes == null || bytes.length == 0) {
      throw new IOException("the IR payload is empty");
    }
    try (ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(bytes))) {
      int magic = ois.readInt();
      if (magic != MAGIC) {
        throw new IOException("Bad IR magic: 0x" + Integer.toHexString(magic));
      }
      int version = ois.readInt();
      if (version != VERSION) {
        throw new IOException("Unsupported IR version " + version + " (expected " + VERSION + ")");
      }
      ois.readUTF(); // tag, currently informational only
      try {
        Object value = ois.readObject();
        if (!expected.isInstance(value)) {
          throw new IOException(
              "the IR payload holds a "
                  + value.getClass().getName()
                  + ", not a "
                  + expected.getName());
        }
        return expected.cast(value);
      } catch (ClassNotFoundException e) {
        throw new IOException("IR class missing on classpath: " + e.getMessage(), e);
      }
    }
  }

  // -------- optional gzip wrapping --------

  private static OutputStream maybeGzip(OutputStream out, Path file) throws IOException {
    if (isGzip(file)) {
      return new java.util.zip.GZIPOutputStream(out);
    }
    return out;
  }

  private static InputStream maybeGunzip(InputStream in, Path file) throws IOException {
    if (isGzip(file)) {
      return new java.util.zip.GZIPInputStream(in);
    }
    return in;
  }
}
