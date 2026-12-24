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
package io.github.maijunsec.plumb.dfa.engine;

import io.github.maijunsec.plumb.tac.ir.TacFunction;
import java.nio.file.Path;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/**
 * The file every function of a program came from, under the names a function can be looked up by.
 *
 * <h2>Why a key can be DROPPED</h2>
 *
 * <p>A key that names more than one file cannot identify a file, so it is dropped instead of being
 * resolved to one of them. The alternative -- keep the first, or keep the last -- is a wrong answer
 * that looks like an answer: the finding names a file that does not hold the code the message
 * describes.
 *
 * <p>Which keys name more than one file depends on the language, and both cases are real:
 *
 * <ul>
 *   <li>The ENCLOSING SCOPE of a Go package-level function is the PACKAGE, and every file of the
 *       package shares it. A Go package of 302 files has one scope.
 *   <li>The SIGNATURE of a Java method is the method's name and its parameters, and two classes in
 *       two files may each declare {@code write(String)}. The signature names two functions.
 * </ul>
 *
 * <p>Neither key is the wrong key to register -- each one names exactly one file for the language
 * whose shape it fits. The rule that serves both is the one above: a key is usable when it names
 * one file, and unusable when it names several.
 *
 * <h2>How a dropped key is recovered</h2>
 *
 * <p>The caller consults the keys in order and takes the first that resolves. A Java method whose
 * signature is shared falls back to the enclosing class, which is one class in one file. A Go
 * function whose scope is the package falls forward to the signature, which carries the package and
 * the function's name, and Go does not allow two functions of one package to share a name.
 */
public final class SourcePathIndex {

  /** The keys that resolved, and the file each one names. */
  private final Map<String, Path> paths = new HashMap<>();

  /** The keys that named more than one file, and so name none. */
  private final Set<String> conflicting = new HashSet<>();

  /**
   * Registers the file a key names.
   *
   * @param key the enclosing scope or the signature of a function
   * @param path the file the function came from
   */
  public void register(String key, Path path) {
    if (key == null || key.isEmpty() || path == null) return;
    if (conflicting.contains(key)) return;
    Path existing = paths.get(key);
    if (existing == null) {
      paths.put(key, path);
      return;
    }
    if (!existing.equals(path)) {
      // The key names a second file, so it names none.
      paths.remove(key);
      conflicting.add(key);
    }
  }

  /**
   * Whether a key named more than one file.
   *
   * @param key the key to ask about
   * @return {@code true} when the key is unusable
   */
  public boolean isConflicting(String key) {
    return conflicting.contains(key);
  }

  /**
   * Registers the file a key names, OVERRIDING what is already registered.
   *
   * <p>This is for the map the CALLER supplies. That map is authoritative: the IR workflow rewrites
   * the paths on the way in, so that a finding names the consumer's tree and not the producer's,
   * and the rewrite has to survive. The engine's own registration of the same key carries the
   * producer's path, so the two differ, and a plain registration would see that difference as two
   * files naming one key and drop the key -- which would lose the rewrite AND the finding's file.
   *
   * @param key the enclosing scope or the signature of a function
   * @param path the file the function came from
   */
  public void override(String key, Path path) {
    if (key == null || key.isEmpty() || path == null) return;
    conflicting.remove(key);
    paths.put(key, path);
  }

  /**
   * Builds the index from the functions that SURVIVED a merge.
   *
   * <p>The engine analyses the merged view of a program, and the merged view holds one function per
   * merged key -- a top-level function of the same name in two files, or a lambda whose name is a
   * per-file counter, share one key, and the merge keeps one of them and drops the other. A finding
   * can therefore only come from a SURVIVING function, and the file it names has to be the file the
   * surviving function came from: the finding's line and its text come from that function's
   * instructions.
   *
   * <p>Registering the DROPPED functions as well is not merely useless: a dropped function's
   * signature names a second file, so the key looks like it names several files, and a key that
   * names several files names none -- the surviving function's finding then has no file at all and
   * is reported as {@code file="unknown"}.
   *
   * @param survivingFunctionPaths the surviving functions and the file each came from
   * @return the index, ready to be consulted
   */
  public static SourcePathIndex ofSurvivingFunctions(
      Map<TacFunction, Path> survivingFunctionPaths) {
    SourcePathIndex index = new SourcePathIndex();
    if (survivingFunctionPaths == null) return index;
    for (Map.Entry<TacFunction, Path> e : survivingFunctionPaths.entrySet()) {
      TacFunction fn = e.getKey();
      Path path = e.getValue();
      if (fn == null || path == null) continue;
      String enc = fn.enclosingClass();
      if (enc != null && !enc.isEmpty()) {
        index.register(enc, path);
      }
      String sig = fn.signature();
      if (sig != null && !sig.isEmpty()) {
        index.register(sig, path);
      }
      // The SCOPE that declares a top-level function: the file that holds it.
      // Two files that each declare a function of the same name share the
      // signature, and a signature that names two files names none -- so the
      // scope is the key that resolves the file of a top-level function.
      String scope = fn.declaringScope();
      if (scope != null && !scope.isEmpty()) {
        index.register(scope, path);
      }
    }
    return index;
  }

  /**
   * The usable keys and the file each one names.
   *
   * @return the map, unmodifiable
   */
  public Map<String, Path> paths() {
    return Collections.unmodifiableMap(paths);
  }
}
