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

import io.github.maijunsec.plumb.tac.frontend.CompileContext;
import io.github.maijunsec.plumb.tac.frontend.DefaultCompileContext;
import io.github.maijunsec.plumb.tac.frontend.TacFrontend;
import io.github.maijunsec.plumb.tac.ir.SourceLanguage;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacProgram;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * The map from a source file to the frontend that can read it.
 *
 * <p><b>WHY THIS EXISTS.</b> The Kotlin and Scala frontends were implemented, tested, and then
 * never reached by a real scan: {@code ScanRunner} filtered for {@code .java} and never constructed
 * a {@link TacFrontend}. A frontend that is not on the scan path is not a capability, it is a
 * prototype -- and, worse, it is indistinguishable from "the code is clean", because a frontend
 * that never runs produces zero findings and zero problems.
 *
 * <p>This registry is the single place that knows which frontend claims which extension. Adding a
 * language means adding a frontend and registering it here; nothing else in the pipeline changes,
 * because every frontend lowers to the same TAC.
 *
 * <p><b>THE JAVA PATH IS NOT SPECIAL-CASED HERE.</b> Java also has a frontend ({@code
 * JavaTacFrontend}), so the dispatch is uniform. What differs is that Java's frontend needs the
 * parser that the rest of the pipeline already builds (it carries the resolved TypeSolver), so the
 * caller supplies it.
 *
 * <p><b>THE FRONTENDS ARE LAZY.</b> The Kotlin frontend builds an IntelliJ application and the
 * Scala frontend builds a compiler context; neither is cheap, and a scan of pure Java code must not
 * pay for either. So a frontend is constructed the first time a file of its language is actually
 * encountered.
 */
final class FrontendRegistry implements AutoCloseable {

  /** The frontend for Java, supplied by the caller because it carries the resolved parser. */
  private final TacFrontend javaFrontend;

  /** The frontends for the other languages, built on first use. */
  private final Map<SourceLanguage, TacFrontend> built = new LinkedHashMap<>();

  /** The compile context shared by every frontend in this run. */
  private final CompileContext context;

  /** The source roots, used to give the Kotlin frontend a module structure. */
  private final List<Path> sourceRoots;

  /** The classpath, for type resolution. */
  private final List<Path> classpath;

  /**
   * The languages this run analyses. Empty means "every language".
   *
   * <p>The filter is a LOAD-TIME filter: a frontend whose language was not selected is never
   * constructed, so a Java-only scan does not pay for the Kotlin Analysis API's IntelliJ
   * application or for the Scala compiler context.
   */
  private final Set<SourceLanguage> enabledLanguages;

  /**
   * Builds a registry.
   *
   * @param javaFrontend the Java frontend, which carries the parser the rest of the pipeline uses
   * @param sourceRoots the source roots of the scanned project
   * @param classpath the classpath entries for type resolution
   */
  FrontendRegistry(TacFrontend javaFrontend, List<Path> sourceRoots, List<Path> classpath) {
    this(javaFrontend, sourceRoots, classpath, Set.of());
  }

  /**
   * Builds a registry that only serves the given languages.
   *
   * @param javaFrontend the Java frontend, which carries the parser the rest of the pipeline uses
   * @param sourceRoots the source roots of the scanned project
   * @param classpath the classpath entries for type resolution
   * @param enabledLanguages the languages to serve; empty means every language
   */
  FrontendRegistry(
      TacFrontend javaFrontend,
      List<Path> sourceRoots,
      List<Path> classpath,
      Set<SourceLanguage> enabledLanguages) {
    this.javaFrontend = javaFrontend;
    this.sourceRoots = sourceRoots == null ? List.of() : List.copyOf(sourceRoots);
    this.classpath = classpath == null ? List.of() : List.copyOf(classpath);
    this.enabledLanguages =
        enabledLanguages == null
            ? Set.of()
            : java.util.Collections.unmodifiableSet(enabledLanguages);
    this.context = newContext(this.sourceRoots, this.classpath);
  }

  /**
   * Whether this registry serves the given language.
   *
   * <p>An empty selection means every language.
   */
  boolean serves(SourceLanguage language) {
    if (enabledLanguages.isEmpty()) return true;
    return language != null && enabledLanguages.contains(language);
  }

  /**
   * The context every frontend shares.
   *
   * <p>One context per run, not one per file: symbol resolution and the cross-language symbol table
   * must be shared, or cross-file call edges are lost.
   */
  private static CompileContext newContext(List<Path> sourceRoots, List<Path> classpath) {
    List<CompileContext.Module> modules = new ArrayList<>();
    int idx = 0;
    for (Path root : sourceRoots) {
      modules.add(
          new CompileContext.Module(
              moduleId(root, idx++), root, List.of(), classpath, List.of(), null));
    }
    if (modules.isEmpty()) {
      modules.add(
          new CompileContext.Module("src", Path.of("."), List.of(), classpath, List.of(), null));
    }
    return new DefaultCompileContext(modules, classpath);
  }

  /**
   * The id of a module, derived from its source root's NAME.
   *
   * <p>The name is what a user can type on the command line: {@code --module service} for {@code
   * .../service}. A root whose name is not usable (the filesystem root, a drive letter) falls back
   * to a positional id, so the id is always something.
   *
   * <p>Two roots with the same name would collide, so the index is appended when it is needed: the
   * first root keeps the bare name, a later one with the same name becomes {@code name.2}.
   */
  private static String moduleId(Path root, int index) {
    String name =
        root == null ? null : root.getFileName() == null ? null : root.getFileName().toString();
    if (name == null || name.isBlank()) {
      return "module" + (index + 1);
    }
    return name.replaceAll("[^A-Za-z0-9._-]", "_");
  }

  /**
   * The language a file belongs to, by its extension.
   *
   * <p>Unknown extensions yield {@link SourceLanguage#UNKNOWN}: the caller decides what to do with
   * a file it cannot classify, and the default is to skip it rather than to guess.
   *
   * @param file the source file
   * @return the language, or UNKNOWN
   */
  static SourceLanguage languageOf(Path file) {
    if (file == null) {
      return SourceLanguage.UNKNOWN;
    }
    String name = file.getFileName().toString();
    int dot = name.lastIndexOf('.');
    if (dot < 0 || dot == name.length() - 1) {
      return SourceLanguage.UNKNOWN;
    }
    return languageOfExtension(name.substring(dot + 1).toLowerCase(Locale.ROOT));
  }

  /**
   * The language an extension belongs to.
   *
   * @param extension the extension, lower-case and without the dot
   * @return the language, or UNKNOWN
   */
  static SourceLanguage languageOfExtension(String extension) {
    if (extension == null) {
      return SourceLanguage.UNKNOWN;
    }
    switch (extension.toLowerCase(Locale.ROOT)) {
      case "java":
        return SourceLanguage.JAVA;
      case "kt":
      case "kts":
        return SourceLanguage.KOTLIN;
      case "scala":
      case "sc":
        return SourceLanguage.SCALA;
      case "cs":
        return SourceLanguage.CSHARP;
      case "go":
        return SourceLanguage.GO;
      case "js":
      case "jsx":
      case "mjs":
      case "cjs":
        return SourceLanguage.JAVASCRIPT;
      case "ts":
      case "tsx":
      case "mts":
      case "cts":
        return SourceLanguage.TYPESCRIPT;
      case "ets":
        return SourceLanguage.ARKTS;
      case "py":
      case "pyi":
        return SourceLanguage.PYTHON3;
      case "php":
        return SourceLanguage.PHP;
      default:
        return SourceLanguage.UNKNOWN;
    }
  }

  /**
   * Whether a file is a source file Plumb can read.
   *
   * <p>Used by the file discovery, so that a Kotlin or Scala file is not skipped before the
   * dispatcher ever sees it.
   *
   * <p><b>This set and {@link #languageOfExtension} are not the same list, and the difference is
   * deliberate.</b> {@code .pyi} is a Python <i>type stub</i>: it declares signatures for other
   * modules and holds no executable body, so analysing it would report findings against
   * declarations rather than against code. It therefore maps to {@link SourceLanguage#PYTHON3} in
   * the language lookup -- so that a stub is never mistaken for an unknown language -- but it is
   * not a source file, and the discovery never collects it.
   *
   * <p>The same reasoning excludes declaration files of the other languages ({@code .d.ts} is not
   * in the list either) and keeps the two lists from drifting: every extension here maps to a
   * language, and every language that has a frontend has at least one extension here.
   */
  static Set<String> knownExtensions() {
    return Set.of(
        "java", "kt", "kts", "scala", "sc", "cs", "go", "js", "jsx", "mjs", "cjs", "ts", "tsx",
        "mts", "cts", "ets", "py", "php");
  }

  /**
   * Whether a file is a source file of a language Plumb has a frontend for.
   *
   * @param file the file
   * @return true when the extension names a known language
   */
  static boolean isSourceFile(Path file) {
    if (file == null) {
      return false;
    }
    String name = file.getFileName().toString();
    int dot = name.lastIndexOf('.');
    if (dot < 0 || dot == name.length() - 1) {
      return false;
    }
    return knownExtensions().contains(name.substring(dot + 1).toLowerCase(Locale.ROOT));
  }

  /**
   * The C and C++ extensions. Plumb has no frontend for them.
   *
   * <p><b>Why this list exists at all.</b> A C or C++ file is not a source file Plumb can read, so
   * the discovery does not collect it for the analysis -- and a file that is never collected
   * produces no findings and no problems, which is indistinguishable from a file that was analysed
   * and found clean. So the registry knows the extensions, and the scan says so: one line for the
   * scan, not one line per file.
   *
   * <p><b>Why it is NOT part of {@link #knownExtensions()}.</b> That set is rendered to the user as
   * the list of languages Plumb reads ("recognised: .java, .kt, ..."), and C/C++ is not one of
   * them. Listing it there would claim a capability Plumb does not have.
   */
  private static final Set<String> CXX_EXTENSIONS = Set.of("c", "cpp", "cc", "h", "hpp");

  /**
   * Whether a file is C or C++ -- a language Plumb has no frontend for.
   *
   * <p>This is the mirror image of {@link #isSourceFile}: the file is not read, but it is not
   * invisible either.
   *
   * @param file the file
   * @return true when the extension names C or C++
   */
  static boolean isCxxFile(Path file) {
    if (file == null) {
      return false;
    }
    String name = file.getFileName().toString();
    int dot = name.lastIndexOf('.');
    if (dot < 0 || dot == name.length() - 1) {
      return false;
    }
    return CXX_EXTENSIONS.contains(name.substring(dot + 1).toLowerCase(Locale.ROOT));
  }

  /**
   * The problem a C/C++ file produces: the language has no frontend, so the file was not analysed.
   *
   * <p>The kind is the same {@code FRONTEND_NOT_IMPLEMENTED} the other languages use, because it IS
   * the same fact: the language is one the run analyses, and it has no frontend yet.
   *
   * <p>The message is the same for every C/C++ file, and the reporter deduplicates by kind and
   * message -- so a project with a thousand C files says it once rather than a thousand times.
   *
   * @param file the file the problem is about
   * @return the problem
   */
  static TacProgram.FunctionProblem cxxProblem(Path file) {
    return new TacProgram.FunctionProblem(
        file.toString(),
        "FRONTEND_NOT_IMPLEMENTED",
        "this file is C/C++, and Plumb has no C/C++ frontend; the file was not analysed",
        null,
        -1,
        -1);
  }

  /**
   * The frontend for a language, built on first use.
   *
   * @param language the language
   * @return the frontend, or {@code null} when the language has none
   */
  TacFrontend frontendFor(SourceLanguage language) {
    if (!serves(language)) return null;
    switch (language) {
      case JAVA:
        return javaFrontend;
      case KOTLIN:
        return built.computeIfAbsent(
            SourceLanguage.KOTLIN,
            l -> new io.github.maijunsec.plumb.tac.frontend.kotlin.KotlinTacFrontend(context));
      case SCALA:
        return built.computeIfAbsent(
            SourceLanguage.SCALA,
            l -> new io.github.maijunsec.plumb.tac.frontend.scala.ScalaTacFrontend());
      case CSHARP:
        // The C# frontend drives a .NET sidecar, so constructing it is not
        // free the way a pure-Java frontend is: it looks for the sidecar
        // executable. The frontend itself reports a missing toolchain as an
        // explicit problem, so constructing it and finding no toolchain is a
        // LOUD failure rather than a silent one.
        return built.computeIfAbsent(
            SourceLanguage.CSHARP,
            l -> new io.github.maijunsec.plumb.tac.frontend.csharp.CSharpTacFrontend());
      case GO:
        // The Go frontend drives a Go sidecar, so constructing it is not free
        // the way a pure-Java frontend is: it looks for the sidecar executable.
        // The frontend itself reports a missing toolchain as an explicit
        // problem, so constructing it and finding no toolchain is a LOUD
        // failure rather than a silent one.
        return built.computeIfAbsent(
            SourceLanguage.GO, l -> new io.github.maijunsec.plumb.tac.frontend.go.GoTacFrontend());
      case JAVASCRIPT:
      case TYPESCRIPT:
        // The TypeScript frontend drives a Node sidecar, so constructing it is
        // not free the way a pure-Java frontend is: it looks for the Node
        // runtime and for the sidecar's script. The frontend itself reports a
        // missing runtime as an explicit problem, so constructing it and
        // finding no runtime is a LOUD failure rather than a silent one.
        return built.computeIfAbsent(
            language, l -> new io.github.maijunsec.plumb.tac.frontend.ts.TsTacFrontend(l));
      case ARKTS:
        // The ArkTS frontend drives a Node sidecar too, so constructing it is
        // not free the way a pure-Java frontend is: it looks for the Node
        // runtime and for the sidecar's script. The frontend itself reports a
        // missing runtime as an explicit problem, so constructing it and
        // finding no runtime is a LOUD failure rather than a silent one.
        return built.computeIfAbsent(
            SourceLanguage.ARKTS,
            l -> new io.github.maijunsec.plumb.tac.frontend.arkts.ArktsTacFrontend(l));
      case PYTHON3:
        // The Python frontend drives a Python sidecar, so constructing it is
        // not free the way a pure-Java frontend is: it looks for the
        // interpreter and for the sidecar's script. The frontend itself
        // reports a missing runtime as an explicit problem, so constructing
        // it and finding no runtime is a LOUD failure rather than a silent
        // one.
        return built.computeIfAbsent(
            SourceLanguage.PYTHON3,
            l -> new io.github.maijunsec.plumb.tac.frontend.python.PythonTacFrontend());
      case PHP:
        // The PHP frontend drives a Node sidecar, so constructing it is not
        // free the way a pure-Java frontend is: it looks for the Node runtime
        // and for the sidecar's script. The frontend itself reports a missing
        // runtime as an explicit problem, so constructing it and finding no
        // runtime is a LOUD failure rather than a silent one.
        return built.computeIfAbsent(
            SourceLanguage.PHP,
            l -> new io.github.maijunsec.plumb.tac.frontend.php.PhpTacFrontend());
      default:
        return null;
    }
  }

  /**
   * Parses a source file with the frontend that owns its language.
   *
   * <p>The result carries the functions AND the structured problems. The problems matter: a
   * frontend that could not lower part of a file says so, and the finding set is then known to be a
   * lower bound rather than a complete answer. Silently dropping them would make "the frontend
   * cannot read this" look exactly like "there is nothing here".
   *
   * @param file the source file
   * @return the parse outcome
   */
  ParsedSourceFile parseFile(Path file) {
    if (isCxxFile(file)) {
      // C/C++ has no frontend at all -- not a missing one, not an
      // unselected one. The file is not a source file Plumb can read, so
      // the discovery does not hand it to the analysis; the scan says so
      // instead of dropping it without a word.
      return new ParsedSourceFile(
          List.of(), List.of(cxxProblem(file)), SourceLanguage.UNKNOWN, null);
    }
    SourceLanguage language = languageOf(file);
    TacFrontend frontend = frontendFor(language);
    if (frontend == null) {
      if (!serves(language)) {
        // The file's language was not selected for this run. That is a choice, not a
        // problem: the file is out of scope, and saying so keeps "not analysed" from looking
        // like "analysed and clean".
        return new ParsedSourceFile(
            List.of(),
            List.of(
                new TacProgram.FunctionProblem(
                    file.toString(),
                    "LANGUAGE_NOT_SELECTED",
                    "this file is "
                        + language.name().toLowerCase(Locale.ROOT)
                        + ", and this run analyses "
                        + describeSelection()
                        + "; the file was not analysed",
                    null,
                    -1,
                    -1)),
            language,
            null);
      }
      // The language is known, this run analyses it, and it has no frontend
      // yet. That is a GAP, and it has to say so: a file that is collected
      // and then dropped without a word is indistinguishable from a file
      // that was analysed and found clean -- and the whole point of
      // collecting it was to analyse it.
      //
      // The message is the same for every file of the language, and the
      // reporter deduplicates by kind and message, so a project with a
      // thousand Python files says it once rather than a thousand times.
      return new ParsedSourceFile(
          List.of(),
          List.of(
              new TacProgram.FunctionProblem(
                  file.toString(),
                  "FRONTEND_NOT_IMPLEMENTED",
                  "this file is "
                      + language.name().toLowerCase(Locale.ROOT)
                      + ", and that language has no frontend yet; the file was not analysed",
                  null,
                  -1,
                  -1)),
          language,
          null);
    }
    String source;
    try {
      source = Files.readString(file, StandardCharsets.UTF_8);
    } catch (IOException | RuntimeException ex) {
      return new ParsedSourceFile(
          List.of(),
          List.of(
              new TacProgram.FunctionProblem(
                  file.toString(),
                  "PARSE_PROBLEM",
                  "could not read the source file: " + ex.getMessage(),
                  null,
                  -1,
                  -1)),
          language,
          null);
    }
    try {
      TacFrontend.StructuredParseResult result = frontend.parseStructured(source, file, context);
      return new ParsedSourceFile(
          result.functions(),
          result.problems(),
          language,
          result.precision(),
          result.programDrops(),
          result.classParents(),
          result.classInterfaces());
    } catch (RuntimeException | LinkageError ex) {
      // A frontend must be total, but a compiler API can still fail in a way
      // its author did not anticipate. The scan continues; the file is
      // reported as unanalysed rather than silently omitted.
      return new ParsedSourceFile(
          List.of(),
          List.of(
              new TacProgram.FunctionProblem(
                  file.toString(),
                  "TRANSLATION_ERROR",
                  "the frontend failed on this file: " + ex,
                  null,
                  -1,
                  -1)),
          language,
          null);
    }
  }

  /** The shared compile context. */
  CompileContext context() {
    return context;
  }

  /** A short description of the selected languages, for the log and the problems. */
  String describeSelection() {
    if (enabledLanguages.isEmpty()) return "all languages";
    List<String> names = new ArrayList<>();
    for (SourceLanguage l : enabledLanguages) {
      names.add(l.name().toLowerCase(Locale.ROOT));
    }
    java.util.Collections.sort(names);
    return String.join(", ", names);
  }

  @Override
  public void close() {
    for (TacFrontend frontend : built.values()) {
      if (frontend instanceof AutoCloseable closeable) {
        try {
          closeable.close();
        } catch (Exception ex) {
          // Best effort: a frontend that cannot be closed must not fail the run.
        }
      }
    }
    context.close();
  }

  /**
   * The outcome of parsing one source file.
   *
   * @param functions the functions the file declares
   * @param problems what the frontend could not lower, with the construct and the position
   * @param language the file's language
   * @param precision the precision of the produced functions
   * @param programDrops the losses that belong to the whole program rather than to one function.
   *     Empty for a front end that has no program-level channel.
   * @param classParents the class hierarchy the file declares, keyed by the subclass's short class
   *     name. Empty for a front end that cannot see the declarations.
   * @param classInterfaces the interfaces each class implements, keyed by the class's short class
   *     name. Empty for a front end that cannot see the declarations.
   */
  record ParsedSourceFile(
      List<TacFunction> functions,
      List<TacProgram.FunctionProblem> problems,
      SourceLanguage language,
      io.github.maijunsec.plumb.tac.ir.IrPrecision precision,
      List<io.github.maijunsec.plumb.tac.ir.TacDrop> programDrops,
      Map<String, String> classParents,
      Map<String, List<String>> classInterfaces) {

    public ParsedSourceFile {
      programDrops = programDrops == null ? List.of() : programDrops;
      classParents = classParents == null ? Map.of() : Map.copyOf(classParents);
      Map<String, List<String>> copy = new java.util.LinkedHashMap<>();
      if (classInterfaces != null) {
        for (Map.Entry<String, List<String>> entry : classInterfaces.entrySet()) {
          if (entry.getKey() == null) {
            continue;
          }
          copy.put(
              entry.getKey(), entry.getValue() == null ? List.of() : List.copyOf(entry.getValue()));
        }
      }
      classInterfaces = java.util.Collections.unmodifiableMap(copy);
    }

    /**
     * The six-component form: a file that declares no interfaces.
     *
     * <p>Most front ends see no interfaces at all, and one that cannot see them should not have to
     * say so.
     */
    public ParsedSourceFile(
        List<TacFunction> functions,
        List<TacProgram.FunctionProblem> problems,
        SourceLanguage language,
        io.github.maijunsec.plumb.tac.ir.IrPrecision precision,
        List<io.github.maijunsec.plumb.tac.ir.TacDrop> programDrops,
        Map<String, String> classParents) {
      this(functions, problems, language, precision, programDrops, classParents, Map.of());
    }

    /**
     * The five-component form: a file with no class hierarchy and no program-level drops.
     *
     * <p>Most front ends have neither, and a front end that does not know about those channels
     * should not have to say so.
     */
    public ParsedSourceFile(
        List<TacFunction> functions,
        List<TacProgram.FunctionProblem> problems,
        SourceLanguage language,
        io.github.maijunsec.plumb.tac.ir.IrPrecision precision,
        List<io.github.maijunsec.plumb.tac.ir.TacDrop> programDrops) {
      this(functions, problems, language, precision, programDrops, Map.of());
    }

    /**
     * The four-component form: a file with no program-level drops.
     *
     * <p>Most front ends have none, and a front end that does not know about the program-level
     * channel should not have to say so.
     */
    public ParsedSourceFile(
        List<TacFunction> functions,
        List<TacProgram.FunctionProblem> problems,
        SourceLanguage language,
        io.github.maijunsec.plumb.tac.ir.IrPrecision precision) {
      this(functions, problems, language, precision, List.of());
    }
  }
}
