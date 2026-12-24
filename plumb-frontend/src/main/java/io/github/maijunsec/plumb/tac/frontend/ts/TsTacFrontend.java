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
package io.github.maijunsec.plumb.tac.frontend.ts;

import io.github.maijunsec.plumb.tac.frontend.CompileContext;
import io.github.maijunsec.plumb.tac.frontend.TacFrontend;
import io.github.maijunsec.plumb.tac.frontend.json.Json;
import io.github.maijunsec.plumb.tac.frontend.sidecar.SidecarProtocol;
import io.github.maijunsec.plumb.tac.frontend.sidecar.SidecarTacMapper;
import io.github.maijunsec.plumb.tac.ir.IrPrecision;
import io.github.maijunsec.plumb.tac.ir.SourceLanguage;
import io.github.maijunsec.plumb.tac.ir.TacDrop;
import io.github.maijunsec.plumb.tac.ir.TacFunction;
import io.github.maijunsec.plumb.tac.ir.TacProgram;
import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The TypeScript and JavaScript frontends: source text to {@link TacFunction}s, through the
 * TypeScript compiler's own front end.
 *
 * <h2>How it works</h2>
 *
 * <p>Plumb is a JVM product and the TypeScript compiler is not a JVM program -- it has its own
 * parser, its own binder and its own type checker, and the types it reports are the ones the
 * compiler itself sees. Writing a second implementation of them in the JVM would mean a type that
 * resolves differently, hence a different callee signature, hence a sink family that does not
 * match. So this frontend drives a long-lived <b>TypeScript sidecar</b> over stdio instead.
 *
 * <h2>Why the sidecar is PROJECT-SCOPED</h2>
 *
 * <p>A TypeScript file names the modules it imports, and the compiler resolves those names against
 * the project. A file analysed on its own therefore has unknown types wherever it imports something
 * -- and an unknown type is an unresolved callee, which is a <b>missing finding</b> rather than a
 * missing precision.
 *
 * <p>So the sidecar holds the whole project and translates out of it. The project is opened once
 * and reused for every file, which is also what makes the approach viable: type checking is the
 * expensive part, and doing it once per project rather than once per file is the difference between
 * usable and unusable.
 *
 * <h2>Why the compiler reads the files itself</h2>
 *
 * <p>The compiler reads the source from disk. It has to: its types are the types of the files as
 * they are, and a file whose text was replaced by a caller's copy would be a <b>different
 * program</b> -- the compiler would resolve the imports of one version and the positions of
 * another.
 *
 * <p>So the text the caller passes in is checked against the text on disk, and a difference is
 * <b>reported</b>: the analysis used the file on disk, and saying so is the difference between a
 * known lower bound and a silent surprise.
 *
 * <h2>Totality</h2>
 *
 * <p>A frontend must not throw on malformed input. Everything here reports a failure as a {@link
 * TacProgram.FunctionProblem} and yields whatever could be parsed. A missing Node runtime or a
 * missing sidecar is reported as an explicit error -- <b>never</b> as "no findings".
 *
 * @see TsSidecarClient
 */
public final class TsTacFrontend implements TacFrontend, AutoCloseable {

  /**
   * The problems of the CURRENT parse, in the IR's structured form.
   *
   * <p><b>Why this is THREAD-CONFINED.</b> One frontend serves every worker thread of a scan, so a
   * list held on the frontend would be shared: one thread's {@code clear()} would wipe the problems
   * another thread had already reported, and a problem would end up attributed to the wrong file.
   * The list belongs to the parse, and the parse belongs to the thread that is doing it.
   */
  private final ThreadLocal<List<TacProgram.FunctionProblem>> structuredProblems =
      ThreadLocal.withInitial(ArrayList::new);

  /**
   * The lock that keeps one sidecar conversation to one thread at a time.
   *
   * <p>The sidecar holds ONE session -- the project it has open -- and the framing carries no
   * request id, so a request that interleaves with another one is answered against the other one's
   * state. Worse, the interleaved frames make the sidecar wait for bytes that never arrive, and the
   * scan hangs with no error anywhere. So the whole conversation -- open the project, then
   * translate the file -- is one indivisible step, and a second thread waits for it.
   */
  private final Object sidecarLock = new Object();

  /** The language this frontend reads. */
  private final SourceLanguage language;

  /**
   * The command that starts the sidecar, or null to look for it.
   *
   * <p>An explicit command is how a caller pins the runtime and the script; it is also how the
   * tests drive the frontend against a stand-in sidecar.
   */
  private final List<String> command;

  /** The projects this frontend has opened, keyed by their root. */
  private final Map<Path, TsProjectDiscovery.Project> projects = new ConcurrentHashMap<>();

  private TsSidecarClient sidecar;
  private boolean projectOpen;
  private String openProjectId;
  private final Set<String> openProjectFiles = new HashSet<>();

  /**
   * A frontend that finds the sidecar in the default places.
   *
   * @param language the language to read
   */
  public TsTacFrontend(SourceLanguage language) {
    this(language, null);
  }

  /**
   * A frontend over an explicit sidecar command.
   *
   * @param language the language to read
   * @param command the command that starts the sidecar, or null to look for it
   */
  public TsTacFrontend(SourceLanguage language, List<String> command) {
    this.language = language == null ? SourceLanguage.TYPESCRIPT : language;
    this.command = command == null ? null : List.copyOf(command);
  }

  @Override
  public SourceLanguage language() {
    return language;
  }

  @Override
  public Set<String> fileExtensions() {
    return language == SourceLanguage.JAVASCRIPT
        ? Set.of("js", "jsx", "mjs", "cjs")
        : Set.of("ts", "tsx", "mts", "cts");
  }

  @Override
  public IrPrecision defaultPrecision() {
    // A construct that could not be lowered downgrades ITS function to
    // SOURCE_LOWERED, and that is decided per function by the sidecar.
    return IrPrecision.SOURCE_FULL;
  }

  @Override
  public boolean requiresClasspath() {
    // The TypeScript compiler resolves types against the project's own files
    // and its dependencies -- the source tree, not a JVM classpath. Asking for
    // one would ask the caller for something the compiler never reads.
    return false;
  }

  /**
   * Parses a source file without a compile context.
   *
   * @param source the source text
   * @param path the file's path
   * @return the functions the file declares, plus any problems
   */
  public ParseResult parse(String source, Path path) {
    return parse(source, path, null);
  }

  @Override
  public ParseResult parse(String source, Path path, CompileContext ctx) {
    if (source == null) {
      return ParseResult.empty();
    }
    structuredProblems.get().clear();
    List<String> problems = new ArrayList<>();
    if (path == null) {
      // The path is what the sidecar is asked for. Without one there is
      // nothing to ask about, and saying so is better than a failure that
      // looks like a crash.
      String message = "the file has no path, so the sidecar cannot be asked for it";
      problems.add(message);
      structuredProblems
          .get()
          .add(new TacProgram.FunctionProblem("<file>", "PARSE_PROBLEM", message, null, -1, -1));
      return new ParseResult(List.of(), problems, defaultPrecision());
    }
    try {
      if (path != null && TsProjectDiscovery.isDeclarationFile(path.getFileName().toString())) {
        // A declaration file holds signatures and no executable body, so
        // there is nothing in it for a dataflow finding to be about.
        String message =
            "this file is a declaration file: it declares the shape of other modules and holds no "
                + "executable body, so it was not analysed";
        problems.add(message);
        structuredProblems
            .get()
            .add(
                new TacProgram.FunctionProblem(
                    path.toString(), "PARSE_PROBLEM", message, "DECLARATION_FILE", -1, -1));
        return new ParseResult(List.of(), problems, defaultPrecision());
      }

      TsProjectDiscovery.Project project = projectOf(path, ctx);
      if (project.files().isEmpty()) {
        String message = "the project holds no TypeScript or JavaScript source file";
        problems.add(message);
        structuredProblems
            .get()
            .add(
                new TacProgram.FunctionProblem(
                    path == null ? "<file>" : path.toString(),
                    "PARSE_PROBLEM",
                    message,
                    "NO_SOURCES",
                    -1,
                    -1));
        return new ParseResult(List.of(), problems, defaultPrecision());
      }
      if (project.truncated()) {
        String message =
            "the project holds more than "
                + TsProjectDiscovery.MAX_FILES
                + " source files; only the first "
                + TsProjectDiscovery.MAX_FILES
                + " were given to the compiler, so the types of the others may be unknown";
        problems.add(message);
        structuredProblems
            .get()
            .add(
                new TacProgram.FunctionProblem(
                    path == null ? "<file>" : path.toString(),
                    "PARSE_PROBLEM",
                    message,
                    "TRUNCATED_PROJECT",
                    -1,
                    -1));
      }

      reportContentDifference(path, source, problems);

      // ONE conversation at a time. The sidecar holds one session -- the project it has
      // open -- and the framing carries no request id, so opening the project and
      // translating the file belong together: a thread that came in between would be
      // translated against the other thread's project.
      Json.JsonObject response;
      synchronized (sidecarLock) {
        if (!ensureSidecar(problems)) {
          return new ParseResult(List.of(), problems, defaultPrecision());
        }
        ensureProject(project, path, problems);
        if (!projectOpen) {
          return new ParseResult(List.of(), problems, defaultPrecision());
        }
        response =
            request(
                "translate",
                request -> request.put("path", pathKey(path)).put("language", language.name()));
      }
      String incompatible = SidecarProtocol.incompatibility(response);
      if (incompatible != null) {
        String message =
            "the TypeScript sidecar is not compatible with this build: " + incompatible;
        problems.add(message);
        structuredProblems
            .get()
            .add(
                new TacProgram.FunctionProblem(
                    path == null ? "<file>" : path.toString(),
                    "PARSE_PROBLEM",
                    message,
                    "PROTOCOL_MISMATCH",
                    -1,
                    -1));
        return new ParseResult(List.of(), problems, defaultPrecision());
      }
      if (!response.getBoolean("ok", false)) {
        String error = response.getString("error");
        String message = "the TypeScript sidecar could not translate the file: " + error;
        problems.add(message);
        structuredProblems
            .get()
            .add(
                new TacProgram.FunctionProblem(
                    path == null ? "<file>" : path.toString(),
                    "PARSE_PROBLEM",
                    message,
                    null,
                    -1,
                    -1));
        return new ParseResult(List.of(), problems, defaultPrecision());
      }

      reportFileProblems(path, response, problems);

      List<TacFunction> functions = new ArrayList<>();
      Json.JsonArray array = response.getArray("functions");
      if (array != null) {
        for (int i = 0; i < array.size(); i++) {
          Json.JsonObject function = array.getObject(i);
          if (function != null) {
            functions.add(toFunction(function, path, ctx));
          }
        }
      }

      // The precision is the worst precision any of the file's functions carries: a
      // function that lost semantics makes the whole file degraded.
      IrPrecision precision = TacFunction.aggregatePrecision(defaultPrecision(), functions);
      // The PROGRAM-LEVEL drops: the losses that belong to the whole program
      // rather than to one function. They arrive BESIDE the functions, not
      // inside one of them, and no function owns them.
      List<TacDrop> programDrops = SidecarTacMapper.toProgramDrops(response);
      // The class hierarchy the side car saw: which class extends which. Without it the
      // engine's hierarchy table stays empty, and a call on a base-class reference can
      // never run a subclass's method.
      Map<String, String> classParents = SidecarTacMapper.toClassParents(response);
      // The interfaces each class implements. They are not superclasses, so
      // they do not fit in the hierarchy's one-parent-per-class slot, but a
      // class that implements an interface IS below that interface -- and
      // that is what the virtual dispatch asks.
      Map<String, List<String>> classInterfaces = SidecarTacMapper.toClassInterfaces(response);
      return new ParseResult(
          functions, problems, precision, programDrops, classParents, classInterfaces);
    } catch (IOException | RuntimeException ex) {
      // A frontend must be TOTAL. A broken file reports a problem and yields
      // whatever could be parsed; an exception escaping here would abort the
      // whole scan for one bad file.
      String message =
          "TypeScript parse failure in "
              + path
              + ": "
              + ex.getClass().getSimpleName()
              + (ex.getMessage() == null ? "" : ": " + ex.getMessage());
      problems.add(message);
      structuredProblems
          .get()
          .add(
              new TacProgram.FunctionProblem(
                  path == null ? "<file>" : path.toString(),
                  "PARSE_PROBLEM",
                  message,
                  ex.getClass().getSimpleName(),
                  -1,
                  -1));
      return new ParseResult(List.of(), problems, defaultPrecision());
    }
  }

  @Override
  public StructuredParseResult parseStructured(String source, Path path, CompileContext ctx) {
    ParseResult plain = parse(source, path, ctx);
    return new StructuredParseResult(
        plain.functions(),
        List.copyOf(structuredProblems.get()),
        plain.precision(),
        plain.programDrops(),
        plain.classParents(),
        plain.classInterfaces());
  }

  /**
   * Report a file whose content on disk differs from the content that was given to the frontend.
   *
   * <p>The compiler reads the file itself, so the analysis is of the file <b>on disk</b>. A caller
   * that passes a different text -- an unsaved buffer, a generated file -- is analysing something
   * other than what it handed over, and that has to be said out loud.
   *
   * @param path the file
   * @param source the text the caller gave
   * @param problems the problems of the current parse
   */
  private void reportContentDifference(Path path, String source, List<String> problems) {
    if (path == null) {
      return;
    }
    String onDisk = readTextQuietly(path);
    if (onDisk == null || onDisk.equals(source)) {
      return;
    }
    String message =
        "the file's content on disk differs from the content that was given to the frontend; the "
            + "analysis used the content on disk, because the compiler reads the file itself";
    problems.add(message);
    structuredProblems
        .get()
        .add(
            new TacProgram.FunctionProblem(
                path.toString(), "PARSE_PROBLEM", message, "CONTENT_MISMATCH", -1, -1));
  }

  /**
   * The project a file belongs to.
   *
   * <p>The discovery is remembered per root: a scan reads every file of a project, and walking the
   * tree again for each of them would make the scan quadratic in the size of the project.
   *
   * @param path the file
   * @param ctx the compile context
   * @return the project
   */
  private TsProjectDiscovery.Project projectOf(Path path, CompileContext ctx) {
    Path root = TsProjectDiscovery.rootOf(path, ctx);
    if (root == null) {
      return TsProjectDiscovery.Project.empty();
    }
    return projects.computeIfAbsent(root, key -> TsProjectDiscovery.discover(path, ctx));
  }

  /**
   * Ensure the sidecar is running.
   *
   * @param problems the problems of the current parse
   * @return true when the sidecar is ready
   */
  private boolean ensureSidecar(List<String> problems) {
    if (sidecar != null && sidecar.isAlive()) {
      return true;
    }
    List<String> effective = command;
    if (effective == null) {
      Path script = TsSidecarClient.locateScript(null);
      if (script == null) {
        String message =
            "the TypeScript sidecar was not found: it is expected at src/main.mjs under a "
                + "ts-sidecar directory, and the PLUMB_TS_SIDECAR environment variable does not "
                + "name one either";
        problems.add(message);
        structuredProblems
            .get()
            .add(
                new TacProgram.FunctionProblem(
                    "<project>", "PARSE_PROBLEM", message, "MISSING_SIDECAR", -1, -1));
        return false;
      }
      Path node = TsSidecarClient.locateNode();
      if (node == null) {
        String message =
            "no Node runtime was found: the TypeScript sidecar runs on Node, and the PLUMB_NODE "
                + "environment variable does not name one either";
        problems.add(message);
        structuredProblems
            .get()
            .add(
                new TacProgram.FunctionProblem(
                    "<project>", "PARSE_PROBLEM", message, "MISSING_RUNTIME", -1, -1));
        return false;
      }
      effective = TsSidecarClient.command(node, script);
    }
    try {
      sidecar = TsSidecarClient.launch(effective, null);
      return true;
    } catch (IOException ex) {
      String message = "the TypeScript sidecar could not be started: " + ex.getMessage();
      problems.add(message);
      structuredProblems
          .get()
          .add(
              new TacProgram.FunctionProblem(
                  "<project>", "PARSE_PROBLEM", message, "MISSING_SIDECAR", -1, -1));
      return false;
    }
  }

  /**
   * Ensure the sidecar holds the project.
   *
   * <p>The project is opened once and reused. It is reopened when the project changes, and when the
   * file being parsed was not part of it -- a file the compiler never opened cannot be translated
   * out of it.
   *
   * @param project the project
   * @param path the file being parsed
   * @param problems the problems of the current parse
   * @throws IOException when the sidecar could not be reached
   */
  private void ensureProject(TsProjectDiscovery.Project project, Path path, List<String> problems)
      throws IOException {
    String projectId = "ts:" + project.root();
    String key = path == null ? null : pathKey(path);
    boolean stale =
        !projectOpen
            || !projectId.equals(openProjectId)
            || (key != null && !openProjectFiles.contains(key));
    if (!stale) {
      return;
    }

    Json.JsonArray sources = new Json.JsonArray();
    for (Path file : project.files()) {
      sources.add(new Json.JsonObject().put("path", pathKey(file)));
    }
    // The file being parsed is always included, even when it is outside the
    // project's tree: a single-file scan is a legitimate case, and a file the
    // compiler never opened cannot be translated.
    if (path != null && !openProjectFiles.contains(pathKey(path))) {
      sources.add(new Json.JsonObject().put("path", pathKey(path)));
    }

    Json.JsonObject request =
        SidecarProtocol.stamp(
            new Json.JsonObject()
                .put("op", "openProject")
                .put("projectId", projectId)
                .put("sourceRoot", project.root() == null ? null : project.root().toString())
                .put("sources", sources));

    Json.JsonObject response = exchange(request);
    String incompatible = SidecarProtocol.incompatibility(response);
    if (incompatible != null) {
      String message = "the TypeScript sidecar is not compatible with this build: " + incompatible;
      problems.add(message);
      structuredProblems
          .get()
          .add(
              new TacProgram.FunctionProblem(
                  "<project>", "PARSE_PROBLEM", message, "PROTOCOL_MISMATCH", -1, -1));
      return;
    }
    if (!response.getBoolean("ok", false)) {
      String error = response.getString("error");
      String message = "the TypeScript sidecar could not open the project: " + error;
      problems.add(message);
      structuredProblems
          .get()
          .add(new TacProgram.FunctionProblem("<project>", "PARSE_PROBLEM", message, null, -1, -1));
      return;
    }

    projectOpen = true;
    openProjectId = projectId;
    openProjectFiles.clear();
    for (Path file : project.files()) {
      openProjectFiles.add(pathKey(file));
    }
    if (path != null) {
      openProjectFiles.add(pathKey(path));
    }
  }

  /** Send a request and read the response. */
  private Json.JsonObject request(String op, java.util.function.Consumer<Json.JsonObject> fill)
      throws IOException {
    // EVERY request carries the version, not just the opening one. The
    // sidecar refuses a request that names no version, because a frontend too
    // old to know about the handshake is exactly what the handshake exists to
    // catch -- and a request that silently lost its stamp would be refused for
    // a reason nobody could see.
    Json.JsonObject request = SidecarProtocol.stamp(new Json.JsonObject().put("op", op));
    fill.accept(request);
    return exchange(request);
  }

  private Json.JsonObject exchange(Json.JsonObject request) throws IOException {
    String response = sidecar.exchange(Json.write(request));
    try {
      return Json.parseObject(response);
    } catch (Json.JsonException ex) {
      throw new IOException("the TypeScript sidecar sent a malformed response: " + ex.getMessage());
    }
  }

  /** Map one wire function into the IR. */
  private TacFunction toFunction(Json.JsonObject wire, Path path, CompileContext ctx) {
    return SidecarTacMapper.toFunction(wire, path, ctx, language, structuredProblems.get());
  }

  /**
   * A file's path, as the key of the open project and as the name on the wire.
   *
   * @param path the path
   * @return the key
   */
  private static String pathKey(Path path) {
    return SidecarTacMapper.pathKey(path);
  }

  private static String readTextQuietly(Path file) {
    return SidecarTacMapper.readTextQuietly(file);
  }

  @Override
  public void close() {
    synchronized (sidecarLock) {
      if (sidecar != null) {
        sidecar.close();
        sidecar = null;
      }
      projectOpen = false;
      openProjectId = null;
      openProjectFiles.clear();
      projects.clear();
    }
  }

  /**
   * Report the problems the sidecar reported for the FILE.
   *
   * <p>A file-level problem is not attached to any function: it says the file as a whole could not
   * be read, or that a construct in it was dropped before any function was made. Only ArkTS read
   * this channel; the other three dropped the problems on the floor, and a dropped problem is a
   * silent loss.
   *
   * @param path the file
   * @param response the sidecar's response
   * @param problems the problems of the current parse
   */
  private void reportFileProblems(Path path, Json.JsonObject response, List<String> problems) {
    Json.JsonArray array = response.getArray("problems");
    if (array == null) {
      return;
    }
    for (int i = 0; i < array.size(); i++) {
      Json.JsonObject problem = array.getObject(i);
      if (problem == null) {
        continue;
      }
      String message = problem.getString("message");
      if (message == null || message.isBlank()) {
        message = "the file could not be analysed completely";
      }
      problems.add(message);
      structuredProblems
          .get()
          .add(
              new TacProgram.FunctionProblem(
                  path == null ? "<file>" : path.toString(),
                  problem.getString("kind") == null ? "PARSE_PROBLEM" : problem.getString("kind"),
                  message,
                  problem.getString("nodeClass"),
                  problem.getInt("line", -1),
                  problem.getInt("column", -1)));
    }
  }
}
