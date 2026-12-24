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
package io.github.maijunsec.plumb.tac.frontend.csharp;

import io.github.maijunsec.plumb.tac.frontend.json.Json;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;

/**
 * Captures a C# project's compilation inputs for a scan that had no build capture.
 *
 * <h2>Why this exists</h2>
 *
 * <p>A C# compilation is not a list of files. Roslyn needs five inputs: the source files, the
 * reference assemblies, the preprocessor symbols, the language version and the nullable context.
 * The <b>build</b> decides the last four, and a build capture records them -- see {@link
 * CsharpCompilePlan} in the scan driver, and {@link CSharpProjectProfile} here.
 *
 * <p>A scan of a source tree has no build capture, and the front end used to <b>invent</b> the
 * four: no preprocessor symbols, the newest language version, no nullable context, and the JVM's
 * classpath handed to Roslyn as if it were a set of .NET assemblies. An invented value is a silent
 * defect rather than a loud one, and the defects were measured on the sidecar:
 *
 * <ul>
 *   <li>an <b>empty</b> symbol set is silent: a function whose body sits inside {@code #if DEBUG}
 *       is simply <b>not in the TAC</b>, and the compiler reports no error at all, because an
 *       inactive conditional region is not a mistake. The finding is gone and the scan still
 *       reports success;
 *   <li>a <b>missing reference</b> is loud: the type does not bind, the compiler reports {@code
 *       CS0246} or {@code CS0234}, and the frontend turns it into a problem -- which is how a file
 *       that names a sibling namespace ends up not analysed at all.
 * </ul>
 *
 * <h2>Where the values come from</h2>
 *
 * <p>The project itself. A C# project describes itself in its <b>project file</b> ({@code
 * .csproj}), which is MSBuild XML and says the target framework, the language version, the nullable
 * context, the project's own preprocessor symbols and the packages it references. The nearest
 * {@code .csproj} above the source file is the project the file belongs to -- the same rule the
 * .NET SDK itself applies.
 *
 * <p>What the project file does NOT say is the framework's own implicit symbols and the language
 * version the target framework implies. Those are facts about the <b>framework</b>, and they come
 * from the framework the sidecar runs on: the sidecar's own {@code .runtimeconfig.json} names it.
 * So the two sources agree by construction -- the symbols describe the framework the compilation
 * binds against, not some other one.
 *
 * <h2>What this does NOT do</h2>
 *
 * <p>It does not add a reference <b>pack</b>. The sidecar binds the compilation against the running
 * .NET runtime's own assemblies, and a reference pack of a different version sits next to them with
 * the same type names: measured on the sidecar, adding the .NET 5 pack to a .NET 8 compilation
 * produced "Predefined type 'System.Void' is not defined or imported" and "The type
 * 'IMemoryOwner&lt;T&gt;' exists in both 'System.Private.CoreLib, Version=8.0.0.0' and
 * 'System.Runtime, Version=5.0.0.0'". A file that compiled now does not compile, which is worse
 * than a missing reference. So the framework's assemblies stay the sidecar's, and this discovery
 * adds only the project's OWN dependencies -- the packages it references -- whose assembly
 * identities the framework does not carry.
 */
public final class CSharpProjectDiscovery {

  private CSharpProjectDiscovery() {}

  /**
   * The most source files a project's own file set may hold.
   *
   * <p>A project can hold tens of thousands of files, and giving all of them to the compiler is
   * both slow and pointless for an analysis that reads a few of them. The cap makes the cost
   * bounded.
   */
  public static final int MAX_FILES = 5000;

  /** The directories the .NET SDK never compiles. */
  private static final Set<String> EXCLUDED_DIRECTORIES = Set.of("bin", "obj");

  /** The .NET versions whose {@code _OR_GREATER} ladder the SDK defines for net5.0 and later. */
  private static final List<String> MODERN_VERSIONS = List.of("9.0", "8.0", "7.0", "6.0", "5.0");

  /** The .NET Core versions whose {@code _OR_GREATER} ladder the SDK defines. */
  private static final List<String> COREAPP_VERSIONS =
      List.of("3.1", "3.0", "2.1", "2.0", "1.1", "1.0");

  /** The .NET Framework versions whose {@code _OR_GREATER} ladder the SDK defines. */
  private static final List<String> FRAMEWORK_VERSIONS =
      List.of("40", "45", "451", "452", "46", "461", "462", "47", "471", "472", "48");

  /**
   * What the project says about itself.
   *
   * @param root the directory that holds the project file, or null when there is none
   * @param sources the project's own source files
   * @param profile the compilation inputs the project declares
   * @param projectFileFound whether a project file was found at all
   */
  public record Project(
      Path root, List<Path> sources, CSharpProjectProfile profile, boolean projectFileFound) {

    public Project {
      sources = sources == null ? List.of() : List.copyOf(sources);
    }
  }

  /**
   * Discover the project a file belongs to.
   *
   * @param file the file being parsed
   * @param sidecarExecutable the sidecar executable, or null when it was not resolved yet
   * @return what the project says about itself
   */
  public static Project discover(Path file, Path sidecarExecutable) {
    Path projectFile = projectFileOf(file);
    String framework = sidecarFramework(sidecarExecutable);
    if (projectFile == null) {
      // No project file: there is no project description to read. The
      // compilation still needs the four inputs, and the .NET SDK's own
      // defaults for the framework the sidecar runs on are the closest thing
      // to a truth there is.
      //
      // With no framework either, NOTHING was captured: the profile is
      // empty, and the frontend says so rather than pretending that the
      // defaults it would use anyway are facts about the project.
      return new Project(
          null,
          List.of(),
          framework == null
              ? CSharpProjectProfile.empty()
              : profileOf(framework, Description.empty()),
          false);
    }
    Path root = projectFile.getParent();
    Description description = read(projectFile);
    String target =
        description.targetFramework() == null ? framework : description.targetFramework();
    return new Project(root, sourceFilesUnder(root), profileOf(target, description), true);
  }

  /**
   * The project file above a file, or null when there is none.
   *
   * <p>The nearest one wins, which is the rule the .NET SDK applies: a project file names its own
   * sources, and the nearest project file above a source is the project that source belongs to.
   *
   * @param file the file
   * @return the project file, or null
   */
  public static Path projectFileOf(Path file) {
    if (file == null) {
      return null;
    }
    Path directory = file.toAbsolutePath().normalize().getParent();
    int depth = 0;
    while (directory != null && depth < 64) {
      try (var entries = Files.list(directory)) {
        for (Path candidate : entries.toList()) {
          if (candidate.getFileName().toString().endsWith(".csproj")
              && Files.isRegularFile(candidate)) {
            return candidate;
          }
        }
      } catch (IOException | RuntimeException ex) {
        // The directory cannot be read. The search continues upwards: a
        // directory that cannot be read is not a reason to give up on the
        // project.
      }
      directory = directory.getParent();
      depth++;
    }
    return null;
  }

  /**
   * The project's own source files.
   *
   * <p>They are the files the SDK would compile: every {@code .cs} file under the project
   * directory, except the build's own output directories. A file that names a sibling namespace can
   * only bind that namespace when the sibling's source is in the compilation, so this is the file
   * set that makes a project a project.
   *
   * @param root the project's directory
   * @return the files
   */
  public static List<Path> sourceFilesUnder(Path root) {
    List<Path> out = new ArrayList<>();
    if (root == null || !Files.isDirectory(root)) {
      return out;
    }
    try (var walk = Files.walk(root)) {
      for (Path file : walk.filter(Files::isRegularFile).toList()) {
        if (!file.getFileName().toString().endsWith(".cs")) {
          continue;
        }
        if (isExcluded(root, file)) {
          continue;
        }
        out.add(file);
        if (out.size() >= MAX_FILES) {
          break;
        }
      }
    } catch (IOException | RuntimeException ex) {
      // A project that cannot be walked contributes what could be read.
    }
    return out;
  }

  /**
   * The preprocessor symbols a framework implies.
   *
   * <p>They are the SDK's own implicit symbols: the framework's family ({@code NET}, {@code
   * NETCOREAPP}, {@code NETSTANDARD}, {@code NETFRAMEWORK}), the framework's own name ({@code
   * NET8_0}), and the {@code _OR_GREATER} ladder that lets a project ask "is this at least that
   * version?".
   *
   * @param framework the target framework, or null
   * @return the symbols
   */
  public static List<String> symbolsOf(String framework) {
    List<String> out = new ArrayList<>();
    if (framework == null) {
      return out;
    }
    String tfm = framework.trim().toLowerCase(Locale.ROOT);
    if (tfm.isEmpty()) {
      return out;
    }
    if (tfm.startsWith("netstandard")) {
      String version = versionOf(tfm, "netstandard");
      out.add("NETSTANDARD");
      out.add("NETSTANDARD" + version.replace('.', '_'));
      out.add("NETSTANDARD2_0_OR_GREATER");
      if (compare(parseVersion(version), parseVersion("2.1")) >= 0) {
        out.add("NETSTANDARD2_1_OR_GREATER");
      }
      return out;
    }
    if (tfm.startsWith("netcoreapp")) {
      String version = versionOf(tfm, "netcoreapp");
      out.add("NET");
      out.add("NETCOREAPP");
      for (String known : COREAPP_VERSIONS) {
        if (compare(parseVersion(known), parseVersion(version)) <= 0) {
          String symbol = "NETCOREAPP" + known.replace('.', '_');
          out.add(symbol);
          out.add(symbol + "_OR_GREATER");
        }
      }
      return out;
    }
    if (!tfm.startsWith("net") || tfm.length() <= 3 || !Character.isDigit(tfm.charAt(3))) {
      return out;
    }
    String version = versionOf(tfm, "net");
    out.add("NET");
    if (version.indexOf('.') < 0) {
      // A .NET Framework version: net48, net472.
      out.add("NETFRAMEWORK");
      out.add("NET" + version);
      out.add("NET" + version + "_OR_GREATER");
      for (String known : FRAMEWORK_VERSIONS) {
        if (compare(parseVersion(known), parseVersion(version)) <= 0) {
          out.add("NET" + known + "_OR_GREATER");
        }
      }
      return out;
    }
    // net5.0 and later.
    out.add("NET" + version.replace('.', '_'));
    out.add("NET" + version.replace('.', '_') + "_OR_GREATER");
    out.add("NETCOREAPP");
    for (String known : MODERN_VERSIONS) {
      if (compare(parseVersion(known), parseVersion(version)) <= 0) {
        out.add("NET" + known.replace('.', '_') + "_OR_GREATER");
      }
    }
    for (String known : COREAPP_VERSIONS) {
      out.add("NETCOREAPP" + known.replace('.', '_') + "_OR_GREATER");
    }
    return out;
  }

  /**
   * The C# language version a framework implies.
   *
   * @param framework the target framework, or null
   * @return the version, as the build writes it, or null when the framework does not imply one
   */
  public static String languageVersionOf(String framework) {
    if (framework == null) {
      return null;
    }
    String tfm = framework.trim().toLowerCase(Locale.ROOT);
    if (tfm.startsWith("netstandard")) {
      return "2.1".equals(versionOf(tfm, "netstandard")) ? "8" : "7.3";
    }
    if (tfm.startsWith("netcoreapp")) {
      return compare(parseVersion(versionOf(tfm, "netcoreapp")), parseVersion("3.0")) >= 0
          ? "8"
          : "7.3";
    }
    if (!tfm.startsWith("net") || tfm.length() <= 3 || !Character.isDigit(tfm.charAt(3))) {
      return null;
    }
    String version = versionOf(tfm, "net");
    if (version.indexOf('.') < 0) {
      return "7.3";
    }
    int major = parseVersion(version)[0];
    return switch (major) {
      case 8 -> "12";
      case 7 -> "11";
      case 6 -> "10";
      case 5 -> "9";
      default -> null;
    };
  }

  /**
   * The framework the sidecar runs on.
   *
   * <p>The sidecar's own runtime configuration names the framework it was built for, and the
   * compilation binds against that framework's assemblies. So the symbols and the language version
   * describe the framework the compilation really uses, rather than another one.
   *
   * @param sidecarExecutable the sidecar executable, or null
   * @return the target framework moniker, or null when it could not be read
   */
  public static String sidecarFramework(Path sidecarExecutable) {
    if (sidecarExecutable == null) {
      return null;
    }
    Path name = sidecarExecutable.getFileName();
    if (name == null) {
      return null;
    }
    Path config = sidecarExecutable.resolveSibling(name.toString() + ".runtimeconfig.json");
    if (!Files.isRegularFile(config)) {
      return null;
    }
    try {
      String text = Files.readString(config);
      Json.JsonObject parsed = Json.parseObject(text);
      Json.JsonObject options = parsed.getObject("runtimeOptions");
      if (options == null) {
        return null;
      }
      String tfm = options.getString("tfm");
      return tfm == null || tfm.isBlank() ? null : tfm.trim();
    } catch (IOException | RuntimeException ex) {
      // A runtime configuration that cannot be read says nothing about the
      // framework: the discovery falls back to the project's own target
      // framework.
      return null;
    }
  }

  /** What the project file declares. */
  private record Description(
      String targetFramework,
      String langVersion,
      String nullableContext,
      List<String> defines,
      boolean unsafeAllowed,
      List<String> packages) {

    private static Description empty() {
      return new Description(null, null, null, List.of(), false, List.of());
    }
  }

  /** The four inputs, assembled from the project and the framework. */
  private static CSharpProjectProfile profileOf(String framework, Description description) {
    List<String> defines = new ArrayList<>(symbolsOf(framework));
    defines.addAll(description.defines());
    // The SDK's Debug configuration defines these two, and a project that
    // defines its own does not remove them. They are added because an EMPTY
    // symbol set is the silent failure: a function behind `#if DEBUG` is
    // missing from the TAC with no diagnostic to say so.
    defines.add("DEBUG");
    defines.add("TRACE");

    String langVersion = description.langVersion();
    if (langVersion == null) {
      langVersion = languageVersionOf(framework);
    }
    String nullableContext = description.nullableContext();
    if (nullableContext == null) {
      nullableContext = "disable";
    }
    List<Path> references = packageAssembliesOf(description.packages(), framework);
    return new CSharpProjectProfile(
        references,
        distinct(defines),
        langVersion,
        nullableContext,
        description.unsafeAllowed(),
        List.of());
  }

  /**
   * Read the project file.
   *
   * <p>The file is MSBuild XML, and the elements are looked up by their local name so that the old
   * style project files, which carry the MSBuild namespace, read the same as the new style ones.
   *
   * <p>A value that is an MSBuild expression ({@code $(Property)}) is not read: its value depends
   * on the evaluation the build did, and guessing it would be worse than not having it.
   *
   * @param projectFile the project file
   * @return what it declares
   */
  private static Description read(Path projectFile) {
    try (InputStream stream = Files.newInputStream(projectFile)) {
      DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
      factory.setNamespaceAware(true);
      try {
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
      } catch (Exception ex) {
        // The feature is a hardening, not a requirement: a parser that does
        // not know it still reads the file.
      }
      Document document = factory.newDocumentBuilder().parse(stream);

      String targetFramework = property(document, "TargetFramework");
      if (targetFramework == null) {
        targetFramework = firstOf(property(document, "TargetFrameworks"));
      }
      String langVersion = property(document, "LangVersion");
      String nullableContext = property(document, "Nullable");
      List<String> defines = splitSymbols(property(document, "DefineConstants"));
      boolean unsafeAllowed = "true".equalsIgnoreCase(property(document, "AllowUnsafeBlocks"));
      List<String> packages = packageIds(document);
      return new Description(
          targetFramework, langVersion, nullableContext, defines, unsafeAllowed, packages);
    } catch (Exception ex) {
      // A project file that cannot be read says nothing. The discovery falls
      // back to the framework's own defaults, and the front end reports that
      // the project's own values are unknown.
      return Description.empty();
    }
  }

  /** One property's value, or null when it is absent or an MSBuild expression. */
  private static String property(Document document, String name) {
    NodeList nodes = document.getElementsByTagNameNS("*", name);
    for (int i = 0; i < nodes.getLength(); i++) {
      Node node = nodes.item(i);
      if (!(node instanceof Element element)) {
        continue;
      }
      String text = element.getTextContent();
      if (text == null) {
        continue;
      }
      String value = text.trim();
      if (value.isEmpty() || value.contains("$(")) {
        continue;
      }
      return value;
    }
    return null;
  }

  /** The packages the project references. */
  private static List<String> packageIds(Document document) {
    List<String> out = new ArrayList<>();
    NodeList nodes = document.getElementsByTagNameNS("*", "PackageReference");
    for (int i = 0; i < nodes.getLength(); i++) {
      Node node = nodes.item(i);
      if (!(node instanceof Element element)) {
        continue;
      }
      String include = element.getAttribute("Include");
      if (include == null || include.isBlank()) {
        continue;
      }
      out.add(include.trim());
    }
    return out;
  }

  /** The symbols a {@code DefineConstants} property spells. */
  private static List<String> splitSymbols(String value) {
    List<String> out = new ArrayList<>();
    if (value == null || value.isBlank()) {
      return out;
    }
    for (String part : value.split("[,;]")) {
      String symbol = part.trim();
      if (!symbol.isEmpty()) {
        out.add(symbol);
      }
    }
    return out;
  }

  /**
   * The assemblies of the packages the project references.
   *
   * <p>A package reference is a dependency the .NET shared framework does not carry, so its
   * assembly is added to the compilation. An assembly the framework DOES carry is skipped: two
   * assemblies with the same type names make the compiler report that the type "exists in both",
   * which is a file that does not compile.
   *
   * @param packageIds the packages the project references
   * @param framework the target framework
   * @return the assemblies
   */
  private static List<Path> packageAssembliesOf(List<String> packageIds, String framework) {
    List<Path> out = new ArrayList<>();
    if (packageIds.isEmpty()) {
      return out;
    }
    Path cache = nugetCache();
    if (cache == null) {
      return out;
    }
    Set<String> provided = frameworkAssemblyNames();
    for (String id : packageIds) {
      if (id == null || id.isBlank()) {
        continue;
      }
      Path directory = cache.resolve(id.toLowerCase(Locale.ROOT));
      if (!Files.isDirectory(directory)) {
        continue;
      }
      Path version = newestVersion(directory);
      if (version == null) {
        continue;
      }
      for (Path assembly : assembliesOf(version, framework)) {
        if (provided.contains(assembly.getFileName().toString())) {
          continue;
        }
        out.add(assembly);
      }
    }
    return out;
  }

  /** The assemblies a package version holds for the framework. */
  private static List<Path> assembliesOf(Path version, String framework) {
    List<Path> out = new ArrayList<>();
    for (String folder : List.of("ref", "lib")) {
      Path base = version.resolve(folder);
      if (!Files.isDirectory(base)) {
        continue;
      }
      Path chosen = bestFolder(base, framework);
      if (chosen == null) {
        continue;
      }
      try (var entries = Files.list(chosen)) {
        for (Path file : entries.toList()) {
          if (file.getFileName().toString().toLowerCase(Locale.ROOT).endsWith(".dll")) {
            out.add(file);
          }
        }
      } catch (IOException | RuntimeException ex) {
        // A folder that cannot be read contributes nothing.
      }
      if (!out.isEmpty()) {
        return out;
      }
    }
    return out;
  }

  /** The folder of a package that matches the framework best. */
  private static Path bestFolder(Path base, String framework) {
    int[] target = parseVersion(versionOf(framework == null ? "" : framework, "net"));
    Path best = null;
    int[] bestVersion = null;
    try (var entries = Files.list(base)) {
      for (Path candidate : entries.toList()) {
        if (!Files.isDirectory(candidate)) {
          continue;
        }
        String name = candidate.getFileName().toString().toLowerCase(Locale.ROOT);
        if (!name.startsWith("net")) {
          continue;
        }
        int[] version = parseVersion(versionOf(name, "net"));
        if (compare(version, target) > 0) {
          continue;
        }
        if (bestVersion == null || compare(version, bestVersion) > 0) {
          best = candidate;
          bestVersion = version;
        }
      }
    } catch (IOException | RuntimeException ex) {
      return null;
    }
    return best;
  }

  /** The newest version of a package in the cache. */
  private static Path newestVersion(Path directory) {
    Path best = null;
    int[] bestVersion = null;
    try (var entries = Files.list(directory)) {
      for (Path candidate : entries.toList()) {
        if (!Files.isDirectory(candidate)) {
          continue;
        }
        int[] version = parseVersion(candidate.getFileName().toString());
        if (bestVersion == null || compare(version, bestVersion) > 0) {
          best = candidate;
          bestVersion = version;
        }
      }
    } catch (IOException | RuntimeException ex) {
      return null;
    }
    return best;
  }

  /** The NuGet package cache, or null when there is none. */
  private static Path nugetCache() {
    String configured = System.getenv("NUGET_PACKAGES");
    if (configured != null && !configured.isBlank()) {
      Path path = Path.of(configured);
      return Files.isDirectory(path) ? path : null;
    }
    String home = System.getProperty("user.home");
    if (home == null || home.isBlank()) {
      return null;
    }
    Path path = Path.of(home, ".nuget", "packages");
    return Files.isDirectory(path) ? path : null;
  }

  /**
   * The assembly names the .NET shared framework already carries.
   *
   * <p>They are the ones a package reference must not add: the framework's own assembly and the
   * package's would hold the same type names, and the compiler would report the type as existing in
   * both.
   *
   * @return the names, or an empty set when the framework cannot be found
   */
  private static Set<String> frameworkAssemblyNames() {
    Set<String> out = new LinkedHashSet<>();
    Path root = dotnetRoot();
    if (root == null) {
      return out;
    }
    Path shared = root.resolve("shared").resolve("Microsoft.NETCore.App");
    if (!Files.isDirectory(shared)) {
      return out;
    }
    try (var versions = Files.list(shared)) {
      for (Path version : versions.toList()) {
        if (!Files.isDirectory(version)) {
          continue;
        }
        try (var files = Files.list(version)) {
          for (Path file : files.toList()) {
            String name = file.getFileName().toString();
            if (name.toLowerCase(Locale.ROOT).endsWith(".dll")) {
              out.add(name);
            }
          }
        } catch (IOException | RuntimeException ex) {
          // A version directory that cannot be read contributes nothing.
        }
      }
    } catch (IOException | RuntimeException ex) {
      return out;
    }
    return out;
  }

  /** The .NET SDK's root directory, or null when it cannot be found. */
  private static Path dotnetRoot() {
    String configured = System.getenv("DOTNET_ROOT");
    if (configured != null && !configured.isBlank()) {
      Path path = Path.of(configured);
      if (Files.isDirectory(path)) {
        return path;
      }
    }
    String searchPath = System.getenv("PATH");
    if (searchPath != null) {
      for (String entry : searchPath.split(java.io.File.pathSeparator)) {
        if (entry.isBlank()) {
          continue;
        }
        Path candidate = Path.of(entry, "dotnet");
        if (Files.isRegularFile(candidate)) {
          Path parent = candidate.getParent();
          if (parent != null) {
            return parent;
          }
        }
      }
    }
    for (String candidate :
        List.of(
            System.getenv("ProgramFiles") == null
                ? ""
                : System.getenv("ProgramFiles") + java.io.File.separator + "dotnet",
            "/usr/share/dotnet",
            "/usr/local/share/dotnet")) {
      if (candidate.isBlank()) {
        continue;
      }
      Path root = Path.of(candidate);
      if (Files.isDirectory(root)) {
        return root;
      }
    }
    return null;
  }

  /** Whether a file sits in one of the directories the SDK never compiles. */
  private static boolean isExcluded(Path root, Path file) {
    Path relative;
    try {
      relative = root.relativize(file);
    } catch (RuntimeException ex) {
      return false;
    }
    for (int i = 0; i < relative.getNameCount() - 1; i++) {
      if (EXCLUDED_DIRECTORIES.contains(relative.getName(i).toString())) {
        return true;
      }
    }
    return false;
  }

  /** The version part of a target framework moniker. */
  private static String versionOf(String tfm, String prefix) {
    if (tfm == null || !tfm.startsWith(prefix)) {
      return "";
    }
    String rest = tfm.substring(prefix.length());
    StringBuilder out = new StringBuilder();
    for (int i = 0; i < rest.length(); i++) {
      char c = rest.charAt(i);
      if (Character.isDigit(c) || c == '.') {
        out.append(c);
      } else {
        break;
      }
    }
    return out.toString();
  }

  /**
   * A version as three numbers.
   *
   * <p>{@code "8.0"} is {@code 8.0.0} and {@code "48"} is {@code 4.8.0}: the .NET Framework writes
   * its version as one number, and the SDK's symbols read it as three.
   */
  private static int[] parseVersion(String version) {
    int[] parts = new int[] {0, 0, 0};
    if (version == null || version.isBlank()) {
      return parts;
    }
    if (version.indexOf('.') >= 0) {
      String[] pieces = version.split("\\.");
      for (int i = 0; i < parts.length && i < pieces.length; i++) {
        parts[i] = number(pieces[i]);
      }
      return parts;
    }
    for (int i = 0; i < parts.length && i < version.length(); i++) {
      char c = version.charAt(i);
      if (!Character.isDigit(c)) {
        break;
      }
      parts[i] = c - '0';
    }
    return parts;
  }

  /** One number of a version, or zero. */
  private static int number(String text) {
    try {
      return Integer.parseInt(text.trim());
    } catch (NumberFormatException ex) {
      return 0;
    }
  }

  /** The order of two versions. */
  private static int compare(int[] left, int[] right) {
    for (int i = 0; i < Math.min(left.length, right.length); i++) {
      if (left[i] != right[i]) {
        return Integer.compare(left[i], right[i]);
      }
    }
    return 0;
  }

  /** The first item of a list, or null. */
  private static String firstOf(String value) {
    if (value == null || value.isBlank()) {
      return null;
    }
    for (String part : value.split("[,;]")) {
      String item = part.trim();
      if (!item.isEmpty()) {
        return item;
      }
    }
    return null;
  }

  /** A list without duplicates. */
  private static List<String> distinct(List<String> values) {
    Set<String> seen = new LinkedHashSet<>(values);
    return List.copyOf(seen);
  }
}
