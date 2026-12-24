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

import io.github.maijunsec.plumb.build.BuildAdapter;
import io.github.maijunsec.plumb.build.BuildProject;
import io.github.maijunsec.plumb.build.BuildSystemRegistry;
import java.nio.file.Path;
import java.util.List;
import org.apache.commons.cli.CommandLine;
import org.apache.commons.cli.DefaultParser;
import org.apache.commons.cli.HelpFormatter;
import org.apache.commons.cli.Option;
import org.apache.commons.cli.Options;
import org.apache.commons.cli.ParseException;

/** CLI entry point. Run with {@code --help} for options. */
public final class SastMain {

  /**
   * The width the help is printed at.
   *
   * <p>{@code HelpFormatter} defaults to 74 columns, and its wrapping algorithm degenerates when a
   * description is longer than the space left for it: the text is broken one character per line.
   * The longest option description here is several hundred characters, so the default width turned
   * the help into well over a thousand single-character lines. 100 columns is wide enough for the
   * option column and leaves a readable description column.
   */
  private static final int HELP_WIDTH = 100;

  private SastMain() {}

  /** Print the option list, with a layout that does not collapse. */
  private static void printHelp(Options opts) {
    HelpFormatter formatter = new HelpFormatter();
    formatter.setWidth(HELP_WIDTH);
    formatter.setLeftPadding(2);
    formatter.setDescPadding(1);
    formatter.printHelp("sast-scan", opts, true);
  }

  public static void main(String[] args) {
    // The three-stage pipeline has its own commands, and they are COMMANDS
    // rather than flags because each one is a whole job with its own inputs
    // and its own outputs: the capture stage runs on the build machine, the
    // build stage runs where the sources are, and the analysis stage can run
    // somewhere else entirely.
    //
    // The check is on the FIRST argument only, so the flat option set below is
    // untouched and every existing invocation behaves exactly as before.
    if (args.length > 0 && TacCommands.isCommand(args[0])) {
      System.exit(TacCommands.run(args[0], List.of(args).subList(1, args.length)));
      return;
    }

    Options opts = buildOptions();
    CommandLine cli;
    try {
      cli = new DefaultParser().parse(opts, args);
    } catch (ParseException e) {
      System.err.println("Argument error: " + e.getMessage());
      printHelp(opts);
      System.exit(2);
      return;
    }

    if (cli.hasOption("help")) {
      printHelp(opts);
      return;
    }
    if (cli.hasOption("version")) {
      System.out.println("plumb 0.1.0-SNAPSHOT");
      return;
    }

    ScanConfig cfg;
    try {
      if (cli.hasOption("config")) {
        cfg = ConfigLoader.load(Path.of(cli.getOptionValue("config")));
      } else {
        cfg = new ScanConfig();
      }
      if (cli.hasOption("input")) {
        for (String s : cli.getOptionValues("input")) {
          cfg.inputs.add(Path.of(s));
        }
      }
      // external type-resolution inputs.
      // These are consumed by JavaSourceParser's TypeSolver
      // only — never enter the TAC pipeline.
      if (cli.hasOption("source-root")) {
        for (String s : cli.getOptionValues("source-root")) {
          cfg.sourceRoots.add(Path.of(s));
        }
      }
      if (cli.hasOption("module-root")) {
        for (String s : cli.getOptionValues("module-root")) {
          cfg.moduleRoots.add(Path.of(s));
        }
      }
      if (cli.hasOption("classpath")) {
        for (String s : cli.getOptionValues("classpath")) {
          cfg.classpathJars.add(Path.of(s));
        }
      }
      if (cli.hasOption("output")) {
        cfg.outputPath = Path.of(cli.getOptionValue("output"));
      }
      if (cli.hasOption("output-dir")) {
        cfg.outputDir = Path.of(cli.getOptionValue("output-dir"));
      }
      if (cli.hasOption("format")) {
        cfg.outputFormat =
            ScanConfig.OutputFormat.valueOf(cli.getOptionValue("format").toUpperCase());
      }
      if (cli.hasOption("cache-mode")) {
        cfg.cacheMode =
            ScanConfig.CacheMode.valueOf(cli.getOptionValue("cache-mode").toUpperCase());
      }
      if (cli.hasOption("max-parallelism")) {
        cfg.maxParallelism = Integer.parseInt(cli.getOptionValue("max-parallelism"));
      }
      if (cli.hasOption("language")) {
        // A typo must not produce a scan that analyses nothing and reports nothing: the parse
        // throws on an unknown name, and the CLI turns that into a usage error.
        for (String s : cli.getOptionValues("language")) {
          cfg.languages.addAll(
              io.github.maijunsec.plumb.dfa.config.LanguageFilter.parse(s).languages());
        }
      }
      if (cli.hasOption("cg-strategy")) {
        cfg.cgStrategy = cli.getOptionValue("cg-strategy");
      }
      if (cli.hasOption("module")) {
        cfg.module = cli.getOptionValue("module");
      }
      if (cli.hasOption("ai-dedup")) {
        // Step 7 — flip the master switch. The
        // LlmConnection (baseUrl / apiKey / model /
        // timeout) is loaded from the YAML or env
        // vars; the CLI flag is just the
        // enable/disable switch.
        cfg.aiDedup = true;
      }
      if (cli.hasOption("rule")) {
        for (String s : cli.getOptionValues("rule")) {
          cfg.cliRuleFilter.add(s);
        }
      }
      if (cli.hasOption("rule-prompts-dir")) {
        cfg.cliRulePromptsDir = Path.of(cli.getOptionValue("rule-prompts-dir"));
      }
      if (cli.hasOption("ai-max-turns")) {
        cfg.aiMaxTurns = Integer.parseInt(cli.getOptionValue("ai-max-turns").trim());
      }
      if (cli.hasOption("ai-context-lines")) {
        cfg.aiContextLines = Integer.parseInt(cli.getOptionValue("ai-context-lines").trim());
      }
      // AST rules for the Kotlin DSL engine. The CLI value is ADDED to
      // whatever the YAML's `dsl.rules` block already listed, so a
      // project can keep its rules in the config and add one file on
      // the command line without losing the others.
      if (cli.hasOption("dsl-rules")) {
        for (String s : cli.getOptionValues("dsl-rules")) {
          cfg.dslRuleFiles.add(Path.of(s));
        }
      }
      if (cli.hasOption("dsl-strict")) {
        cfg.dslStrict = true;
      }
      if (cli.hasOption("list-rules")) {
        printRuleList();
        System.exit(0);
        return;
      }
      if (cli.hasOption("list-rule-cwes")) {
        printRuleCweMap();
        System.exit(0);
        return;
      }
      if (cli.hasOption("ai-dedup-stats")) {
        cfg.cliAiDedupStats = true;
      }
      // P2: build-system discovery. When --build-system is
      // given (or auto-detected via --project-root), the chosen
      // adapter's BuildProject feeds cfg.inputs / cfg.sourceRoots /
      // cfg.moduleRoots / cfg.classpathJars.
      if (cli.hasOption("project-root") || cli.hasOption("build-system")) {
        applyBuildSystem(cfg, cli);
      }
    } catch (Exception e) {
      System.err.println("Config error: " + e.getMessage());
      System.exit(2);
      return;
    }

    try {
      int rc = new ScanRunner(cfg).run();
      System.exit(rc);
    } catch (Exception e) {
      System.err.println("Scan failed: " + e.getMessage());
      e.printStackTrace();
      System.exit(3);
    }
  }

  private static Options buildOptions() {
    Options opts = new Options();
    opts.addOption(Option.builder("h").longOpt("help").desc("Show help").build());
    opts.addOption(Option.builder("v").longOpt("version").desc("Show version").build());
    opts.addOption(
        Option.builder("c")
            .longOpt("config")
            .hasArg()
            .argName("yaml")
            .desc("Load scan config from YAML")
            .build());
    opts.addOption(
        Option.builder("i")
            .longOpt("input")
            .hasArg()
            .argName("path")
            .desc("Input file or directory (may be repeated)")
            .build());
    // three new options that feed
    // JavaSourceParser's TypeSolver. None of them are
    // scanned for findings; the third-party jars in
    // --classpath in particular never enter the TAC
    // pipeline.
    opts.addOption(
        Option.builder()
            .longOpt("source-root")
            .hasArg()
            .argName("dir")
            .desc(
                "Project source root for cross-file symbol resolution "
                    + "(may be repeated). Treated as a flat JavaModule; "
                    + "not scanned for findings, only used by JavaParser's "
                    + "TypeSolver.")
            .build());
    opts.addOption(
        Option.builder()
            .longOpt("module-root")
            .hasArg()
            .argName("dir")
            .desc(
                "Module source root for cross-file symbol resolution "
                    + "(may be repeated). Same effect as --source-root; "
                    + "the two options differ only in UX semantics so a "
                    + "multi-module user can list modules separately.")
            .build());
    opts.addOption(
        Option.builder()
            .longOpt("classpath")
            .hasArg()
            .argName("jar|dir")
            .desc(
                "Third-party dependency jar or class-folder directory "
                    + "(may be repeated). Used by JavaParser's TypeSolver only; "
                    + "NEVER translated to TAC IR. Cardinal rule: third-party "
                    + "jars exist solely so the user source can resolve "
                    + "external type references.")
            .build());
    opts.addOption(
        Option.builder("o")
            .longOpt("output")
            .hasArg()
            .argName("path")
            .desc("Output file (defaults to stdout)")
            .build());
    opts.addOption(
        Option.builder("f")
            .longOpt("format")
            .hasArg()
            .argName("console|ndjson|sarif")
            .desc("Output format")
            .build());
    opts.addOption(
        Option.builder("D")
            .longOpt("output-dir")
            .hasArg()
            .argName("dir")
            .desc("Output directory for reports and on-disk caches (cache/, report/)")
            .build());
    opts.addOption(
        Option.builder()
            .longOpt("cache-mode")
            .hasArg()
            .argName("off|read|write|readwrite")
            .desc("How to use the on-disk IR cache: off (default), read, write, readwrite")
            .build());
    opts.addOption(
        Option.builder()
            .longOpt("max-parallelism")
            .hasArg()
            .argName("n")
            .desc("Upper bound on parallel parse/translate workers (default: nCPU-1, min 1)")
            .build());
    opts.addOption(
        Option.builder()
            .longOpt("language")
            .hasArg()
            // The argument NAME is deliberately short. The help formatter sizes the option
            // column by the longest option string, so spelling every language out here
            // squeezed the description column down to one or two characters and the
            // wrapping degenerated into one character per line. The list belongs in the
            // description, which wraps.
            .argName("langs")
            .desc(
                "Analyse only these languages (repeatable, or comma-separated): "
                    + io.github.maijunsec.plumb.dfa.config.LanguageFilter.knownLanguageNames()
                    + ". The rules, sink patterns and frontends of the other languages are not"
                    + " loaded at all, so a Java-only scan does not pay for the Kotlin or the"
                    + " Scala compiler.")
            .build());
    opts.addOption(
        Option.builder()
            .longOpt("cg-strategy")
            .hasArg()
            .argName("cha|rta|vta|1cfa|stub|global|cached:<name>:<path>")
            .desc(
                "Call-graph construction strategy for the unified engine (default: global). "
                    + "global=cross-TU signature lookup (default), "
                    + "vta=Variable Type Analysis (TU-local, most precise, slow), "
                    + "cha=Class Hierarchy (TU-local, fast/over-approx), "
                    + "rta=Rapid Type, 1cfa=1-CFA, stub=direct-only, "
                    + "cached:<name>:<path>=wrap with disk cache")
            .build());
    opts.addOption(
        Option.builder()
            .longOpt("module")
            .hasArg()
            .argName("id")
            .desc(
                "Analyse only this module of a multi-module project. The other modules are still"
                    + " read for symbol resolution, so the call graph keeps crossing the module"
                    + " boundary; only the findings are limited to this module.")
            .build());
    // Step 7 — AI options. (The --ai-scan and
    // --aggressiveness flags from earlier rounds are
    // gone: per-rule prompts live on the checker now,
    // and "scan" / "aggressiveness" folded into the
    // YAML's per-rule `checks.<rule>.enabled` switch.)
    opts.addOption(
        Option.builder()
            .longOpt("ai-dedup")
            .desc(
                "Send every finding whose rule has an AI "
                    + "prompt to the configured LLM "
                    + "(ai.baseUrl + ai.apiKey + ai.model in the YAML) and ask "
                    + "whether it is a true positive. The verdict lands in the "
                    + "NDJSON output as ai_verdict / ai_reason. Off by default; "
                    + "the LLM endpoint and key are configured in the YAML "
                    + "so the package can stay small (no Spring-AI / Spring Boot).")
            .build());
    opts.addOption(
        Option.builder()
            .longOpt("ai-max-turns")
            .hasArg()
            .argName("n")
            .desc(
                "How many tool-calling turns one finding may take in the AI "
                    + "false-positive pass (YAML: ai.maxTurns, default 5). A "
                    + "finding that hits the cap is recorded as "
                    + "UNKNOWN|max-turns-exceeded, which the pass cannot improve. "
                    + "Raise it when the model needs to follow a taint trace "
                    + "across several methods.")
            .build());
    opts.addOption(
        Option.builder()
            .longOpt("ai-context-lines")
            .hasArg()
            .argName("n")
            .desc(
                "How many source lines to send either side of a finding in the "
                    + "AI false-positive pass (YAML: ai.contextLines, default 3). "
                    + "This is the model's first look at the code; it can widen "
                    + "the view itself with read_source.")
            .build());
    // M-5 (audit 2026-10-08): the `--aggressiveness` flag
    // was a no-op (ConfigLoader ignored the YAML `aggressiveness:`
    // key; SastMain never read the CLI value). Removed
    // completely. Per-rule firing is controlled by
    // `checks.<rule>.<enabled>` in the YAML or `--rule <id>`.
    opts.addOption(
        Option.builder()
            .longOpt("rule")
            .hasArg()
            .argName("id")
            .desc(
                "Only run the rule with this id (may be repeated). "
                    + "Overrides the YAML's checks.* flags. Useful for "
                    + "triage: 'show me only the SQL injection findings'.")
            .build());
    opts.addOption(
        Option.builder()
            .longOpt("rule-prompts-dir")
            .hasArg()
            .argName("path")
            .desc(
                "Directory of <rule-id>.md files. Overrides the bundled "
                    + "classpath rule prompts. Use to add or customise the "
                    + "prompts the AI agent receives for specific rules.")
            .build());
    opts.addOption(
        Option.builder()
            .longOpt("list-rules")
            .desc("List every available rule id + name + CWE and exit.")
            .build());
    opts.addOption(
        Option.builder()
            .longOpt("list-rule-cwes")
            .desc(
                "Print the rule id -> CWE map, one rule per line, and exit. "
                    + "The map is read from the LIVE registries (the AST rule "
                    + "registry and the DFA taint rule registry), so it is the "
                    + "engine's own answer rather than a table maintained "
                    + "beside it. Format: <rule-id>\\t<CWE>\\t<CWE>... -- a rule "
                    + "with no CWE prints the id and nothing else. Used by the "
                    + "Juliet measurement to attribute each case to a CWE.")
            .build());
    opts.addOption(
        Option.builder()
            .longOpt("ai-dedup-stats")
            .desc(
                "After --ai-dedup completes, print a verdict "
                    + "distribution (TP / FP / UNKNOWN) and per-rule "
                    + "FP ratio to stderr. The NDJSON on stdout is "
                    + "unchanged. Useful to gauge AI dedup quality on "
                    + "a fresh codebase. No effect without "
                    + "--ai-dedup (or ai.dedup: true in YAML).")
            .build());
    // P2: build-system integration. --build-system
    // explicitly picks an adapter; --project-root sets the project
    // root the adapter will resolve. When only --project-root is
    // given, the registry auto-detects the adapter (Maven / Gradle
    // / Bazel / Ant).
    opts.addOption(
        Option.builder()
            .longOpt("build-system")
            .hasArg()
            .argName("maven-resolver|maven|gradle|bazel|ant")
            .desc(
                "Build-system adapter to use. Plumb ships Maven, "
                    + "Gradle, Bazel and Ant adapters, plus a "
                    + "maven-resolver adapter that computes the full "
                    + "transitive dependency tree through the Maven "
                    + "Resolver. Combined with "
                    + "--project-root, the chosen adapter discovers "
                    + "the project's source files, classpath jars, "
                    + "and modules, which feed plumb-main's "
                    + "--input / --source-root / --module-root / "
                    + "--classpath flags. When omitted, the registry "
                    + "auto-detects by probing the project root.")
            .build());
    opts.addOption(
        Option.builder()
            .longOpt("project-root")
            .hasArg()
            .argName("dir")
            .desc(
                "Project root passed to the build-system adapter. "
                    + "When --build-system is omitted, the registry "
                    + "auto-detects which adapter applies by probing "
                    + "for pom.xml / build.gradle / BUILD / build.xml. "
                    + "The adapter's output is added to the input set; "
                    + "any explicit --input flags are kept in addition.")
            .build());
    opts.addOption(
        Option.builder()
            .longOpt("capture-dir")
            .hasArg()
            .argName("dir")
            .desc(
                "Directory of javac captures (the plumb-build-capture "
                    + "agent's output) to cross-check against what the "
                    + "build declared. The two answer the same questions "
                    + "from two sides -- language level, encoding, "
                    + "classpath -- and a disagreement means one of them "
                    + "is wrong. The differences are reported on stderr; "
                    + "nothing is silently resolved. Needs "
                    + "--project-root.")
            .build());
    opts.addOption(
        Option.builder()
            .longOpt("dsl-rules")
            .hasArg()
            .argName("file")
            .desc(
                "AST rule file for the Kotlin DSL engine. The file is "
                    + "in either the XML format the java-sca-ast-dsl "
                    + "project uses, or in YAML. May be repeated to "
                    + "load several files. The rules are compiled once "
                    + "and evaluated against every matching JavaParser "
                    + "node. This is the AST side only -- data-flow and "
                    + "taint rules stay in plumb-dfa's YAML config.")
            .build());
    opts.addOption(
        Option.builder()
            .longOpt("dsl-strict")
            .desc(
                "Abort the scan when a DSL rule fails to compile. "
                    + "Off by default: a broken rule is skipped and "
                    + "logged, so it does not take the whole scan down. "
                    + "Turn it on in CI.")
            .build());
    return opts;
  }

  /**
   * P2: Resolve the build system and feed its {@link BuildProject} into the running {@link
   * ScanConfig}. The adapter's sourceRoots and moduleRoots are added to the corresponding {@code
   * cfg} lists; the classpathJars and source files are appended as well. The user retains full
   * control: explicit {@code --input} / {@code --classpath} flags are kept in addition to whatever
   * the adapter produces.
   */
  private static void applyBuildSystem(ScanConfig cfg, CommandLine cli) {
    Path projectRoot =
        cli.hasOption("project-root") ? Path.of(cli.getOptionValue("project-root")) : null;
    if (projectRoot == null) {
      System.err.println("--build-system requires --project-root");
      System.exit(2);
      return;
    }
    BuildSystemRegistry registry = BuildSystemRegistry.get();
    BuildAdapter adapter =
        cli.hasOption("build-system")
            ? registry.byName(cli.getOptionValue("build-system"))
            : registry.detect(projectRoot);
    if (adapter == null) {
      System.err.println(
          "No build-system adapter could handle "
              + projectRoot
              + " (try --build-system maven-resolver|maven|gradle|bazel|ant).");
      System.exit(2);
      return;
    }
    BuildProject bp = adapter.discover(projectRoot);
    System.err.println(
        "Build adapter '"
            + adapter.systemName()
            + "' discovered: "
            + bp.sourceFiles().size()
            + " sources, "
            + bp.classpathJars().size()
            + " classpath jars, "
            + bp.modules().size()
            + " modules.");
    cfg.inputs.addAll(bp.sourceFiles());
    cfg.sourceRoots.addAll(bp.sourceRoots());
    cfg.moduleRoots.addAll(bp.moduleRoots());
    cfg.classpathJars.addAll(bp.classpathJars());
    cfg.buildProject = bp;

    crossCheckCaptures(cfg, cli, adapter, projectRoot);
  }

  /**
   * Compares the captured compiles against what the build declared.
   *
   * <p><b>Why the differences are reported rather than resolved.</b> The two sides answer the same
   * questions from two directions, and they are used together: the analysis reads the pom, and the
   * capture says what the compiler really did. When they disagree, one of them is wrong, and the
   * analysis is wrong in a way nobody can see. There is no right answer to pick in general -- the
   * pom may be stale, and the capture may be from a different build -- so both values are reported
   * and the reader decides.
   *
   * <p>The cross-check needs the module descriptors, which only the Maven adapter produces. For
   * another build system there is nothing to compare against, and that is said rather than silently
   * skipped.
   */
  private static void crossCheckCaptures(
      ScanConfig cfg, CommandLine cli, BuildAdapter adapter, Path projectRoot) {
    if (!cli.hasOption("capture-dir")) {
      return;
    }
    Path captureDir = Path.of(cli.getOptionValue("capture-dir"));
    if (!(adapter instanceof io.github.maijunsec.plumb.build.maven.MavenResolverAdapter resolver)) {
      System.err.println(
          "--capture-dir needs the maven-resolver adapter: the cross-check compares the "
              + "captures against what a pom declares, and the '"
              + adapter.systemName()
              + "' adapter does not read one.");
      return;
    }
    List<io.github.maijunsec.plumb.build.CompileDiscrepancy> differences =
        resolver.crossCheck(projectRoot, captureDir);
    if (differences.isEmpty()) {
      System.err.println(
          "Cross-check: the captures in " + captureDir + " agree with what the build declared.");
      return;
    }
    System.err.println(
        "Cross-check: "
            + differences.size()
            + " difference(s) between the captures in "
            + captureDir
            + " and what the build declared:");
    for (io.github.maijunsec.plumb.build.CompileDiscrepancy difference : differences) {
      System.err.println("  " + difference.describe());
    }
  }

  /**
   * Print the list of known rule ids (sourced from the plumb-ai RulePromptRegistry's bundled list,
   * which covers the long tail of rules the engine ships). Used by the --list-rules CLI flag.
   */
  private static void printRuleList() {
    System.out.println("Available rules (rule id / CWE / class):");
    System.out.println();
    // Step 7 — rule prompts are now embedded in
    // each checker's getAiPrompt() method, not in a
    // central registry. --list-rules still shows the
    // rule names that have a built-in prompt (the
    // ones the engine knows about), but the actual
    // prompt lives with the checker.
    for (io.github.maijunsec.plumb.rules.RuleDef def :
        new io.github.maijunsec.plumb.rules.RuleRegistry().withBuiltinDefaults().all()) {
      System.out.println("  " + def.ruleId().name());
    }
    System.out.println();
    System.out.println("Run a specific rule with: --rule <id>");
  }

  /**
   * Print the rule id -> CWE map, read from the LIVE registries.
   *
   * <p>The map is built the way the scanner builds its own rule catalog: the legacy defaults, then
   * every AST checker's own {@code RuleDef}, then the DFA taint rules. Reading it from the engine
   * -- rather than from a table maintained beside the engine -- is the whole point. A table
   * maintained beside the engine drifts, and a Juliet measurement that attributes a case to a CWE
   * the engine does not emit is measuring a different tool than the one that ships.
   *
   * <p>Format: one rule per line, tab separated: {@code <rule-id>\t<CWE>\t<CWE>...}. A rule with no
   * CWE prints the id and nothing else -- it is still listed, because "this rule has no CWE" is
   * information the reader needs.
   *
   * <p>The output is sorted by rule id so that two runs produce the same bytes and a diff between
   * them means something changed.
   */
  private static void printRuleCweMap() {
    // The map comes from the SCAN RUNNER, because the runner is what
    // decides which checkers run. A map read from a registry alone
    // would name rules the runner never constructs -- and would miss
    // the rule ids the DFA checkers emit, which are not in that
    // registry under those names at all.
    //
    // The runner is built with the same configuration the scan would
    // use, so the map describes the rules a default scan emits.
    java.util.Map<String, java.util.List<String>> map =
        new ScanRunner(new ScanConfig()).liveRuleCweMap();

    for (java.util.Map.Entry<String, java.util.List<String>> entry : map.entrySet()) {
      StringBuilder line = new StringBuilder(entry.getKey());
      for (String cwe : entry.getValue()) {
        line.append('\t').append(cwe);
      }
      System.out.println(line);
    }
  }
}
