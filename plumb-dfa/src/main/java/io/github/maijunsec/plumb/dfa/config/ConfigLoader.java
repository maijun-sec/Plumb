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
package io.github.maijunsec.plumb.dfa.config;

import io.github.maijunsec.plumb.tac.ir.SourceLanguage;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;
import org.yaml.snakeyaml.Yaml;

/**
 * Loads all 5 YAML configuration files and produces an immutable {@link EngineConfig}.
 *
 * <p>Two loading modes:
 *
 * <ul>
 *   <li>{@link #loadFromClasspath()} -- uses the bundled defaults in {@code
 *       plumb-dfa/src/main/resources/}. This is the default mode for production scans.
 *   <li>{@link #loadFromDirectory(Path)} -- uses a user-provided directory of YAML files (one per
 *       category). User files override the defaults; missing files fall back to classpath defaults.
 * </ul>
 *
 * <p>Files loaded (in order; later wins):
 *
 * <ol>
 *   <li>{@code sink-families.yaml}
 *   <li>{@code fact-kinds.yaml}
 *   <li>{@code checkers.yaml}
 *   <li>{@code cwe-mappings.yaml}
 *   <li>{@code tuning.yaml}
 * </ol>
 *
 * <p>Adding a new YAML file: extend the {@code FILES} list and add a {@code parse*} method.
 */
public final class ConfigLoader {

  private static final org.slf4j.Logger LOG = org.slf4j.LoggerFactory.getLogger(ConfigLoader.class);

  private static final String[] FILES = {
    "sink-families.yaml",
    "fact-kinds.yaml",
    "checkers.yaml",
    "cwe-mappings.yaml",
    "tuning.yaml",
    "sanitizers.yaml",
  };

  /**
   * The name that means "every language" in a checker's {@code languages:} list.
   *
   * <p>A checker with no language-specific mechanism carries this, so a language added tomorrow
   * picks the checker up without the catalogue being edited.
   */
  static final String ALL_LANGUAGES = "all";

  private ConfigLoader() {}

  /**
   * Load defaults from classpath. Returns an {@code EngineConfig} populated from the bundled YAMLs.
   */
  public static EngineConfig loadFromClasspath() {
    return loadFromClasspath(Map.of());
  }

  /**
   * Load defaults from classpath with overrides. {@code overrides} maps a filename (e.g.
   * "sink-families.yaml") to a replacement path; the replacement is loaded instead of the classpath
   * default.
   */
  public static EngineConfig loadFromClasspath(Map<String, Path> overrides) {
    Map<String, Object> sinkYaml = loadYamlFromClasspath("sink-families.yaml", overrides);
    Map<String, Object> kindYaml = loadYamlFromClasspath("fact-kinds.yaml", overrides);
    Map<String, Object> chkYaml = loadYamlFromClasspath("checkers.yaml", overrides);
    Map<String, Object> cweYaml = loadYamlFromClasspath("cwe-mappings.yaml", overrides);
    Map<String, Object> tunYaml = loadYamlFromClasspath("tuning.yaml", overrides);
    Map<String, Object> rcvYaml = loadYamlFromClasspath("receiver-passthrough.yaml", overrides);
    Map<String, Object> argYaml = loadYamlFromClasspath("argument-passthrough.yaml", overrides);
    Map<String, Object> sanYaml = loadYamlFromClasspath("sanitizers.yaml", overrides);
    return build(sinkYaml, kindYaml, chkYaml, cweYaml, tunYaml, rcvYaml, argYaml, sanYaml);
  }

  /**
   * Load from a directory of YAML files. Each expected file is loaded by name; a missing file is
   * silently skipped (defaults are incomplete but no error).
   */
  public static EngineConfig loadFromDirectory(Path yamlDir) {
    Objects.requireNonNull(yamlDir, "yamlDir");
    Map<String, Object> sinkYaml = loadYamlFromFile(yamlDir.resolve("sink-families.yaml"));
    Map<String, Object> kindYaml = loadYamlFromFile(yamlDir.resolve("fact-kinds.yaml"));
    Map<String, Object> chkYaml = loadYamlFromFile(yamlDir.resolve("checkers.yaml"));
    Map<String, Object> cweYaml = loadYamlFromFile(yamlDir.resolve("cwe-mappings.yaml"));
    Map<String, Object> tunYaml = loadYamlFromFile(yamlDir.resolve("tuning.yaml"));
    Map<String, Object> rcvYaml = loadYamlFromFile(yamlDir.resolve("receiver-passthrough.yaml"));
    Map<String, Object> argYaml = loadYamlFromFile(yamlDir.resolve("argument-passthrough.yaml"));
    Map<String, Object> sanYaml = loadYamlFromFile(yamlDir.resolve("sanitizers.yaml"));
    return build(sinkYaml, kindYaml, chkYaml, cweYaml, tunYaml, rcvYaml, argYaml, sanYaml);
  }

  @SuppressWarnings("unchecked")
  private static EngineConfig build(
      Map<String, Object> sinkYaml,
      Map<String, Object> kindYaml,
      Map<String, Object> chkYaml,
      Map<String, Object> cweYaml,
      Map<String, Object> tunYaml,
      Map<String, Object> rcvYaml,
      Map<String, Object> argYaml,
      Map<String, Object> sanYaml) {
    SinkFamilyRegistry families = parseSinkFamilies(sinkYaml);
    FactKindRegistry kinds = parseFactKinds(kindYaml);
    CheckerRegistry checkers = parseCheckers(chkYaml);
    Map<String, String> cweMappings = parseCweMappings(cweYaml);
    TuningConfig tuning = parseTuning(tunYaml);
    ReceiverPassthrough receiverPassthrough = parseReceiverPassthrough(rcvYaml);
    ArgumentPassthrough argumentPassthrough = parseArgumentPassthrough(argYaml);
    SanitizerConfig sanitizers = parseSanitizers(sanYaml);
    return new EngineConfig(
        families,
        kinds,
        checkers,
        cweMappings,
        tuning,
        receiverPassthrough,
        io.github.maijunsec.plumb.dfa.semantics.LanguageSemanticsRegistry.withDefaults(),
        argumentPassthrough,
        sanitizers);
  }

  /**
   * Parse {@code sanitizers.yaml}: the sanitizers the project declares.
   *
   * <p>YAML shape:
   *
   * <pre>
   *   sanitizers:
   *     - id: html-escape
   *       match: '^com\.example\.Html\.escape/1$'
   *       enabled: true
   * </pre>
   *
   * <p>An entry without a {@code match} is skipped rather than guessed at: a sanitizer that matches
   * everything would silence every taint rule in the project.
   */
  @SuppressWarnings("unchecked")
  private static SanitizerConfig parseSanitizers(Map<String, Object> yaml) {
    if (yaml == null || yaml.isEmpty()) {
      return SanitizerConfig.empty();
    }
    Object raw = yaml.get("sanitizers");
    if (!(raw instanceof List)) {
      return SanitizerConfig.empty();
    }
    List<SanitizerConfig.Entry> out = new ArrayList<>();
    int index = 0;
    for (Object item : (List<Object>) raw) {
      index++;
      if (!(item instanceof Map)) {
        continue;
      }
      Map<String, Object> spec = (Map<String, Object>) item;
      Object matchText = spec.get("match");
      if (!(matchText instanceof String s) || s.isBlank()) {
        LOG.warn("sanitizers.yaml entry #{} has no 'match'; skipped", index);
        continue;
      }
      Pattern pattern;
      try {
        pattern = Pattern.compile(s);
      } catch (RuntimeException e) {
        LOG.warn("sanitizers.yaml entry #{} has an invalid 'match' regex; skipped", index);
        continue;
      }
      Object idText = spec.get("id");
      String id = idText instanceof String idStr ? idStr : ("sanitizer-" + index);
      boolean enabled = !Boolean.FALSE.equals(spec.get("enabled"));
      out.add(new SanitizerConfig.Entry(id, pattern, enabled));
    }
    return SanitizerConfig.of(out);
  }

  /**
   * parse {@code receiver-passthrough.yaml}. Returns a compiled-regex list whose entries gate the
   * receiver → dest passthrough fallback in {@code
   * TaintedCheckerBase.propagateTaintFromCalleeSummary}.
   *
   * <p>YAML shape mirrors {@code sink-families.yaml} (top-level {@code families} map; each entry
   * has {@code enabled} + {@code patterns} list). The loader iterates all enabled families and
   * compiles each pattern.
   */
  @SuppressWarnings("unchecked")
  private static ReceiverPassthrough parseReceiverPassthrough(Map<String, Object> yaml) {
    if (yaml == null || yaml.isEmpty()) return ReceiverPassthrough.empty();
    Object fams = yaml.get("families");
    if (!(fams instanceof Map)) return ReceiverPassthrough.empty();
    Map<String, Object> famsMap = (Map<String, Object>) fams;
    List<ReceiverPassthrough.Rule> out = new ArrayList<>();
    for (Map.Entry<String, Object> e : famsMap.entrySet()) {
      if (!(e.getValue() instanceof Map)) continue;
      Map<String, Object> spec = (Map<String, Object>) e.getValue();
      // enabled defaults to true; explicit
      // `enabled: false` skips the family.
      if (Boolean.FALSE.equals(spec.get("enabled"))) continue;
      // The languages this family's callees belong to. A family that declares
      // none applies to every language, which is the old behaviour.
      Set<SourceLanguage> languages =
          parseLanguages(spec.get("languages"), "receiver-passthrough family");
      Object rawPatterns = spec.get("patterns");
      if (rawPatterns instanceof List) {
        for (Object item : (List<Object>) rawPatterns) {
          if (item instanceof String s) {
            out.add(new ReceiverPassthrough.Rule(Pattern.compile(s), languages));
          }
        }
      }
      // The per-language buckets: the symbols only ONE language can mention.
      // They stay on the SAME family, so a defect class keeps one name
      // instead of growing a "-csharp" and a "-go" key.
      for (Map.Entry<SourceLanguage, List<Pattern>> bucket :
          parseReceiverBuckets(spec.get("by_language"), e.getKey(), languages).entrySet()) {
        for (Pattern pattern : bucket.getValue()) {
          out.add(new ReceiverPassthrough.Rule(pattern, Set.of(bucket.getKey())));
        }
      }
    }
    return new ReceiverPassthrough(out);
  }

  /**
   * The per-language buckets of a receiver-passthrough family.
   *
   * <p>The YAML shape is:
   *
   * <pre>
   *   families:
   *     collection-getters:
   *       enabled: true
   *       languages: [java, kotlin, scala, groovy, csharp]
   *       patterns:                     # every language of the family
   *         - '^((?:[\w.]+\.)*)Map\.get(/\d+)?'
   *       by_language:                  # only the language that can mention it
   *         csharp:
   *           - '^((?:[\w.]+\.)*)Dictionary\.get(/\d+)?'
   * </pre>
   *
   * <p>A bucket is a rule that names ONE language. The shared patterns are the ones that are
   * reachable from every language the family covers; a bucket holds the symbols that only that
   * language's code can mention.
   *
   * @param raw the raw YAML value
   * @param family the family's name, for the warnings
   * @param familyLanguages the languages the family covers
   * @return the patterns per language; empty when the family declares none
   */
  @SuppressWarnings("unchecked")
  private static Map<SourceLanguage, List<Pattern>> parseReceiverBuckets(
      Object raw, String family, Set<SourceLanguage> familyLanguages) {
    Map<SourceLanguage, List<Pattern>> out = new LinkedHashMap<>();
    if (!(raw instanceof Map)) return out;
    Map<String, Object> byLang = (Map<String, Object>) raw;
    for (Map.Entry<String, Object> e : byLang.entrySet()) {
      List<String> unknown = new ArrayList<>();
      List<SourceLanguage> langs = bucketLanguages(e.getKey(), unknown);
      if (!unknown.isEmpty()) {
        LOG.warn(
            "Unknown language '{}' in by_language of the receiver-passthrough family '{}';"
                + " ignored",
            String.join(", ", unknown),
            family);
        continue;
      }
      if (langs.isEmpty()) continue;
      if (!(e.getValue() instanceof List)) continue;
      List<Pattern> patterns = new ArrayList<>();
      for (Object item : (List<Object>) e.getValue()) {
        if (!(item instanceof String s)) continue;
        try {
          patterns.add(Pattern.compile(s));
        } catch (java.util.regex.PatternSyntaxException ignored) {
          // A pattern the engine cannot compile is a pattern it cannot use. The entry is
          // dropped rather than failing the load: one bad rule must not take the whole
          // configuration down.
        }
      }
      if (patterns.isEmpty()) continue;
      // One bucket may serve several languages, so each named language gets the patterns.
      for (SourceLanguage lang : langs) {
        if (!bucketApplies(lang, familyLanguages, family, "receiver-passthrough")) continue;
        out.put(lang, patterns);
      }
    }
    return out;
  }

  /**
   * The languages a {@code by_language} bucket names.
   *
   * <p><b>Why a bucket may name more than one language.</b> Two languages can reach the SAME
   * library symbols: TypeScript and JavaScript are read by one front end and produce the same
   * callee signatures, so the symbols their code can mention are one list, not two. Writing that
   * list twice invites the two copies to drift, and a catalogue whose halves disagree is a
   * catalogue whose behaviour depends on which language the file happened to be written in. So a
   * bucket key may name several languages, separated by commas:
   *
   * <pre>
   *   by_language:
   *     typescript,javascript:
   *       - pattern: '^(?:node:)?child_process\.exec(/\d+)?'
   *         arg_index: 0
   * </pre>
   *
   * <p>The names are the ones {@link SourceLanguage#parse(String)} accepts, so the aliases work too
   * ({@code ts,js}).
   *
   * @param key the bucket's key
   * @param unknownNames collects the names that are not languages
   * @return the languages the bucket names; empty when the key names none
   */
  private static List<SourceLanguage> bucketLanguages(String key, List<String> unknownNames) {
    List<SourceLanguage> out = new ArrayList<>();
    if (key == null) return out;
    for (String part : key.split(",")) {
      String name = part.trim();
      if (name.isEmpty()) continue;
      SourceLanguage lang = SourceLanguage.parse(name);
      if (lang == SourceLanguage.UNKNOWN) {
        unknownNames.add(name);
        continue;
      }
      if (!out.contains(lang)) out.add(lang);
    }
    return out;
  }

  /**
   * Whether a per-language bucket can apply at all.
   *
   * <p>The family's own {@code languages:} is the gate, the same way it is for a sink family: a
   * bucket for a language the family does not cover can never fire, because the family itself does
   * not apply there. A rule that looks configured and can never fire is worse than one that is
   * absent, so the loader says so.
   *
   * @param bucket the bucket's language
   * @param familyLanguages the languages the family covers; empty means every language
   * @param family the family's name, for the warning
   * @param table which table the family is in, for the warning
   * @return true when the bucket can apply
   */
  private static boolean bucketApplies(
      SourceLanguage bucket, Set<SourceLanguage> familyLanguages, String family, String table) {
    if (familyLanguages.isEmpty()) return true;
    if (familyLanguages.contains(bucket)) return true;
    LOG.warn(
        "The by_language bucket '{}' of the {} family '{}' is not among the family's languages;"
            + " its patterns can never apply",
        bucket,
        table,
        family);
    return false;
  }

  /**
   * parse {@code argument-passthrough.yaml}. Returns the rules that say an ARGUMENT's taint reaches
   * the callee's RESULT.
   *
   * <p>YAML shape mirrors {@code receiver-passthrough.yaml} (top-level {@code families} map; each
   * entry has {@code enabled} + {@code patterns} list), except that each pattern is a MAP carrying
   * the pattern text and the argument position it names.
   */
  @SuppressWarnings("unchecked")
  private static ArgumentPassthrough parseArgumentPassthrough(Map<String, Object> yaml) {
    if (yaml == null || yaml.isEmpty()) return ArgumentPassthrough.empty();
    Object fams = yaml.get("families");
    if (!(fams instanceof Map)) return ArgumentPassthrough.empty();
    Map<String, Object> famsMap = (Map<String, Object>) fams;
    List<ArgumentPassthrough.Rule> out = new ArrayList<>();
    for (Map.Entry<String, Object> e : famsMap.entrySet()) {
      if (!(e.getValue() instanceof Map)) continue;
      Map<String, Object> spec = (Map<String, Object>) e.getValue();
      // enabled defaults to true; explicit
      // `enabled: false` skips the family.
      if (Boolean.FALSE.equals(spec.get("enabled"))) continue;
      // The languages this family's callees belong to. A family that declares
      // none applies to every language, which is the old behaviour.
      Set<SourceLanguage> languages =
          parseLanguages(spec.get("languages"), "argument-passthrough family");
      Object rawPatterns = spec.get("patterns");
      if (rawPatterns instanceof List) {
        for (Object item : (List<Object>) rawPatterns) {
          if (!(item instanceof Map)) continue;
          Map<String, Object> entry = (Map<String, Object>) item;
          Object rawPattern = entry.get("pattern");
          if (!(rawPattern instanceof String)) continue;
          List<Integer> indexes = parsePassthroughArgIndexes(entry.get("arg_index"));
          if (indexes.isEmpty()) continue;
          try {
            out.add(
                new ArgumentPassthrough.Rule(
                    Pattern.compile((String) rawPattern), indexes, languages));
          } catch (java.util.regex.PatternSyntaxException ignored) {
            // A pattern the engine cannot compile is a pattern it cannot use. The entry is
            // dropped rather than failing the load: one bad rule must not take the whole
            // configuration down.
          }
        }
      }
      // The per-language buckets: the symbols only ONE language can mention.
      out.addAll(parseArgumentBuckets(spec.get("by_language"), e.getKey(), languages));
    }
    return new ArgumentPassthrough(out);
  }

  /**
   * The per-language buckets of an argument-passthrough family.
   *
   * <p>The shape is the receiver table's, except that each pattern is a MAP carrying the pattern
   * text and the argument position it names:
   *
   * <pre>
   *   families:
   *     path-argument-passthrough:
   *       enabled: true
   *       languages: [java, kotlin, scala, groovy, go]
   *       patterns:
   *         - pattern: '^java\.nio\.file\.Path\.resolve(/\d+)?'
   *           arg_index: 0
   *       by_language:
   *         go:
   *           - pattern: '^path\.filepath\.Join(/\d+)?'
   *             arg_index: 0
   * </pre>
   *
   * @param raw the raw YAML value
   * @param family the family's name, for the warnings
   * @param familyLanguages the languages the family covers
   * @return the rules the buckets hold; empty when the family declares none
   */
  @SuppressWarnings("unchecked")
  private static List<ArgumentPassthrough.Rule> parseArgumentBuckets(
      Object raw, String family, Set<SourceLanguage> familyLanguages) {
    List<ArgumentPassthrough.Rule> out = new ArrayList<>();
    if (!(raw instanceof Map)) return out;
    Map<String, Object> byLang = (Map<String, Object>) raw;
    for (Map.Entry<String, Object> e : byLang.entrySet()) {
      List<String> unknown = new ArrayList<>();
      List<SourceLanguage> langs = bucketLanguages(e.getKey(), unknown);
      if (!unknown.isEmpty()) {
        LOG.warn(
            "Unknown language '{}' in by_language of the argument-passthrough family '{}';"
                + " ignored",
            String.join(", ", unknown),
            family);
        continue;
      }
      if (langs.isEmpty()) continue;
      if (!(e.getValue() instanceof List)) continue;
      for (Object item : (List<Object>) e.getValue()) {
        if (!(item instanceof Map)) continue;
        Map<String, Object> entry = (Map<String, Object>) item;
        Object rawPattern = entry.get("pattern");
        if (!(rawPattern instanceof String)) continue;
        List<Integer> indexes = parsePassthroughArgIndexes(entry.get("arg_index"));
        if (indexes.isEmpty()) continue;
        try {
          Pattern compiled = Pattern.compile((String) rawPattern);
          // One bucket may serve several languages, so each named language gets the rule.
          for (SourceLanguage lang : langs) {
            if (!bucketApplies(lang, familyLanguages, family, "argument-passthrough")) continue;
            out.add(new ArgumentPassthrough.Rule(compiled, indexes, Set.of(lang)));
          }
        } catch (java.util.regex.PatternSyntaxException ignored) {
          // A pattern the engine cannot compile is a pattern it cannot use. The entry is
          // dropped rather than failing the load: one bad rule must not take the whole
          // configuration down.
        }
      }
    }
    return out;
  }

  /**
   * The argument positions a rule names.
   *
   * <p>Three shapes are accepted: a single number, a list of numbers, and the word {@code any} for
   * a rule that does not name one position.
   */
  @SuppressWarnings("unchecked")
  private static List<Integer> parsePassthroughArgIndexes(Object raw) {
    List<Integer> out = new ArrayList<>();
    if (raw == null) return out;
    if (raw instanceof Number n) {
      out.add(n.intValue());
      return out;
    }
    if (raw instanceof String s) {
      if ("any".equalsIgnoreCase(s.trim())) {
        out.add(ArgumentPassthrough.ANY_ARGUMENT);
      }
      return out;
    }
    if (raw instanceof List<?> list) {
      for (Object item : list) {
        if (item instanceof Number n) {
          out.add(n.intValue());
        } else if (item instanceof String s && "any".equalsIgnoreCase(s.trim())) {
          out.add(ArgumentPassthrough.ANY_ARGUMENT);
        }
      }
    }
    return out;
  }

  // ===== YAML loaders =====

  @SuppressWarnings("unchecked")
  private static Map<String, Object> loadYamlFromClasspath(
      String filename, Map<String, Path> overrides) {
    Path override = overrides.get(filename);
    if (override != null) return loadYamlFromFile(override);
    // Try with leading slash and without (the
    // classpath resource conventions differ
    // between SnakeYAML and java.io).
    try (InputStream in = ConfigLoader.class.getResourceAsStream("/" + filename)) {
      if (in == null) {
        throw new IllegalStateException("Bundled YAML not found on classpath: " + filename);
      }
      Yaml yaml = new Yaml();
      Object loaded = yaml.load(in);
      if (loaded == null) return Map.of();
      return (Map<String, Object>) loaded;
    } catch (IOException e) {
      throw new RuntimeException("Failed to load " + filename, e);
    }
  }

  @SuppressWarnings("unchecked")
  private static Map<String, Object> loadYamlFromFile(Path file) {
    if (!Files.exists(file)) return Map.of();
    try (InputStream in = Files.newInputStream(file)) {
      Yaml yaml = new Yaml();
      Object loaded = yaml.load(in);
      if (loaded == null) return Map.of();
      return (Map<String, Object>) loaded;
    } catch (IOException e) {
      throw new RuntimeException("Failed to load " + file, e);
    }
  }

  // ===== Parsers =====

  /**
   * Parse a sink-family YAML mapping. Exposed for tests.
   *
   * <p>The production path is {@link #loadFromClasspath()}. This accessor exists so a test can feed
   * the parser a mapping it could not write to disk -- which is how the "an unknown language name
   * is rejected" behaviour is pinned: the rejection happens in the parser, and the only way to
   * observe it is to call the parser.
   *
   * @param yaml the parsed YAML mapping
   * @return the parsed families
   */
  public static SinkFamilyRegistry parseSinkFamiliesForTest(Map<String, Object> yaml) {
    return parseSinkFamilies(yaml);
  }

  @SuppressWarnings("unchecked")
  private static SinkFamilyRegistry parseSinkFamilies(Map<String, Object> yaml) {
    Object fams = yaml.get("families");
    if (!(fams instanceof Map)) return SinkFamilyRegistry.empty();
    Map<String, Object> famsMap = (Map<String, Object>) fams;
    Map<String, SinkFamily> out = new LinkedHashMap<>();
    for (Map.Entry<String, Object> e : famsMap.entrySet()) {
      String name = e.getKey();
      if (!(e.getValue() instanceof Map)) continue;
      Map<String, Object> spec = (Map<String, Object>) e.getValue();
      String cwe = asString(spec.get("cwe"));
      String sev = asString(spec.get("severity"));
      boolean enabled = !asBoolean(spec.get("enabled")) || Boolean.TRUE.equals(spec.get("enabled"));
      // The default of `enabled` is true if
      // missing; set false only if explicitly
      // present and false.
      enabled = !Boolean.FALSE.equals(spec.get("enabled"));
      // optional family-wide default
      // arg index (used when no per-pattern
      // arg_index is set).
      int defaultArgIdx = asInt(spec.get("default_arg_index"), 0);
      // each pattern may be a bare
      // string or {pattern: "...", arg_index: N}.
      List<SinkFamily.SinkPattern> parsedPatterns = parsePatterns(spec.get("patterns"));
      // Optional language restriction. Absent = every language, which is the common case: a
      // shared sink family (java.sql.Statement#execute) is reachable from every language.
      // Present = this family only applies to the listed languages.
      Set<SourceLanguage> languages = parseLanguages(spec.get("languages"));
      // The per-language pattern table: the symbols only one language can mention, kept on the
      // SAME family so the defect class stays one name with one CWE.
      LanguageRuleSet languageRules =
          parseLanguageRules(spec.get("by_language"), parsedPatterns, languages, name);
      // The source VARIABLES: the sources a language has that are not calls.
      java.util.Map<SourceLanguage, java.util.List<String>> sourceVariables =
          parseSourceVariables(spec.get("source_variables"), name, languages);
      // The type the sink's argument must have for this vulnerability to apply. Absent = the
      // family says nothing about the type, and every value is reported as before. An unknown
      // word means the same thing: the type gate stays off, and the catalogue gate fails the
      // build over the word.
      String expectsType = asString(spec.get("expects_type"));
      out.put(
          name,
          new SinkFamily(
              name,
              cwe,
              sev,
              enabled,
              defaultArgIdx,
              parsedPatterns,
              languages,
              languageRules,
              sourceVariables,
              expectsType));
    }
    return new SinkFamilyRegistry(out);
  }

  /**
   * Parse the {@code source_variables} block of a family: the variables that carry untrusted data
   * in a language where a source is not a call.
   *
   * <p>The block is a map from a language to the names it declares:
   *
   * <pre>
   *   source_variables:
   *     php:
   *       - '_GET'
   *       - '_POST'
   * </pre>
   *
   * <p>A key may name several languages, separated by commas, exactly like a {@code by_language}
   * bucket: TypeScript and JavaScript are read by one front end, so the variables their code can
   * mention are one list.
   *
   * <p>The language a declaration names must be one the FAMILY covers, exactly as it is for a
   * per-language bucket: a family that does not list a language does not apply to it, so a
   * declaration for that language could never fire. A family with no language restriction covers
   * every language, which is the common case.
   *
   * @param raw the raw YAML value
   * @param family the family's name, for the warning
   * @param familyLanguages the languages the family covers; empty means every language
   * @return the variable names, by language
   */
  @SuppressWarnings("unchecked")
  private static java.util.Map<SourceLanguage, java.util.List<String>> parseSourceVariables(
      Object raw, String family, Set<SourceLanguage> familyLanguages) {
    if (!(raw instanceof Map)) return java.util.Map.of();
    java.util.Map<SourceLanguage, java.util.List<String>> out = new java.util.LinkedHashMap<>();
    for (Map.Entry<?, ?> entry : ((Map<?, ?>) raw).entrySet()) {
      String key = String.valueOf(entry.getKey()).trim();
      java.util.List<String> names = asNameList(entry.getValue());
      if (names.isEmpty()) continue;
      java.util.List<String> unknown = new java.util.ArrayList<>();
      for (SourceLanguage lang : bucketLanguages(key, unknown)) {
        if (!familyLanguages.isEmpty() && !familyLanguages.contains(lang)) {
          LOG.warn(
              "The source variable '{}' of the sink family '{}' is not among the family's"
                  + " languages; it can never apply",
              lang,
              family);
          continue;
        }
        out.computeIfAbsent(lang, k -> new java.util.ArrayList<>()).addAll(names);
      }
      if (!unknown.isEmpty()) {
        LOG.warn(
            "Unknown language '{}' in source_variables of the sink family '{}'; ignored",
            String.join(", ", unknown),
            family);
      }
    }
    // The same name may be declared by two families; the engine seeds it once.
    java.util.Map<SourceLanguage, java.util.List<String>> deduped = new java.util.LinkedHashMap<>();
    for (java.util.Map.Entry<SourceLanguage, java.util.List<String>> entry : out.entrySet()) {
      deduped.put(
          entry.getKey(), java.util.List.copyOf(new java.util.LinkedHashSet<>(entry.getValue())));
    }
    return deduped;
  }

  /**
   * Read a YAML list of strings, trimmed, with the empty ones dropped.
   *
   * <p>A variable name that is blank names nothing, and a name with a space in it names nothing the
   * engine could ever match either, so both are dropped rather than seeded.
   *
   * @param raw the raw YAML value
   * @return the strings; empty when the value is not a list
   */
  @SuppressWarnings("unchecked")
  private static java.util.List<String> asNameList(Object raw) {
    if (!(raw instanceof List)) return java.util.List.of();
    java.util.List<String> out = new java.util.ArrayList<>();
    for (Object item : (List<Object>) raw) {
      if (!(item instanceof String s)) continue;
      String value = s.trim();
      if (!value.isEmpty()) out.add(value);
    }
    return out;
  }

  /**
   * Parse a {@code languages} list into a set of {@link SourceLanguage}.
   *
   * <p>Accepts the enum names in any case ({@code java}, {@code KOTLIN}, {@code Scala}). An
   * unrecognised name is skipped with a warning rather than aborting the load: a typo in one family
   * must not take the whole rule set down.
   *
   * <p>An absent or empty list yields an empty set, which means "every language".
   */
  @SuppressWarnings("unchecked")
  private static Set<SourceLanguage> parseLanguages(Object raw) {
    return parseLanguages(raw, "sink family language restriction");
  }

  /**
   * Parse a {@code languages} list into a set of {@link SourceLanguage}.
   *
   * @param raw the raw YAML value
   * @param where what the list was read from, for the warning
   * @return the languages; empty means "every language"
   */
  @SuppressWarnings("unchecked")
  private static Set<SourceLanguage> parseLanguages(Object raw, String where) {
    if (!(raw instanceof List)) return Set.of();
    Set<SourceLanguage> out = new LinkedHashSet<>();
    for (Object item : (List<Object>) raw) {
      if (!(item instanceof String s)) continue;
      String key = s.trim();
      SourceLanguage lang = SourceLanguage.parse(key);
      if (lang == SourceLanguage.UNKNOWN) {
        LOG.warn("Unknown language '{}' in {}; ignored", key, where);
        continue;
      }
      out.add(lang);
    }
    return out;
  }

  /**
   * Parse the languages a checker declares.
   *
   * <p>Unlike a sink family's restriction, a checker's declaration is kept as the NAMES the YAML
   * wrote, because {@link CheckerConfig#languages()} is a name set that the filter matches against.
   *
   * <p><b>The {@code all} keyword.</b> A checker with no language-specific mechanism declares
   * {@code languages: [all]}, and that means EVERY language -- including one added after this
   * catalogue was written. Spelling the languages out one by one would make a new language load
   * ZERO checkers the day it is added, which is the silent disappearance this whole change exists
   * to remove. The languages a checker is <em>not</em> for are named explicitly.
   *
   * <p><b>Why an unknown name is dropped rather than kept.</b> A name that is not a language Plumb
   * knows matches nothing, so a checker that declared only {@code [jav]} would be dropped from
   * EVERY run -- including a Java run -- and the rule would simply stop firing. That is a silent
   * disappearance, so the name is reported instead.
   *
   * @param checker the checker's name, for the message
   * @param raw the YAML value
   * @return the language names, lower-cased; empty means "every language"
   */
  private static Set<String> parseCheckerLanguages(String checker, Object raw) {
    Set<String> out = new LinkedHashSet<>();
    for (String name : asStringList(raw)) {
      String key = name.trim().toLowerCase(java.util.Locale.ROOT);
      if (key.isEmpty()) continue;
      if ("all".equals(key) || "*".equals(key)) {
        // Every language, now and later. The set is cleared so an explicit name
        // cannot contradict the wildcard.
        out.clear();
        out.add(ALL_LANGUAGES);
        continue;
      }
      if (ALL_LANGUAGES.equals(key)) {
        out.clear();
        out.add(ALL_LANGUAGES);
        continue;
      }
      if (SourceLanguage.parse(key) == SourceLanguage.UNKNOWN) {
        LOG.warn(
            "Unknown language '{}' in the language restriction of checker '{}'; ignored",
            name,
            checker);
        continue;
      }
      out.add(key);
    }
    return out;
  }

  /**
   * parse a patterns list whose entries are either bare strings or maps with {@code pattern} and
   * optional {@code arg_index}.
   *
   * <p>{@code arg_index} may be a SCALAR ({@code arg_index: 0}) or a LIST ({@code arg_index: [0,
   * 1]}). The list form names SEVERAL argument positions that can carry the taint for this pattern
   * -- see {@link SinkFamily.SinkPattern} for why a symbol can have more than one.
   *
   * <p>{@code breakout} names the CONTEXT the sink receives the tainted value in, so that a
   * character bound can be read for this entry. It is optional: an entry without one keeps its
   * finding, because the engine has no proof to offer there.
   */
  @SuppressWarnings("unchecked")
  private static List<SinkFamily.SinkPattern> parsePatterns(Object raw) {
    if (!(raw instanceof List)) return List.of();
    List<Object> list = (List<Object>) raw;
    List<SinkFamily.SinkPattern> out = new ArrayList<>(list.size());
    for (Object item : list) {
      if (item instanceof String s) {
        out.add(new SinkFamily.SinkPattern(s, -1));
      } else if (item instanceof Map) {
        Map<String, Object> m = (Map<String, Object>) item;
        String p = asString(m.get("pattern"));
        if (p == null) continue;
        int[] indexes = parseArgIndexes(m.get("arg_index"));
        int primary = indexes.length > 0 ? indexes[0] : -1;
        String breakoutName = asString(m.get("breakout"));
        BreakoutContext breakout =
            breakoutName == null ? null : BreakoutContext.fromCatalogueName(breakoutName);
        int templateIndex = parseTemplateArgIndex(m.get("template_arg_index"));
        out.add(new SinkFamily.SinkPattern(p, primary, indexes, breakout, templateIndex));
      }
    }
    return out;
  }

  /**
   * Parse a {@code template_arg_index} value.
   *
   * <p>The index names the user argument that holds the TEMPLATE a sink renders. An absent or
   * unparseable value yields {@code -1}, which means "this sink renders no template" -- the engine
   * then asks nothing about escaping.
   *
   * @param raw the raw value from the catalogue
   * @return the index, or {@code -1}
   */
  private static int parseTemplateArgIndex(Object raw) {
    if (raw == null) return -1;
    if (raw instanceof Number n) return n.intValue();
    String text = asString(raw);
    if (text == null) return -1;
    try {
      return Integer.parseInt(text.trim());
    } catch (NumberFormatException ignored) {
      return -1;
    }
  }

  /**
   * Parse an {@code arg_index} value into the list of candidate positions.
   *
   * <p>Accepts a scalar (the common case) and a list. An absent or unparseable value yields an
   * empty array, which means "unset" -- the pattern then falls back to the family default.
   */
  private static int[] parseArgIndexes(Object raw) {
    if (raw == null) return new int[0];
    if (raw instanceof Number n) return new int[] {n.intValue()};
    if (raw instanceof String s) {
      try {
        return new int[] {Integer.parseInt(s.trim())};
      } catch (NumberFormatException e) {
        return new int[0];
      }
    }
    if (raw instanceof List<?> list) {
      java.util.ArrayList<Integer> out = new java.util.ArrayList<>();
      for (Object item : list) {
        if (item instanceof Number n) {
          if (!out.contains(n.intValue())) out.add(n.intValue());
        } else if (item instanceof String s) {
          try {
            int v = Integer.parseInt(s.trim());
            if (!out.contains(v)) out.add(v);
          } catch (NumberFormatException e) {
            // skip an unparseable entry rather than failing the whole catalog
          }
        }
      }
      int[] arr = new int[out.size()];
      for (int i = 0; i < out.size(); i++) arr[i] = out.get(i);
      return arr;
    }
    return new int[0];
  }

  /**
   * Parses the per-language pattern table of a sink family.
   *
   * <p>The YAML shape is:
   *
   * <pre>
   *   families:
   *     regex.sinks:
   *       cwe: CWE-1333
   *       patterns:                     # shared: reachable from every language
   *         - '^java\.util\.regex\.Pattern\.compile(/\d+)?'
   *       by_language:                  # per language: only that language can mention it
   *         kotlin:
   *           - pattern: '^kotlin\.text\.Regex\.&lt;init&gt;'
   *             arg_index: 0
   *         scala:
   *           - '^scala\.util\.matching\.Regex\.&lt;init&gt;'
   * </pre>
   *
   * <p>See {@link LanguageRuleSet} for why the per-language symbols belong to the SAME family
   * rather than to separate families.
   *
   * @param raw the raw YAML value
   * @param familyLanguages the languages the family covers; empty means every language
   * @param family the family's name, for the warning
   * @return the per-language pattern table; empty when the family declares none
   */
  private static LanguageRuleSet parseLanguageRules(
      Object raw,
      List<SinkFamily.SinkPattern> shared,
      Set<SourceLanguage> familyLanguages,
      String family) {
    if (!(raw instanceof Map)) {
      return new LanguageRuleSet(shared, java.util.Map.of());
    }
    Map<String, Object> byLang = (Map<String, Object>) raw;
    Map<io.github.maijunsec.plumb.tac.ir.SourceLanguage, List<SinkFamily.SinkPattern>> out =
        new LinkedHashMap<>();
    for (Map.Entry<String, Object> e : byLang.entrySet()) {
      List<String> unknown = new ArrayList<>();
      List<SourceLanguage> langs = bucketLanguages(e.getKey(), unknown);
      if (!unknown.isEmpty()) {
        // An unknown language name is a TYPO, not a language to ignore. Dropping it silently
        // would make the rule look like it was configured, while never being able to fire.
        throw new IllegalArgumentException(
            "unknown language '"
                + String.join(", ", unknown)
                + "' in by_language of a sink family");
      }
      List<SinkFamily.SinkPattern> pats = parsePatterns(e.getValue());
      if (pats.isEmpty()) continue;
      // One bucket may serve several languages, so each named language gets the patterns.
      for (SourceLanguage lang : langs) {
        if (!bucketApplies(lang, familyLanguages, family, "sink family")) continue;
        out.put(lang, pats);
      }
    }
    return new LanguageRuleSet(shared, out);
  }

  @SuppressWarnings("unchecked")
  private static FactKindRegistry parseFactKinds(Map<String, Object> yaml) {
    // start with the 12 built-in kinds
    // (UNTRUSTED_SOURCE, MAY_BE_NULL, etc.) so
    // checker implementations that target the
    // common dataflow categories have a stable
    // registration table to look up by name.
    // The YAML may then override or add to
    // these.
    FactKindRegistry builtins =
        io.github.maijunsec.plumb.dfa.fact.BuiltinFactKinds.registryWithBuiltins();
    Map<String, FactKind> out = new LinkedHashMap<>();
    for (FactKind k : builtins.all()) {
      out.put(k.name(), k);
    }
    Object kinds = yaml.get("fact_kinds");
    if (!(kinds instanceof Map)) return new FactKindRegistry(out);
    Map<String, Object> kindsMap = (Map<String, Object>) kinds;
    for (Map.Entry<String, Object> e : kindsMap.entrySet()) {
      String name = e.getKey();
      if (!(e.getValue() instanceof Map)) continue;
      Map<String, Object> spec = (Map<String, Object>) e.getValue();
      String desc = asString(spec.get("description"));
      String owner = asString(spec.get("owner"));
      List<String> traitStrs = asStringList(spec.get("traits"));
      java.util.Set<FactKind.Trait> traits = new java.util.LinkedHashSet<>();
      for (String t : traitStrs) {
        try {
          traits.add(FactKind.Trait.valueOf(t));
        } catch (IllegalArgumentException ex) {
          // Skip unknown trait names so a
          // future trait addition in a
          // newer YAML doesn't break an
          // older engine.
        }
      }
      out.put(name, new FactKind(name, desc, owner, traits));
    }
    return new FactKindRegistry(out);
  }

  @SuppressWarnings("unchecked")
  private static CheckerRegistry parseCheckers(Map<String, Object> yaml) {
    Object chks = yaml.get("checkers");
    if (!(chks instanceof Map)) return CheckerRegistry.empty();
    Map<String, Object> chksMap = (Map<String, Object>) chks;
    Map<String, CheckerConfig> out = new LinkedHashMap<>();
    for (Map.Entry<String, Object> e : chksMap.entrySet()) {
      String name = e.getKey();
      if (!(e.getValue() instanceof Map)) continue;
      Map<String, Object> spec = (Map<String, Object>) e.getValue();
      boolean enabled = !Boolean.FALSE.equals(spec.get("enabled"));
      String sev = asString(spec.get("severity"));
      String cwe = asString(spec.get("cwe"));
      int ctxDepth = asInt(spec.get("context_depth"), 1);
      String path = asString(spec.get("path_sensitivity"));
      if (path == null) path = "full";
      String taintDom = asString(spec.get("taint_domain"));
      String cls = asString(spec.get("class"));
      String desc = asString(spec.get("description"));
      // Aggressiveness knob (low/medium/high).
      // Default "medium" if absent (the engine's
      // baseline). The engine level default can be
      // overridden per-checker here.
      String aggressiveness = asString(spec.get("aggressiveness"));
      if (aggressiveness == null) aggressiveness = "medium";
      // The languages this checker applies to. Absent means "every language",
      // which is the conservative default: a checker with no language-specific
      // mechanism should not be excluded from a run that named one language.
      java.util.Set<String> languages = parseCheckerLanguages(name, spec.get("languages"));
      out.put(
          name,
          new CheckerConfig(
              name,
              enabled,
              sev,
              cwe,
              ctxDepth,
              path,
              taintDom,
              cls,
              desc,
              aggressiveness,
              languages));
    }
    return new CheckerRegistry(out);
  }

  @SuppressWarnings("unchecked")
  private static Map<String, String> parseCweMappings(Map<String, Object> yaml) {
    Object maps = yaml.get("mappings");
    if (!(maps instanceof Map)) return Map.of();
    Map<String, Object> m = (Map<String, Object>) maps;
    Map<String, String> out = new LinkedHashMap<>();
    for (Map.Entry<String, Object> e : m.entrySet()) {
      out.put(e.getKey(), Objects.toString(e.getValue(), null));
    }
    return out;
  }

  @SuppressWarnings("unchecked")
  private static TuningConfig parseTuning(Map<String, Object> yaml) {
    Object engine = yaml.get("engine");
    Map<String, Object> e = (engine instanceof Map) ? (Map<String, Object>) engine : Map.of();
    int ctxDepth = asInt(e.get("context_depth"), 2);
    int wlMax = asInt(e.get("worklist_max_size"), 10000);
    int z3ms = asInt(e.get("z3_timeout_ms"), 5000);
    int scSize = asInt(e.get("summary_cache_size"), 1000);
    int rwDepth = asInt(e.get("reverse_walk_max_depth"), 8);
    boolean preScan = asBoolean(e.get("pre_scan_enabled"));
    boolean libCls = asBoolean(e.get("library_call_classification"));
    boolean taintSC = asBoolean(e.get("taint_caller_string_concat"));
    // Top-level keys
    String pathSens = asString(yaml.get("path_sensitivity"));
    if (pathSens == null) pathSens = "full";
    Object reporting = yaml.get("reporting");
    String groupBy = "cwe_family";
    String outputFmt = "sarif";
    if (reporting instanceof Map) {
      String g = asString(((Map<String, Object>) reporting).get("group_by"));
      if (g != null) groupBy = g;
      String o = asString(((Map<String, Object>) reporting).get("output_format"));
      if (o != null) outputFmt = o;
    }
    Object performance = yaml.get("performance");
    boolean parallel = false;
    int perFnMs = 30000;
    // The batch size of the forward walk. Zero means "the whole program in one batch", which is
    // the historical behaviour: the re-analysis queue is drained once, after the whole walk.
    int batchSize = 0;
    if (performance instanceof Map) {
      parallel = asBoolean(((Map<String, Object>) performance).get("parallel"));
      perFnMs = asInt(((Map<String, Object>) performance).get("per_function_timeout_ms"), 30000);
      batchSize = asInt(((Map<String, Object>) performance).get("batch_size"), 0);
    }
    // the points-to context-sensitivity policy. Read as the RAW string and kept unset
    // (null) when absent, so "not configured" stays distinguishable from an explicit choice --
    // an absent key must follow the engine default even if that default later changes, while
    // `context_insensitive` must mean exactly that.
    String ptsPolicy = asString(e.get("points_to_policy"));
    TuningConfig tuning =
        new TuningConfig(
                ctxDepth, wlMax, z3ms, scSize, rwDepth, preScan, libCls, taintSC, pathSens, groupBy,
                outputFmt, parallel, perFnMs)
            .withAnalysisBatchSize(batchSize);
    return ptsPolicy == null
        ? tuning
        : tuning.withPointsToPolicy(
            io.github.maijunsec.plumb.dfa.points.AbstractObject.Policy.fromName(ptsPolicy));
  }

  // ===== YAML helpers =====

  private static String asString(Object o) {
    if (o == null) return null;
    return o.toString();
  }

  private static boolean asBoolean(Object o) {
    return Boolean.TRUE.equals(o);
  }

  private static int asInt(Object o, int defaultValue) {
    if (o == null) return defaultValue;
    if (o instanceof Number n) return n.intValue();
    try {
      return Integer.parseInt(o.toString());
    } catch (NumberFormatException e) {
      return defaultValue;
    }
  }

  @SuppressWarnings("unchecked")
  private static List<String> asStringList(Object o) {
    if (o == null) return Collections.emptyList();
    if (o instanceof List) {
      List<String> out = new ArrayList<>();
      for (Object e : (List<Object>) o) {
        out.add(Objects.toString(e, ""));
      }
      return out;
    }
    return Collections.singletonList(o.toString());
  }
}
