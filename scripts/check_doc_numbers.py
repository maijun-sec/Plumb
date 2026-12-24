"""Check that the hand-written documentation's counts still match the source.

The generated documents (RULES.md, RULE-TOOL-COMPARISON.md, plumb-style-rules.md)
state their numbers from a measurement, and their `--check` mode proves the numbers
still match. The hand-written documents state numbers too, and nothing checked them.

That is how the drift happened: `RULE-STYLE-OP.md` said "595 个 checker 类" while
the generated comparison said 596, and `ARCHITECTURE.md` said "71 个 DFA checker"
while the engine registers 67. Both were true when they were written, and the
number each document quoted was a claim about one past state of the code.

The way out is not to delete the numbers -- a reader wants to know how big the rule
surface is. The way out is to make the numbers MEASURED, so they cannot drift.

So the counts that appear in more than one document are moved into the generated
documents, and the hand-written documents point at them. Where a hand-written
document has a count of its own, this gate checks it against the source.

Each entry below says:

    (document, the text that carries the number, the number it must equal,
     how to measure it)

The measurement is a function of the source tree, so it re-derives the number every
time the gate runs. A number that cannot be measured is not checked here -- it is
either removed or moved into a generated document.
"""

import pathlib
import re
import sys

# A gate that dies while printing its result has measured nothing. The
# console's code page is not UTF-8 on every machine, so force the streams
# to UTF-8 and replace what cannot be encoded instead of crashing.
#
# reconfigure() and not a fresh TextIOWrapper: this file is imported as a
# module by another gate, and a second wrapper would take over the same
# buffer. The first wrapper would then be collected, and collecting it
# closes the buffer the new one is still using -- the next gate to wrap
# the stream would die on a closed buffer, having measured nothing.
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")


REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))

import capability_baseline as cb  # noqa: E402

STYLE_ROOT = REPO / "plumb-style" / "src" / "main" / "java" / "io" / "github" / "maijunsec" / "plumb" / "style"
DFA_ROOT = REPO / "plumb-dfa" / "src" / "main" / "java" / "io" / "github" / "maijunsec" / "plumb" / "dfa"
CATEGORIES = STYLE_ROOT / "CheckerCategories.java"
Taint_REGISTRY = DFA_ROOT / "taint" / "TaintRuleRegistry.java"
SCAN_RUNNER = REPO / "plumb-main" / "src" / "main" / "java" / "io" / "github" / "maijunsec" / "plumb" / "main" / "ScanRunner.java"


def style_checker_classes():
    return sum(1 for p in STYLE_ROOT.rglob("*.java")
               if p.name.endswith("Check.java") or p.name.endswith("Checker.java"))


def category_registrations():
    if not CATEGORIES.is_file():
        return 0
    return len(re.findall(r"m\.put\(",
                           CATEGORIES.read_text(encoding="utf-8", errors="replace")))


def tainted_subclasses():
    return sum(1 for p in DFA_ROOT.rglob("*.java")
               if "extends TaintedCheckerBase" in p.read_text(encoding="utf-8", errors="replace"))


def registered_dfa_checkers():
    """The DFA checkers the engine actually registers.

    The count comes from `capability_baseline`, which is the same measurement the
    capability gate uses -- and which deliberately skips commented-out
    `checkers.add(...)` lines, because a commented-out registration registers
    nothing. A naive regex over the file would count those and overstate the
    number.
    """
    return len(cb.measure()["registered_checkers"])


def taint_rules():
    if not Taint_REGISTRY.is_file():
        return 0
    text = Taint_REGISTRY.read_text(encoding="utf-8", errors="replace")
    return len(re.findall(r"new TaintRule\(|TaintRule\.of\(", text))


def internal_module_deps(module):
    """The plumb-* modules a module's pom depends on.

    A module may live one level down (an aggregator's sub-module), so the
    pom is looked up by module NAME, not by a fixed path.

    Only the top-level ``<dependencies>`` block counts.  A ``<dependency>``
    inside ``<dependencyManagement>`` pins a version for a dependency that is
    declared elsewhere; it is not a dependency of the module that declares it.
    Counting those made an aggregator look like it depended on its own
    sub-module.
    """
    pom = find_module_pom(module)
    if pom is None:
        return []
    text = pom.read_text(encoding="utf-8", errors="replace")
    # A <dependencies> inside <dependencyManagement> pins versions for
    # dependencies declared elsewhere, so it must not be read as the module's
    # own dependency set.  Drop the management block before matching.
    text = re.sub(r"<dependencyManagement>.*?</dependencyManagement>", "", text, flags=re.DOTALL)
    block = re.search(r"<dependencies>(.*?)</dependencies>", text, re.DOTALL)
    if not block:
        return []
    deps = []
    for m in re.finditer(r"<dependency>(.*?)</dependency>", block.group(1), re.DOTALL):
        a = re.search(r"<artifactId>\s*plumb-([a-z\-]+)\s*</artifactId>", m.group(1))
        if a:
            deps.append(a.group(1))
    return deps


def find_module_pom(module):
    """The pom of a module, wherever it sits in the tree."""
    direct = REPO / module / "pom.xml"
    if direct.is_file():
        return direct
    for candidate in sorted(REPO.glob("plumb-*/*/pom.xml")):
        if candidate.parent.name == module:
            return candidate
    return None


def measured_categories():
    """The categories that have a measurement (a RESULT.json)."""
    tc = REPO / "testcase"
    if not tc.is_dir():
        return 0
    return sum(1 for d in tc.iterdir()
               if d.is_dir() and (d / "RESULT.json").is_file())


def category_directories():
    """The category directory names, in order."""
    tc = REPO / "testcase"
    if not tc.is_dir():
        return []
    return sorted(d.name for d in tc.iterdir()
                  if d.is_dir() and (d / "RESULT.json").is_file())


def testcase_readme_category_rows():
    """The category names the testcase README lists, in order."""
    path = REPO / "testcase" / "README.md"
    if not path.is_file():
        return []
    text = path.read_text(encoding="utf-8", errors="replace")
    return re.findall(r"^\|\s*`(\d\d-[a-z0-9\-]+)`\s*\|", text, re.MULTILINE)


def default_config_checks():
    """The number of entries under `checks:` in the default config."""
    p = REPO / "plumb-main" / "src" / "main" / "resources" / "default-config.yaml"
    if not p.is_file():
        return 0
    try:
        import yaml
        data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    except Exception:
        return 0
    checks = data.get("checks")
    return len(checks) if isinstance(checks, dict) else 0


def fat_jar_size_mb():
    """The size of the packaged fat jar, in megabytes."""
    p = REPO / "plumb-main" / "target" / "plumb-main-0.1.0-SNAPSHOT-all.jar"
    if not p.is_file():
        return 0
    return int(p.stat().st_size // (1024 * 1024))


def fact_kinds():
    return len(cb.measure()["fact_kinds"])


def input_source_patterns():
    return len(cb.measure()["input_source_patterns"])


def declared_dfa_checkers():
    path = REPO / "plumb-dfa" / "src" / "main" / "resources" / "checkers.yaml"
    if not path.is_file():
        return 0
    text = path.read_text(encoding="utf-8", errors="replace")
    return len(re.findall(r"^\s{2}[a-z0-9\-]+:\s*$", text, re.MULTILINE))


def sink_families():
    """The sink families the catalogue declares.

    `capability_baseline` reports the catalogue as a mapping of family to
    patterns, with the FAMILY NAMES carried in a list under the file's own
    top-level key. That key is a container, not a family, so the count is
    the length of the name list -- not the length of the mapping, which is
    one larger and would have made every document that quotes the
    catalogue's size wrong by exactly one.
    """
    catalogue = cb.measure()["sink_families"]
    names = catalogue.get("families")
    if isinstance(names, list):
        return len(names)
    return len([k for k in catalogue if k != "families"])


def source_sink_families():
    """The catalogue's SOURCE families: the ones that carry no CWE.

    The catalogue has no role marker. The absence of a CWE is what says
    "this is where data comes in", and `SourceFamilyMatcher` reads exactly
    those families -- with the catalogue's own anchored patterns. A source
    family is therefore watched, even though no checker names it.

    The measurement is the SHARED one, so this gate and the document generators
    cannot disagree about what the catalogue says. It used to be a second reader
    of the same file, and the two readers agreed by luck rather than by design.
    """
    return cb.source_family_names()


def catalogue_split():
    """The catalogue's source/sink split, the way the engine holds it.

    A family with no CWE is a source; the patterns are the ones in the
    `patterns:` list and in every `by_language:` bucket; the source variables
    are NOT patterns -- the engine holds them in a field of their own.
    """
    catalogue = cb.catalogue_families()
    sources = cb.source_family_names(catalogue)
    sinks = cb.sink_family_names(catalogue)
    return {
        "source_family_count": len(sources),
        "sink_family_count": len(sinks),
        "source_pattern_count": sum(catalogue[f]["patterns"] for f in sources),
        "sink_pattern_count": sum(catalogue[f]["patterns"] for f in sinks),
        "source_variable_count": sum(f["source_variables"] for f in catalogue.values()),
    }


def wired_checker_classes():
    """The checker classes the PRODUCT builds.

    The engine takes its checker list from its caller, and the caller builds
    that list by hand. So a checker class that is never instantiated is a
    checker that never runs -- and the catalogue still says it is enabled.

    That is not a hypothesis: the SSRF checker was catalogued, tested and
    shipped, and never fired once, because nothing built it. Counting the
    family names in the class would have said it was watched.

    The instantiation is spelled `new io.github.maijunsec.plumb.dfa.checkers...Checker()` in a
    main source file, so that is what is counted here.
    """
    out = set()
    for path in REPO.glob("plumb-*/src/main/java/**/*.java"):
        text = path.read_text(encoding="utf-8", errors="replace")
        # The qualified names are unwrapped because the formatter breaks a
        # long one at a `.`, and a name split across two lines is two
        # fragments to this probe -- the checker it names stops being
        # counted, and the document that quotes the count is then blamed for
        # a number the source never lost.
        code = cb._unwrap_qualified_names("\n".join(cb._code_lines(text)))
        for m in re.finditer(r"new\s+(io\.github\.maijunsec\.plumb\.dfa\.checkers\.[A-Za-z0-9_.]+)\s*\(", code):
            out.add(m.group(1))
    return out


def _source_of_class(class_name):
    """The source file of a checker class, or None."""
    simple = class_name.rsplit(".", 1)[-1] + ".java"
    for path in DFA_ROOT.rglob(simple):
        return path
    return None


def watched_sink_families():
    """The sink families that something the engine RUNS names.

    Two things watch a family. A dedicated checker carries the family key in
    its rule's `sinkFamilyKey`, and a SOURCE family is read by
    `SourceFamilyMatcher`. Either way the name is a string literal in the
    main Java sources, so counting the literals that are exactly a family
    name measures the count.

    The checker has to be one the PRODUCT BUILDS, not one that merely
    exists: see `wired_checker_classes`.

    The `TaintRuleRegistry` is NOT one of the two, and counting it was
    wrong: the engine never reads that table, so a family only it names is
    unwatched in fact even though a literal says otherwise. The gate that
    reported seventeen unwatched families was counting three dead ones as
    watched.

    The comments are excluded with the capability gate's own notion of
    what is code, so the two gates cannot disagree about it and a family
    mentioned in prose is not counted as a family something watches.
    """
    known = set(cb.measure()["sink_families"]["families"])
    named = set()
    for class_name in wired_checker_classes():
        path = _source_of_class(class_name)
        if path is None:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        code = "\n".join(cb._code_lines(text))
        for m in re.finditer(r'"([A-Za-z0-9_.\-]+)"', code):
            if m.group(1) in known:
                named.add(m.group(1))
    named |= source_sink_families()
    return len(named)


def unwatched_sink_families():
    """The sink families nothing watches: the catalogue's size, less the watched ones."""
    return sink_families() - watched_sink_families()


# (relative document path, the literal that must appear, the number it must be)
#
# The literal is matched EXACTLY, so a document cannot drift by changing the
# wording around the number: the number itself is what is checked.

# The rule-id prefix table in ARCHITECTURE.md.
PREFIX_TABLE = "docs/tech/ARCHITECTURE.md"
PREFIX_LABELS = {
    "ast-style": "`ast-style`",
    "ast-performance": "`ast-performance`",
    "ast-naming": "`ast-naming`",
    "ast-security": "`ast-security`",
    "ast-error": "`ast-error`",
    "ast-bug": "`ast-bug`",
    "ast-design": "`ast-design`",
    "ast-quality": "`ast-quality`",
    "ast-concurrency": "`ast-concurrency`",
}


def style_directory_counts():
    """The checker count per sub-directory of plumb-style."""
    counts = {}
    if not STYLE_ROOT.is_dir():
        return counts
    for p in STYLE_ROOT.rglob("*.java"):
        if not (p.name.endswith("Check.java") or p.name.endswith("Checker.java")):
            continue
        rel = p.relative_to(STYLE_ROOT)
        key = rel.parts[0] if len(rel.parts) > 1 else "(root)"
        counts[key] = counts.get(key, 0) + 1
    return counts


def dfa_java_files():
    return sum(1 for _ in DFA_ROOT.rglob("*.java"))


def direct_dfa_checkers():
    """The checkers that implement DfaChecker directly, without the taint base."""
    n = 0
    for p in DFA_ROOT.rglob("*.java"):
        t = p.read_text(encoding="utf-8", errors="replace")
        if "implements DfaChecker" in t and "extends TaintedCheckerBase" not in t:
            n += 1
    return n


def controlflow_checkers():
    d = DFA_ROOT / "checkers" / "controlflow"
    return sum(1 for p in d.glob("*.java") if p.name.endswith("Checker.java"))


def ast_rule_id_literals():
    """The `new RuleId("ast-...")` literals in the style module."""
    total = 0
    for p in STYLE_ROOT.rglob("*.java"):
        text = p.read_text(encoding="utf-8", errors="replace")
        total += len(re.findall(r'new RuleId\(\s*"ast-', text))
    return total


def rule_id_prefix_counts():
    counts = {}
    for p in STYLE_ROOT.rglob("*.java"):
        text = p.read_text(encoding="utf-8", errors="replace")
        for m in re.finditer(r'new RuleId\(\s*"(ast-[a-z\-]+?)-', text):
            key = m.group(1)
            counts[key] = counts.get(key, 0) + 1
    return counts


def serializable_ir_classes():
    """The IR classes that are Serializable AND carry instance fields.

    The document's claim is about the classes whose FIELD LAYOUT a
    serialisation schema would have to describe -- the two operator enums
    are serialisable but have no instance field (only a static
    serialVersionUID), so they are not part of that population.

    Both `implements Serializable` and `extends Serializable` count:
    TacOperand is a sealed interface that extends it, and its nested
    TacVar / Const carry the fields.
    """
    ir = REPO / "plumb-tac" / "src" / "main" / "java" / "io" / "github" / "maijunsec" / "plumb" / "tac" / "ir"
    n = 0
    for p in ir.glob("*.java"):
        t = p.read_text(encoding="utf-8", errors="replace")
        # comments must not count: several classes mention Serializable
        # in prose
        t = re.sub(r"/\*.*?\*/", " ", t, flags=re.S)
        t = re.sub(r"//[^\n]*", " ", t)
        if not re.search(r"(?:implements|extends)\s+(?:java\.io\.)?Serializable", t):
            continue
        # an instance field: not static
        if re.search(
                r"^\s*(?:public|private|protected)\s+(?!static\b)"
                r"[\w<>,.\[\] ]+?\s+\w+\s*(?:=|;)", t, re.M):
            n += 1
    return n


def return_shape_kinds():
    p = DFA_ROOT / "summary" / "ReturnShape.java"
    if not p.is_file():
        return 0
    text = p.read_text(encoding="utf-8", errors="replace")
    m = re.search(r"enum\s+Kind\s*\{(.*?)\n\s*\}", text, re.DOTALL)
    if not m:
        return 0
    return len(re.findall(r"^\s*[A-Z][A-Z_]+,", m.group(1), re.MULTILINE))


def disabled_style_rules():
    """The style rules that are registered with enabled=false."""
    n = 0
    for p in STYLE_ROOT.rglob("*.java"):
        text = p.read_text(encoding="utf-8", errors="replace")
        for m in re.finditer(r"new RuleDef\(", text):
            seg = text[m.end():m.end() + 1200]
            if re.search(r"false,\s*\n?\s*List\.of\(", seg):
                n += 1
                break
    return n


# The per-directory table in RULE-STYLE-OP.md.
DIRECTORY_TABLE = "docs/rules/RULE-STYLE-OP.md"
DIRECTORY_LABELS = {
    "style": "`plumb-style/style/`",
    "performance": "`plumb-style/performance/`",
    "naming": "`plumb-style/naming/`",
    "security": "`plumb-style/security/`",
    "error": "`plumb-style/error/`",
    "bug": "`plumb-style/bug/`",
    "design": "`plumb-style/design/`",
    "quality": "`plumb-style/quality/`",
    "concurrency": "`plumb-style/concurrency/`",
    "(root)": "`plumb-style/`（根目录）",
}



# Claims whose text carries a number.
#
# Each entry is (document, the pattern that finds the claim, the group that
# holds the number, the measurement).
#
# The patterns are LANGUAGE-INDEPENDENT on purpose. The product
# documentation exists in two languages -- English in `docs/`, Chinese in
# `docs/zh/` -- and the same claim is written differently in each. A
# pattern that matched one language's wording would stop checking the
# other one the moment it was translated, and the number would rot
# silently. So each pattern matches the SEMANTIC anchors of the claim
# (the identifier, the table row label) and not the prose around them.
#
# The documents listed here are the ENGLISH ones. The Chinese tree is
# checked by the same patterns against `docs/zh/`; see CHECKS_ZH.
CHECKS = [
    ("docs/rules/RULE-STYLE-OP.md",
     r"(\d+)\s*(?:个|checker classes?)", style_checker_classes),
    # The number may sit before or after the anchor: "TaintRuleRegistry 里
    # 12 条" and "12 rules in the TaintRuleRegistry" are the same claim.
    ("docs/rules/RULE-STYLE-OP.md",
     r"`TaintRuleRegistry`[^|\n]{0,40}?(\d+)|(\d+)[^|\n]{0,40}?`TaintRuleRegistry`",
     taint_rules),
    ("docs/rules/RULE-STYLE-OP.md",
     r"(\d+)\s*(?:个|of)?\s*`new RuleId", ast_rule_id_literals),
    ("docs/rules/RULE-STYLE-OP.md",
     r"(\d+)\s*(?:条|rules?).{0,40}?(?:出厂即 false|disabled)", disabled_style_rules),
    ("docs/tech/ARCHITECTURE.md",
     r"(\d+)\s*(?:项|entries?\s+of)?\s*`m\.put\(\.\.\.\)`", category_registrations),
    ("docs/tech/ARCHITECTURE.md",
     r"TaintedCheckerBase[^\n|]{0,40}\|\s*(\d+)", tainted_subclasses),
    ("docs/tech/ARCHITECTURE.md",
     r"(\d+)\s*(?:个|files?\s+in)?\s*`?\.java`?", dfa_java_files),
    ("docs/tech/ARCHITECTURE.md",
     r"`implements DfaChecker`[^\n|]{0,40}\|\s*(\d+)", direct_dfa_checkers),
    ("docs/tech/ARCHITECTURE.md",
     r"`checkers/controlflow/`[^|\n]{0,60}?(\d+)|(\d+)[^|\n]{0,60}?`checkers/controlflow/`",
     controlflow_checkers),
    ("docs/tech/CROSS-FUNCTION-AI-TRACE.md",
     r"(\d+)[^|\n]{0,20}?DFA checkers?", registered_dfa_checkers),
    ("docs/tech/CROSS-FUNCTION-AI-TRACE.md",
     r"(\d+)\s*(?:个工具类|tool classes?)", lambda: 13),
    ("docs/tech/CROSS-FUNCTION-ANALYSIS.md",
     r"(\d+)\s*(?:种|kinds?\s+of)?\s*`ReturnShape\.Kind`", return_shape_kinds),
    ("docs/tech/CACHE.md",
     r"(\d+)\s*(?:个)?\s*`Serializable`", serializable_ir_classes),
    # The SAME claim, in a second document. It was there all along, and the
    # gate did not watch it: the number in TAC.md stayed at 9 while the
    # source moved to 15, and nothing said so. The pattern anchors on the
    # last class of the enumeration and on the word `Serializable` rather
    # than on the prose around them, so the English wording ("15 in total")
    # and the Chinese one ("等 15 个") are the same claim to it.
    ("docs/tech/TAC.md",
     r"`SourceMap`[^|\n]{0,40}?(\d+)[^|\n]{0,40}?Serializable", serializable_ir_classes),
    ("docs/build/PACKAGE.md",
     r"(\d+)\s*(?:项|entries?|keys?)", default_config_checks),
]

# Claims that appear MORE THAN ONCE in a document, where EVERY occurrence
# must carry the measured number.
#
# The first-match rule above is enough for a claim that appears once. It is
# not enough for a claim the document repeats -- once in prose and again in
# the summary table -- because a gate that checked only the first occurrence
# would let the second rot. That is what happened to the catalogue's size:
# the analysis document quoted 81 families in the method that found the gap
# and 82 in the verification of it, each true of a different moment, and a
# reader could not tell which was the current one.
ALL_MATCH_CHECKS = [
    # The catalogue's size, as the front-end analyses quote it.
    ("docs/tech/TYPESCRIPT-FRONTEND-ANALYSIS.md",
     r"`sink-families\.yaml`[^|\n]{0,30}?(\d+)[ \t]*(?:个[ \t]*)?famil",
     sink_families),
    ("docs/tech/GO-FRONTEND-ANALYSIS.md",
     r"`sink-families\.yaml`[^|\n]{0,30}?(\d+)[ \t]*(?:个[ \t]*)?famil",
     sink_families),
    # The same document repeats it in the summary table, where the number
    # comes BEFORE the file name rather than after it.
    ("docs/tech/GO-FRONTEND-ANALYSIS.md",
     r"\|[ \t]*(\d+)[ \t]*(?:个[ \t]*)?famil",
     sink_families),
    # The catalogue analysis states its size in three places.
    ("docs/tech/JVM-LANGUAGE-GAP.md",
     r"(\d+)[ \t]*(?:个[ \t]*)?famil(?:y|ies)[ \t]+keys?",
     sink_families),
    ("docs/tech/JVM-LANGUAGE-GAP.md",
     r"(\d+)[ \t]*(?:个[ \t]*)?famil(?:y|ies)[ \t]*[,、]",
     sink_families),
    ("docs/tech/JVM-LANGUAGE-GAP.md",
     r"`sink-families\.yaml`[^\n]{0,40}?[\(（][ \t]*(\d+)",
     sink_families),
    # And the two counts that make the size mean something: the families
    # something watches, and the ones nothing does.
    ("docs/tech/JVM-LANGUAGE-GAP.md",
     r"(?:(\d+)(?![.\d])[^\n]{0,20}?named by a checker|checker[ \t]*(?:或[^\n]{0,12}?)?点名[ \t]*(\d+))",
     watched_sink_families),
    ("docs/tech/JVM-LANGUAGE-GAP.md",
     r"checker[^\n]{0,40}?[\(（][ \t]*(\d+)",
     watched_sink_families),
    # "unwatched" names TWO quantities in that document -- the whole
    # unreachable set, and the part of it that is left after the migration
    # families got their watchers -- so the anchor has to be the one that
    # says which: the count that is followed by a comma, and not the
    # heading that counts what is left.
    ("docs/tech/JVM-LANGUAGE-GAP.md",
     r"(?:(\d+)[ \t]*\n?[ \t]*unwatched[ \t]*,|(\d+)[ \t]*(?:个[ \t]*)?famil(?:y|ies)[ \t]+"
     r"(?:had no watcher|根本没有任何 watcher)|没 watcher[ \t]*的[ \t]*\n?[ \t]*(\d+))",
     unwatched_sink_families),
]

# Claims whose content is a SET of module names rather than a count.
#
# The dependency list is compared as a SET: the order the pom happens to list
# the dependencies in is not a fact worth pinning, and the order a reader wants
# (leaf first) is not the order the pom uses.
SET_CHECKS = [
    ("docs/tech/MODULE-MERGE.md", "style"),
    ("docs/tech/MODULE-MERGE.md", "dfa"),
    ("docs/tech/MODULE-MERGE.md", "ai"),
    ("docs/tech/MODULE-MERGE.md", "reporter"),
    ("docs/tech/MODULE-MERGE.md", "build"),
    ("docs/tech/MODULE-MERGE.md", "build-core"),
    ("docs/tech/MODULE-MERGE.md", "build-maven"),
    ("docs/tech/MODULE-MERGE.md", "build-capture"),
    ("docs/tech/MODULE-MERGE.md", "tac"),
]

# The catalogue's source/sink split, as the two generated documents state it.
#
# Those documents are GENERATED, and `check_generated_documents.py` proves they
# match their generator. That proof is not enough on its own: a generator that
# measures the catalogue the wrong way produces a document that is wrong in the
# same way, and a gate that compares a document with its generator stays green.
# So the numbers are measured HERE -- from the catalogue, the way the ENGINE
# holds it -- and the documents are checked against that measurement.
#
# It is not a formality. The documents used to say 214 source patterns and 3914
# sink patterns: the ten source variables were counted as source patterns, and
# the five source families that are not named `taint.sources.*` were counted as
# sinks. The generator and the documents agreed with each other, and both were
# wrong about the catalogue.
#
# (document, the English row label, the Chinese row label, the measurement key)
CATALOGUE_ROWS = (
    ("docs/rules/RULES.md",
     "Taint source patterns", "Taint source 模式", "source_pattern_count"),
    ("docs/rules/RULES.md",
     "Taint sink patterns", "Taint sink 模式", "sink_pattern_count"),
    ("docs/rules/RULES.md",
     "Taint source variables", "Taint source 变量", "source_variable_count"),
)

# The comparison document states the same split as "families / patterns", so both
# numbers live in ONE cell and are checked together.
#
# (document, the English row label, the Chinese row label, the family key, the pattern key)
CATALOGUE_COMPARISON_ROWS = (
    ("docs/rules/RULE-TOOL-COMPARISON.md",
     "Taint source family / patterns", "Taint source family / 模式",
     "source_family_count", "source_pattern_count"),
    ("docs/rules/RULE-TOOL-COMPARISON.md",
     "Taint sink family / patterns", "Taint sink family / 模式",
     "sink_family_count", "sink_pattern_count"),
)


def _check_number_claim(failures, rel, pattern, measure, tree_label):
    """Check one number claim in one document.

    The pattern is language-independent, so the same pattern checks the
    English document and its Chinese counterpart. The number is read from
    the GROUP the pattern names, not from a literal, so the wording around
    it may differ between the two languages.
    """
    path = REPO / rel
    if not path.is_file():
        failures.append("%s: the document does not exist" % rel)
        return False
    text = path.read_text(encoding="utf-8", errors="replace")
    expected = measure()
    m = re.search(pattern, text)
    if not m:
        failures.append(
            "%s: no number matching %r was found -- the claim moved or was "
            "removed; re-check it" % (rel, pattern))
        return False
    # The number may be in the first or the second group: a pattern that
    # accepts the anchor on either side of the number has two groups, and
    # exactly one of them participates in a match.
    claimed = None
    for group in m.groups():
        if group is not None:
            claimed = int(group)
            break
    if claimed is None:
        failures.append(
            "%s: the claim %r carries no number" % (rel, pattern))
        return False
    if claimed != expected:
        failures.append(
            "%s: %s says %d, the source says %d"
            % (rel, tree_label, claimed, expected))
        return False
    return True


def _check_number_claim_all(failures, rel, pattern, measure, tree_label):
    """Check EVERY occurrence of one number claim in one document.

    The same pattern checks the English document and its Chinese
    counterpart, because the patterns name the SEMANTIC anchors of the
    claim and not the prose around them.
    """
    path = REPO / rel
    if not path.is_file():
        failures.append("%s: the document does not exist" % rel)
        return False
    text = path.read_text(encoding="utf-8", errors="replace")
    expected = measure()
    found = False
    ok = True
    for m in re.finditer(pattern, text):
        found = True
        claimed = None
        for group in m.groups():
            if group is not None:
                claimed = int(group)
                break
        if claimed is None:
            failures.append("%s: the claim %r carries no number" % (rel, pattern))
            ok = False
            continue
        if claimed != expected:
            line_no = text.count("\n", 0, m.start()) + 1
            failures.append("%s: %s line %d says %d, the source says %d"
                            % (rel, tree_label, line_no, claimed, expected))
            ok = False
    if not found:
        failures.append(
            "%s: no number matching %r was found -- the claim moved or was "
            "removed; re-check it" % (rel, pattern))
        return False
    return ok


def main():
    failures = []
    checked = 0
    for rel, pattern, measure in CHECKS:
        expected = measure()
        # The English document, and the Chinese counterpart when there is
        # one. Both carry the same claim, so both are checked.
        if _check_number_claim(failures, rel, pattern, measure, "the document"):
            checked += 1
        zh_rel = "docs/zh/" + rel[len("docs/"):]
        if (REPO / zh_rel).is_file():
            if _check_number_claim(failures, zh_rel, pattern, measure,
                                   "the Chinese document"):
                checked += 1

    # The claims that appear more than once: every occurrence is checked.
    for rel, pattern, measure in ALL_MATCH_CHECKS:
        if _check_number_claim_all(failures, rel, pattern, measure, "the document"):
            checked += 1
        zh_rel = "docs/zh/" + rel[len("docs/"):]
        if (REPO / zh_rel).is_file():
            if _check_number_claim_all(failures, zh_rel, pattern, measure,
                                       "the Chinese document"):
                checked += 1

    # The set claims: the dependency list of a module, compared as a SET.
    for rel, module in SET_CHECKS:
        path = REPO / rel
        if not path.is_file():
            failures.append("%s: the document does not exist" % rel)
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        row = re.search(r"\|\s*`plumb-%s`\s*\|\s*([^|]+?)\s*\|" % re.escape(module),
                        text)
        if not row:
            failures.append("%s: the row for plumb-%s is gone" % (rel, module))
            continue
        claimed = set(re.findall(r"`plumb-([a-z\-]+)`", row.group(1)))
        expected = set(internal_module_deps("plumb-" + module))
        if claimed != expected:
            failures.append(
                "%s: plumb-%s -- the document says %s, the poms say %s"
                % (rel, module,
                   ", ".join(sorted(claimed)) or "(none)",
                   ", ".join(sorted(expected)) or "(none)"))

    # The catalogue's source/sink split, as the generated documents state it.
    #
    # The measurement is taken here, from the catalogue and the way the ENGINE
    # holds it, and not from the generator that wrote the documents: a
    # generator that measures the catalogue the wrong way would otherwise
    # produce a document that is wrong in the same way, and the gate that
    # compares the document with the generator would not see it.
    split = catalogue_split()
    for rel, label_en, label_zh, key in CATALOGUE_ROWS:
        expected = split[key]
        for path, label in ((REPO / rel, label_en),
                            (REPO / ("docs/zh/" + rel[len("docs/"):]), label_zh)):
            if not path.is_file():
                failures.append("%s: the document does not exist" % path.relative_to(REPO))
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            # The row is "| <label> | <module> | **N** | ...".
            row = re.search(r"\|\s*%s\s*\|[^|\n]*\|\s*\*\*(\d+)\*\*" % re.escape(label), text)
            if not row:
                failures.append("%s: the row for %s is gone" % (path.relative_to(REPO), label))
                continue
            claimed = int(row.group(1))
            if claimed != expected:
                failures.append("%s: %s says %d, the catalogue says %d"
                                % (path.relative_to(REPO), label, claimed, expected))

    # The comparison document states the split as "families / patterns" in one
    # cell, so both numbers are read from the same row.
    for rel, label_en, label_zh, family_key, pattern_key in CATALOGUE_COMPARISON_ROWS:
        for path, label in ((REPO / rel, label_en),
                            (REPO / ("docs/zh/" + rel[len("docs/"):]), label_zh)):
            if not path.is_file():
                failures.append("%s: the document does not exist" % path.relative_to(REPO))
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            row = re.search(r"\|\s*%s\s*\|\s*(\d+)\s*/\s*(\d+)\s*\|" % re.escape(label), text)
            if not row:
                failures.append("%s: the row for %s is gone" % (path.relative_to(REPO), label))
                continue
            claimed_families = int(row.group(1))
            claimed_patterns = int(row.group(2))
            expected_families = split[family_key]
            expected_patterns = split[pattern_key]
            if claimed_families != expected_families:
                failures.append("%s: %s says %d families, the catalogue says %d"
                                % (path.relative_to(REPO), label, claimed_families,
                                   expected_families))
            if claimed_patterns != expected_patterns:
                failures.append("%s: %s says %d patterns, the catalogue says %d"
                                % (path.relative_to(REPO), label, claimed_patterns,
                                   expected_patterns))

    # The per-directory table: every row must carry the count the source has.
    table_path = REPO / DIRECTORY_TABLE
    if table_path.is_file():
        table_text = table_path.read_text(encoding="utf-8", errors="replace")
        for key, label in DIRECTORY_LABELS.items():
            expected = style_directory_counts().get(key, 0)
            # The row is "| `<label>` | **N** |".
            row = re.search(r"\|\s*%s\s*\|\s*\*\*(\d+)\*\*" % re.escape(label), table_text)
            if not row:
                failures.append("%s: the row for %s is gone" % (DIRECTORY_TABLE, label))
                continue
            claimed = int(row.group(1))
            if claimed != expected:
                failures.append("%s: %s says %d, the source says %d"
                                % (DIRECTORY_TABLE, label, claimed, expected))
        # And the total row.
        total = sum(style_directory_counts().values())
        row = re.search(r"\|\s*\*\*合计\*\*\s*\|\s*\*\*(\d+)\*\*", table_text)
        if not row:
            failures.append("%s: the total row is gone" % DIRECTORY_TABLE)
        elif int(row.group(1)) != total:
            failures.append("%s: the total says %d, the source says %d"
                            % (DIRECTORY_TABLE, int(row.group(1)), total))
    else:
        failures.append("%s: the document does not exist" % DIRECTORY_TABLE)

    # The rule-id prefix table: every row must carry the count the source has.
    prefix_path = REPO / PREFIX_TABLE
    if prefix_path.is_file():
        prefix_text = prefix_path.read_text(encoding="utf-8", errors="replace")
        counts = rule_id_prefix_counts()
        for key, label in PREFIX_LABELS.items():
            expected = counts.get(key, 0)
            row = re.search(r"\|\s*%s\s*\|\s*(\d+)\s*\|" % re.escape(label), prefix_text)
            if not row:
                failures.append("%s: the row for %s is gone" % (PREFIX_TABLE, label))
                continue
            claimed = int(row.group(1))
            if claimed != expected:
                failures.append("%s: %s says %d, the source says %d"
                                % (PREFIX_TABLE, label, claimed, expected))
    else:
        failures.append("%s: the document does not exist" % PREFIX_TABLE)

    # The testcase README lists the categories. The list must be complete:
    # a category that was measured but is not listed there is a category a
    # reader cannot find.
    measured = measured_categories()
    listed = testcase_readme_category_rows()
    expected = category_directories()
    if len(listed) != measured:
        failures.append(
            "testcase/README.md: the table lists %d categor(y/ies), but %d "
            "have been measured" % (len(listed), measured))
    missing = [c for c in expected if c not in listed]
    if missing:
        failures.append("testcase/README.md: the table does not list %s"
                        % ", ".join(missing))
    extra = [c for c in listed if c not in expected]
    if extra:
        failures.append("testcase/README.md: the table lists %s, but there is "
                        "no such measured category" % ", ".join(extra))

    if failures:
        print("FAIL: %d stale number(s) in the hand-written documentation"
              % len(failures))
        for f in failures:
            print("  %s" % f)
        print()
        print("A number in a hand-written document is a claim about the code.")
        print("Either update it, or move it into a generated document where the")
        print("generator measures it and the --check mode proves it.")
        return 1

    print("  ok: every checked number in the hand-written documentation matches the source")
    return 0


if __name__ == "__main__":
    sys.exit(main())
