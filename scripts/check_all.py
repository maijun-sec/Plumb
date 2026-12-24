#!/usr/bin/env python3
"""Run every repository gate and report a single verdict.

The gates existed one at a time, and each one had to be remembered
separately. That is how a stale generated file, a drifted javadoc
number, or a cross-layer disagreement reached the repository in the
first place: a gate nobody ran is not a gate.

This script runs all of them and prints one PASS/FAIL summary. It is
the command to run before every commit.

    python scripts/check_all.py

The gates are:
    format --check            every source file is google-java-format clean
    gen_categories --check    the generated checker registry is current
    gen_framework_annotations --check
                              the generated annotation catalogue is current
    check_framework_annotations
                              the two layers agree with the catalogue
    check_catalogue_drift_numbers
                              the drift numbers quoted in javadocs match
                              the history they describe
    check_dataflow_constraint
                              the manifest's dataflow constraint is not a
                              no-op
    check_dataflow_claims       the data-flow specification's citations
                              still point at the declarations they name,
                              and the counts and class names it quotes
                              still match the source
    mutate_dataflow_claims      the data-flow gate is not checking air:
                              every plausible drift is caught
    check_dfaaug_claims         the DFA-augmentation design document still
                              describes the mechanism the code has: the
                              rule ids, the checkers, the API the
                              snippets use, the inert variants
    mutate_dfaaug_claims        the design-document gate is not checking
                              air: every plausible drift is caught
    check_ruleauthoring_claims  the rule-authoring document still tells a
                              reader how to add a rule that WORKS: the
                              files it names exist, the commands it gives
                              run, the counts it states match the source,
                              and the aliases it quotes are the ones the
                              source declares
    mutate_ruleauthoring_claims the rule-authoring gate is not checking air:
                              every plausible drift is caught
    check_license              every Java and Kotlin source carries the
                              licence header, the LICENSE file says the
                              same thing the headers say, and the
                              generator still emits the header
    mutate_license             the licence gate is not checking air:
                              every plausible drift is caught
    mutate_rule_filter_ambiguity
                              a rule filter that names one rule does
                              not select two rules whose names collide
    check_juliet_report         the per-CWE report scores every case
                              exactly as the measurement harness does
    check_juliet_configs       a per-CWE config enables every rule the
                              engine has for that CWE, so a CWE with a
                              rule is never measured without it
    mutate_juliet_configs      the config gate catches a config that
                              drops a rule of its own
    check_juliet_measurement   a finding inside a helper is attributed to
                              the bad*/good* method that reaches it, so the
                              measurement reports the engine's precision
                              and not the corpus's shape
    mutate_juliet_measurement  the measurement gate is not checking air: it
                              catches a helper that loses its span or its
                              caller
    check_finding_identity      every finding names the file it is in,
                              and the AI pass changes a finding's verdict
                              and nothing else -- it does not take its
                              file or its sink away
    mutate_finding_identity     the identity gate is not checking air:
                              every plausible drift is caught
    check_ai_prompts           the false-positive prompts still carry
                              their analysis method: the five questions
                              (source, sink, reachability, conditions,
                              sanitiser) are present, the two policies
                              disagree as their names say, and the runner
                              uses the active prompt
    mutate_ai_prompts          the prompt gate is not checking air:
                              every plausible drift is caught
    check_vendor_attribution   the vendor's name stays in the tool
                              comparison table and out of the live
                              source, the configuration, and the prose
    mutate_vendor_attribution  the attribution gate is not checking air:
                              it finds a planted violation, and every
                              plausible weakening is caught
    check_test_coverage         every test file the build is supposed to
                              run is named by a surefire allow list, so
                              a test cannot exist without running
    mutate_test_coverage        the coverage gate is not checking air:
                              every plausible drift is caught
    check_imports_resolve       every tracked file's io.github.maijunsec.plumb import
                              names a package the tree declares and a
                              type that package declares, so a commit
                              that depends on a file nobody committed
                              is caught locally instead of being
                              reported as "main does not compile"
    mutate_imports_resolve      the import gate is not checking air:
                              every planted violation is caught, and a
                              violation that exists only in the commit
                              is caught too
    check_support_matrix_coverage
                              the support matrix covers every measured
                              category, and every row matches its
                              measurement
    check_javadoc_links        every javadoc @link target names a type
                              that exists
    check_doc_index            the documentation index lists every
                              document, and every link in it resolves
    check_doc_hygiene          the product documentation describes the
                              CURRENT state: no round numbers, no
                              past-state wording, no unreproducible
                              measurement presented as fact -- in the
                              markdown, in the source comments, and in
                              the shipped configuration files
    check_doc_numbers          the counts quoted in the hand-written
                              documentation still match the source
    check_doc_claims           the documentation's structural claims still
                              match the source: the YAML schema shows every
                              key the loader reads, the CLI flags exist,
                              the section numbers are unique, and the
                              quoted counts are right
    check_tac_claims           the IR specification's structural claims
                              still match the source: the class names, the
                              fields, the enum constants and the counts
                              the reader would code against
    check_cross_fn_claims      the cross-function operation document's
                              named symbols still exist: the classes, the
                              Operation variants, the return shapes
    check_environment_claims   the environment document still matches the
                              code: the variables that are read, the ones
                              that are not, and the line citations
    check_cache_claims         the cache document still matches the code:
                              the file format constants, the cache modes
                              and their behaviour, the source-map contract
    check_style_rules_claims   the style-rules document still matches the
                              code: the interface methods, the dispatcher
                              API, the context API, the visit count
    check_capture_claims       the capture section of the architecture
                              document still matches the code: the hooked
                              compiler entry points, both ways, the class
                              list, and no raw ASM
    mutate_capture_claims      the capture gate is not checking air: every
                              deliberate drift must make it fail
    check_capture_options      the capture module's option table still
                              matches the reference model: the
                              categorised options, their value kinds, their
                              repetition rules, their spellings
    mutate_capture_options     the option gate is not checking air: every
                              deliberate drift must make it fail
    check_compile_options      the option table knows every option the
                              compiler itself has: the compiler is the
                              yardstick, not a memory of it
    mutate_compile_options     the compiler-option gate is not checking air:
                              a missing option must make it fail
    check_compile_options_ecj  the option table knows every option the real
                              ECJ has: ECJ's own `-help` is the yardstick,
                              and the options it accepts but does not
                              advertise are not excused by that
    mutate_compile_options_ecj the ECJ option gate is not checking air: a
                              missing option, and an option claimed for the
                              wrong compiler, must both make it fail
    check_compile_options_sjavac
                              the option table knows every option the real
                              sjavac has: sjavac was removed from the JDK
                              after Java 11, so the reference is a JDK 11's
                              own option enum -- and an option sjavac
                              forwards to javac must not be claimed as
                              sjavac's
    mutate_compile_options_sjavac
                              the sjavac option gate is not checking air: a
                              missing option, and an option claimed for the
                              wrong compiler, must both make it fail
    check_compile_parameters   the two sides of the compile parameters mean
                              the same things: the capture observes the
                              options the compiler received, the Maven side
                              reads the options the build declared, and
                              neither guesses what the build did not say
    mutate_compile_parameters  the compile-parameter gate is not checking
                              air: every deliberate drift must make it fail
    check_compile_crosscheck   the two sides of the compile parameters are
                              compared against each other, and the comparison
                              REPORTS the differences instead of resolving
                              them: a silently resolved disagreement is a
                              confidently wrong analysis
    mutate_compile_crosscheck  the cross-check gate is not checking air: every
                              deliberate drift must make it fail
    check_dsl_corpus           the DSL example corpus still covers the
                              engine's vocabulary: every node property, every
                              operator, the corpus's own size, and the counts
                              that tell one reading of the language from
                              another
    mutate_dsl_corpus          the corpus gate is not checking air: a deleted
                              example must fail the gate, and a subtree
                              `contain` must fail the tests
    mutate_deserialization_filter
                              the JEP-290 mitigation is not checking air: a
                              permissive filter, a filter that never rejects, a
                              filter attached to the wrong stream, an unscoped
                              suppression and an absent suppression must each
                              fail the tests
    check_rule_filter           a rule filter entry that names nothing is a
                              SILENT failure -- the rule never fires, the
                              recall reads zero, and nothing says so. The
                              gate checks that the legacy alias map is
                              consistent with the live registry, that it
                              does not shadow a live rule, and that it has
                              not drifted from what the generator derives
    mutate_rule_filter          the rule-filter gate is not checking air: a
                              dangling alias, an alias that points at the
                              wrong rule, a self-loop, a removed entry and an
                              emptied map must each fail it
    check_i18n_docs            the English and Chinese documentation have
                              the same shape: the same documents, the same
                              headings, the same tables, the same code
                              blocks, working links, and a working
                              language switch on every page
    mutate_i18n_docs           the i18n gate is not checking air: every
                              deliberate drift must make it fail
    check_readme_claims        the root README still matches the code: the
                              counts it quotes, the sizes it quotes, and
                              whether a size names the artifact it is about
    check_section_refs         every cross-document section reference
                              points at a section that exists
    mutate_section_refs        the section-reference gate is not checking
                              air: every deliberate drift must make it fail
    check_package_claims       the packaging scripts copy files that exist,
                              and the packaging documentation's sizes and
                              log level match the build
    capability_baseline --check
                              no rule, sink pattern, source pattern,
                              checker or fact kind was lost
    linkcheck                 no broken relative link in the markdown
    gen_tool_comparison --check
                              the tool comparison document's numbers
                              still match the source
    gen_rules_overview --check
                              the rules overview's numbers still match
                              the source
    check_generated_documents    the commit as staged states the size of
                              the rule catalogue correctly: the derived
                              documents are regenerated when the catalogue
                              changes, and the gate that says so runs at
                              commit time
    mutate_generated_documents   that gate is not checking air: every
                              deliberate drift must make it fail

The generators that WRITE (gen_rules_doc, gen_rules_index) are run
afterwards, and their output is reported as a working-tree change, so
a stale generated document is visible without failing the run -- the
document is regenerated, not judged.

Exit code 0 when every gate passes, 1 otherwise.
"""
import io
import os
import subprocess
import sys

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# (label, argv, kind) -- kind "check" gates on the exit code, kind
# "regen" regenerates and reports whether the tree changed.
GATES = (
    ("format", ["python", "scripts/format.py", "--check"], "check"),
    ("gen_categories", ["python", "scripts/gen_categories.py", "--check"], "check"),
    ("gen_framework_annotations",
     ["python", "scripts/gen_framework_annotations.py", "--check"], "check"),
    ("check_framework_annotations",
     ["python", "scripts/check_framework_annotations.py"], "check"),
    ("check_catalogue_drift_numbers",
     ["python", "scripts/check_catalogue_drift_numbers.py"], "check"),
    ("check_dataflow_constraint",
     ["python", "scripts/check_dataflow_constraint.py"], "check"),
    ("check_dataflow_claims",
     ["python", "scripts/check_dataflow_claims.py"], "check"),
    ("mutate_dataflow_claims",
     ["python", "scripts/mutate_dataflow_claims.py"], "check"),
    ("check_dfaaug_claims",
     ["python", "scripts/check_dfaaug_claims.py"], "check"),
    ("mutate_dfaaug_claims",
     ["python", "scripts/mutate_dfaaug_claims.py"], "check"),
    ("check_ruleauthoring_claims",
     ["python", "scripts/check_ruleauthoring_claims.py"], "check"),
    ("mutate_ruleauthoring_claims",
     ["python", "scripts/mutate_ruleauthoring_claims.py"], "check"),
    ("check_license",
     ["python", "scripts/check_license.py"], "check"),
    ("mutate_license",
     ["python", "scripts/mutate_license.py"], "check"),
    ("mutate_rule_filter_ambiguity",
     ["python", "scripts/mutate_rule_filter_ambiguity.py"], "check"),
    ("check_juliet_report",
     ["python", "scripts/check_juliet_report.py"], "check"),
    ("check_juliet_configs",
     ["python", "scripts/check_juliet_configs.py"], "check"),
    ("mutate_juliet_configs",
     ["python", "scripts/mutate_juliet_configs.py"], "check"),
    ("check_juliet_measurement",
     ["python", "scripts/check_juliet_measurement.py"], "check"),
    ("mutate_juliet_measurement",
     ["python", "scripts/mutate_juliet_measurement.py"], "check"),
    ("check_finding_identity",
     ["python", "scripts/check_finding_identity.py"], "check"),
    ("mutate_finding_identity",
     ["python", "scripts/mutate_finding_identity.py"], "check"),
    ("check_ai_prompts",
     ["python", "scripts/check_ai_prompts.py"], "check"),
    ("mutate_ai_prompts",
     ["python", "scripts/mutate_ai_prompts.py"], "check"),
    ("check_vendor_attribution",
     ["python", "scripts/check_vendor_attribution.py"], "check"),
    ("check_yaml_duplicate_keys",
     ["python", "scripts/check_yaml_duplicate_keys.py"], "check"),
    ("mutate_vendor_attribution",
     ["python", "scripts/mutate_vendor_attribution.py"], "check"),
    ("check_test_coverage",
     ["python", "scripts/check_test_coverage.py"], "check"),
    ("mutate_test_coverage",
     ["python", "scripts/mutate_test_coverage.py"], "check"),
    ("check_imports_resolve",
     ["python", "scripts/check_imports_resolve.py"], "check"),
    ("mutate_imports_resolve",
     ["python", "scripts/mutate_imports_resolve.py"], "check"),
    ("check_support_matrix_coverage",
     ["python", "scripts/check_support_matrix_coverage.py"], "check"),
    ("check_javadoc_links",
     ["python", "scripts/check_javadoc_links.py"], "check"),
    ("check_doc_index",
     ["python", "scripts/check_doc_index.py"], "check"),
    ("check_doc_hygiene",
     ["python", "scripts/check_doc_hygiene.py"], "check"),
    ("check_doc_numbers",
     ["python", "scripts/check_doc_numbers.py"], "check"),
    ("check_doc_claims",
     ["python", "scripts/check_doc_claims.py"], "check"),
    ("check_tac_claims",
     ["python", "scripts/check_tac_claims.py"], "check"),
    ("check_cross_fn_claims",
     ["python", "scripts/check_cross_fn_claims.py"], "check"),
    ("check_environment_claims",
     ["python", "scripts/check_environment_claims.py"], "check"),
    ("check_cache_claims",
     ["python", "scripts/check_cache_claims.py"], "check"),
    ("check_style_rules_claims",
     ["python", "scripts/check_style_rules_claims.py"], "check"),
    ("check_capture_claims",
     ["python", "scripts/check_capture_claims.py"], "check"),
    ("mutate_capture_claims",
     ["python", "scripts/mutate_capture_claims.py"], "check"),
    ("check_capture_options",
     ["python", "scripts/check_capture_options.py"], "check"),
    ("mutate_capture_options",
     ["python", "scripts/mutate_capture_options.py"], "check"),
    ("check_compile_options",
     ["python", "scripts/check_compile_options.py"], "check"),
    ("mutate_compile_options",
     ["python", "scripts/mutate_compile_options.py"], "check"),
    ("check_compile_options_ecj",
     ["python", "scripts/check_compile_options_ecj.py"], "check"),
    ("mutate_compile_options_ecj",
     ["python", "scripts/mutate_compile_options_ecj.py"], "check"),
    ("check_compile_options_sjavac",
     ["python", "scripts/check_compile_options_sjavac.py"], "check"),
    ("mutate_compile_options_sjavac",
     ["python", "scripts/mutate_compile_options_sjavac.py"], "check"),
    ("check_compile_parameters",
     ["python", "scripts/check_compile_parameters.py"], "check"),
    ("mutate_compile_parameters",
     ["python", "scripts/mutate_compile_parameters.py"], "check"),
    ("check_compile_crosscheck",
     ["python", "scripts/check_compile_crosscheck.py"], "check"),
    ("mutate_compile_crosscheck",
     ["python", "scripts/mutate_compile_crosscheck.py"], "check"),
    ("check_dsl_corpus",
     ["python", "scripts/check_dsl_corpus.py"], "check"),
    ("mutate_dsl_corpus",
     ["python", "scripts/mutate_dsl_corpus.py"], "check"),
    ("mutate_deserialization_filter",
     ["python", "scripts/mutate_deserialization_filter.py"], "check"),
    ("check_rule_filter",
     ["python", "scripts/check_rule_filter.py"], "check"),
    ("mutate_rule_filter",
     ["python", "scripts/mutate_rule_filter.py"], "check"),
    ("check_i18n_docs",
     ["python", "scripts/check_i18n_docs.py"], "check"),
    ("mutate_i18n_docs",
     ["python", "scripts/mutate_i18n_docs.py"], "check"),
    ("check_readme_claims",
     ["python", "scripts/check_readme_claims.py"], "check"),
    ("check_section_refs",
     ["python", "scripts/check_section_refs.py"], "check"),
    ("mutate_section_refs",
     ["python", "scripts/mutate_section_refs.py"], "check"),
    ("check_package_claims",
     ["python", "scripts/check_package_claims.py"], "check"),
    ("capability_baseline",
     ["python", "scripts/capability_baseline.py", "--check"], "check"),
    ("gen_tool_comparison",
     ["python", "scripts/gen_tool_comparison.py", "--check"], "check"),
    ("gen_rules_overview",
     ["python", "scripts/gen_rules_overview.py", "--check"], "check"),
    ("check_generated_documents",
     ["python", "scripts/check_generated_documents.py"], "check"),
    ("mutate_generated_documents",
     ["python", "scripts/mutate_generated_documents.py"], "check"),
    ("linkcheck", ["python", ".aethercode/linkcheck.py"], "check"),
)

REGENERATORS = (
    ("gen_rules_doc", ["python", "scripts/gen_rules_doc.py"]),
    ("gen_rules_index", ["python", "scripts/gen_rules_index.py"]),
)


def python_on_path():
    """The python executable, resolved for subprocess use on Windows."""
    import shutil
    found = shutil.which("python") or shutil.which("python3")
    if not found:
        raise RuntimeError("cannot find the python executable")
    return found


def gate_env():
    """The environment every gate runs in.

    PYTHONIOENCODING=utf-8 makes each gate emit UTF-8 whatever the
    machine's code page is. Without it, a gate that prints a non-ASCII
    character emits bytes its caller cannot decode, and the failure lands
    on the caller -- which is how a gate ends up reporting a verdict it
    never measured.
    """
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def run(argv):
    cmd = [python_on_path()] + argv[1:] if argv and argv[0] == "python" else list(argv)
    proc = subprocess.run(cmd, cwd=REPO, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", env=gate_env())
    return proc.returncode, proc.stdout + proc.stderr


def main():
    failures = []

    print("=== gates ===")
    for label, argv, kind in GATES:
        code, output = run(argv)
        if code == 0:
            print("  PASS  %s" % label)
        else:
            print("  FAIL  %s (exit %d)" % (label, code))
            failures.append(label)
            for line in output.splitlines()[-25:]:
                print("        %s" % line)

    print()
    print("=== regenerated documents ===")
    before = subprocess.run(["git", "status", "--porcelain", "docs/"], cwd=REPO,
                            capture_output=True, text=True, encoding="utf-8",
                            errors="replace").stdout
    for label, argv in REGENERATORS:
        code, output = run(argv)
        if code != 0:
            print("  FAIL  %s (exit %d)" % (label, code))
            failures.append(label)
            for line in output.splitlines()[-15:]:
                print("        %s" % line)
            continue
        print("  OK    %s" % label)
    after = subprocess.run(["git", "status", "--porcelain", "docs/"], cwd=REPO,
                           capture_output=True, text=True, encoding="utf-8",
                           errors="replace").stdout
    if after != before:
        print()
        print("  the regenerated documents differ from the committed ones:")
        for line in after.splitlines():
            print("    %s" % line)
        print("  commit the regenerated documents, or the next run will report them again.")
    else:
        print("  the regenerated documents match the committed ones.")

    print()
    if failures:
        print("FAILED: %d gate(s) did not pass: %s" % (len(failures), ", ".join(failures)))
        return 1
    print("OK: every gate passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
