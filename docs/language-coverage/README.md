# Language coverage harness

This directory measures **what the analysis reaches in each language it
supports**: which capability works there, which rule family works there, and
which of them do not. The result is the coverage matrix in
[docs/tech/LANGUAGE-COVERAGE.md](../docs/tech/LANGUAGE-COVERAGE.md) (English)
and [docs/zh/tech/LANGUAGE-COVERAGE.md](../docs/zh/tech/LANGUAGE-COVERAGE.md)
(Chinese).

## What is in here

| Path | What it is |
|---|---|
| `scripts/cases_spec.py` | the twenty-four cases, shared by every language: the capability each one exercises, the rule family it targets, and what the engine is expected to do |
| `scripts/corpus.py` | the manifest each language writes: which rule a case expects, and which rules do not exist for that language |
| `scripts/naming.py` | the per-case renaming and the command-sink spelling each language's front end can actually name |
| `scripts/gen_*.py` | the generators: one case file per case, all of them in one directory |
| `scripts/bench.py` | the bench: it runs the scan and prints the matrix |
| `scripts/make_cve_manifest.py` | the manifest of the real-world samples, written from OSV's own records |

The corpus is **generated, not stored**. The generated sources are
measurement material, so they live outside the repository and are written by
`gen_all.py`.

## Running it

```bash
# where the corpus and the results go (default: docs/language-coverage/work)
export PLUMB_COVERAGE_WORK=/tmp/plumb-coverage

# write the twenty-four cases of every language
python docs/language-coverage/scripts/gen_all.py

# measure them; the jar is the analysis build
python docs/language-coverage/scripts/bench.py /path/to/plumb.jar java kotlin scala \
    python php ts js arkts go csharp
```

The bench prints one line per case and ends with the matrix, and it writes
`summary.json` into the work directory.

## What the bench measures, and what it refuses to measure

A case gets one of four verdicts:

- **hit** -- the expected rule fired;
- **missed** -- the file was analysed and the rule did not fire;
- **not applicable** -- the catalogue has no rule of that family for that
  language, so there is nothing to fire;
- **not analysed** -- the front end could not read the file, so no verdict
  about the rule can be drawn.

The last verdict exists because a file that was never read and a file that
was read and found clean look the same in the findings. Counting the second
as a pass would turn a broken corpus into a green row, which is how the
first round of this measurement went wrong: nineteen PHP cases declared the
same top-level function, the analysis kept the last one, and the cases that
"passed" had not been analysed at all.

## The real-world samples

`make_cve_manifest.py` writes one `manifest.tsv` per language for the
real-world samples: the CVE, the project, the fix commit, the files, the
CWE and the summary, all of them read from OSV's own record. The upstream
sources themselves are **not** committed: they are third-party code, and the
fix commit in the manifest pins the exact state to fetch.
