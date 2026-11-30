# CWEFT: CWE-aware Evaluation of Free-text vs. Typed Prompts

CWEFT is a controlled ablation study. It tests whether the *format* of vulnerability
repair knowledge given to an LLM (free-text prose vs. a typed schema) changes repair
quality when the underlying content is held constant.

The repository has the full pipeline: subset derivation, prompt construction, patch
generation across three frontier LLMs, a reproducible Docker-based evaluation harness,
and the complete results.

## Research questions

- **RQ1.** Does enriching prompts with vulnerability-type-specific fix knowledge improve
  patch quality over an unenriched baseline?
- **RQ2 (central).** Does the representational format (free-text vs. typed schema) of that
  knowledge change patch quality when content is held constant?
- **RQ3.** How does single-shot LLM repair compare across models?
- **RQ4.** Under a multi-level trustworthiness hierarchy, what are the dominant failure
  modes, and where do they concentrate?

## Experimental design

Four prompt conditions, set up as an ablation where each one adds a single factor over the
previous:

| Level | Content |
|-------|---------|
| L1 | Vulnerable code only (baseline) |
| L2 | + CWE name and description |
| L3a | + free-text prose fix guidance |
| L3b | + the same guidance as a 4-field typed schema (Root Cause, Canonical Repair, Constraints, What to Avoid) |

L3a and L3b carry identical underlying knowledge, drawn from APR4Vul's mined fix patterns.
They differ only in form, which is what isolates format from content.

Three models, one per lab, for external validity: `claude-sonnet-4-5`, `gpt-5`,
`gemini-2.5-pro`.

Trustworthiness levels for classifying each output, adapted from APR4Vul:

| Level | Meaning |
|-------|---------|
| L0 | Patch does not compile |
| L1 | Compiles, but the PoV test still fails (vulnerability not fixed) |
| L2 | PoV test passes, but other tests regress |
| L3 | PoV test passes and all tests pass (correct fix) |

Scale: 42 vulnerabilities x 4 prompt levels x 3 models = 504 cells.

## Dataset and subset derivation

We draw from [Vul4J](https://github.com/tuhh-softsec/vul4j), a benchmark of real,
reproducible Java CVEs. The 42-vulnerability subset comes from applying four filters in
order:

1. Reproducibility filter. Keep vulnerabilities Vul4J marks as reproducible.
2. Single-file filter. Keep vulnerabilities whose human patch touches one file, which the
   single-file repair scope requires.
3. CWE-mapping filter. Drop entries without a CWE label, since the L2/L3a/L3b conditions
   cannot be built without one.
4. Buildability filter. Drop entries whose vulnerable revision does not build cleanly in
   our evaluation container with no patch applied. This removed VUL4J-15, VUL4J-23,
   VUL4J-35, and VUL4J-39. The Vul4J maintainers' own reproduction status already flags the
   first three as non-compilable or needing manual modification. The fourth is marked
   reproducible upstream but still fails to build in our environment.

The final subset has 42 vulnerabilities spanning 17 CWE classes.

## Grading environment

Every container that compiles or tests a patch runs with `--network none`. A
test that reaches the internet otherwise turns a network outage, a rate limit or
a DNS hiccup into a verdict about a patch: the same patch can be graded L3 on
one run and L2 on the next. With no network such a test fails the same way in
every run, so the judged-set construction below excludes it once, at baseline
time, instead of letting it decide a cell. The container's own name is mapped to
`127.0.0.1`, because `--network none` otherwise leaves no `/etc/hosts` entry for
it and anything that serves from inside the container dies on
`InetAddress.getLocalHost()`. That mapping reaches nothing: there is still no
interface, no DNS and no route off the container.

A patch is judged against the entry's *judged set*: the tests that pass in all
three runs of the human reference fix, with the PoV test excluded. Tests that
fail or flake under the reference fix cannot distinguish a good patch from a bad
one, so they are not allowed to. Across the subset the judged set holds 37,671
tests.

Of the 42 entries, 39 have a judged set and are graded. Three do not:

| Entry | Status | Why |
| --- | --- | --- |
| VUL4J-2 | `no_judged_set` | No test passes in all three reference-fix runs. |
| VUL4J-62 | `pov_not_found` | Its PoV is an LDAP integration test that is not among the tests the build runs. |
| VUL4J-36 | `compile_failed_original` | Its build downloads nine NER models whose upstream URLs are gone; see [data/vul4j/VUL4J36.md](data/vul4j/VUL4J36.md). |

The first two predate network isolation and are unaffected by it. VUL4J-36 was
recorded `ok` by an earlier networked baseline, but that build had silently
written HTML error pages in place of all nine models, so its figures were never
usable; isolation made the breakage visible rather than causing it.

## Repository layout

```
cweft/
├── config.py          # Subset, models, prompt levels, paths, container settings
├── vuln_data.py       # Vul4J integration: checkout, file paths, PoV test extraction
├── schemas.py         # Per-CWE repair knowledge (prose for L3a + schema for L3b)
├── prompts.py         # Builds the four prompt variants from a shared scaffold
├── models.py          # Unified call_model() wrapper for the three LLM providers
├── generate.py        # Patch-generation loop (resumable; caches per-cell logs)
├── evaluate.py        # Apply, compile, test, classify into L0-L3 (resumable)
├── analyze.py         # Produces all paper tables + McNemar test for L3a vs L3b
├── monitor.py         # Live progress dashboard (read-only; safe to run alongside)
├── spotcheck.py       # Inspect a single cell: LLM patch vs. human patch + verdict
├── logs/
│   ├── published/      # Frozen per-call logs of the published 504: do not edit
│   └── ...             # Written by generate.py for new runs (not committed)
├── results/
│   ├── published/      # Frozen published run: do not edit
│   │   ├── results.csv # All 504 per-cell outcomes (the headline data)
│   │   └── ...         # analysis_summary.txt, mcnemar.txt, table_*.csv
│   ├── archive/        # Retired files (results_patcheval.csv: the 2026-10-14 oracle check)
│   └── results.csv     # Written by evaluate.py for new runs
├── requirements.txt
├── .env.example        # Copy to .env and add your API keys
└── README.md
```

## Setup

### Prerequisites

- Linux, or WSL2 on Windows. Developed and run on Ubuntu under WSL2 (Windows
  Subsystem for Linux). The harness shells out to `docker exec` and assumes a
  Unix-style shell, so native Windows (PowerShell/cmd) is not supported.
- Python 3.10+
- Docker, with the Vul4J "all-dependencies" image:

```bash
  docker pull bqcuongas/vul4j:alldeps
  docker run -d --name vul4j-alldeps bqcuongas/vul4j:alldeps tail -f /dev/null
```

  This pre-cached image is needed because public Maven mirrors changed in 2023 and a
  vanilla Vul4J checkout no longer resolves all dependencies.

### Install

```bash
python -m venv cweft-venv
source cweft-venv/bin/activate
pip install -r requirements.txt
cp .env.example .env        # then edit .env and add your three API keys
```

## Reproduce

```bash
# 0. Sanity-check the configuration (prints subset size, cell count)
python config.py

# 1. Generate patches (resumable; skips cells already logged)
python generate.py --temperature 1.0

# 2. Evaluate every patch in the Docker harness (resumable; writes results/t1.0/r1/results.csv)
python evaluate.py --temperature 1.0

# 3. Produce all tables + statistics for that run
python analyze.py --results results/t1.0/r1/results.csv

# Optional: live progress while (1) or (2) runs, in a second terminal
python monitor.py
```

The open-weight models run on the LEYLAK cluster through vLLM. Setup, single jobs and the
main run (`leylak/submit_main.sh`) are described in [leylak/README.md](leylak/README.md).

Generation and evaluation are both resumable. Cells whose artifact already exists are
skipped, so partial re-runs do not re-incur API cost or recompute.

`analyze.py`, `spotcheck.py` and `l0_triage.py` read the published 504 in
`results/published/results.csv` by default. Pass `--results` to point them at a new run.

To inspect any single cell, for example to verify a verdict:

```bash
python spotcheck.py VUL4J-45 L2 gemini
python spotcheck.py --list-l3        # list all correct-fix cells
```

## Results summary

Over 504 cells, error-free and fully classified:

- Overall: L0 22.8%, L1 54.6%, L2 6.2%, L3 16.5% (compile rate 77.2%).
- RQ2 (headline): L3a and L3b reach the same 16.7% L3 rate. A McNemar test on the paired
  L3a-vs-L3b outcomes shows no detectable difference at this scale (pooled p = 1.0), so we
  find no measurable effect of prompt format once content is held constant.
- Naming the CWE (L2, 19.8%) beats both elaborate-enrichment conditions (L3a/L3b, 16.7%)
  and the baseline (L1, 12.7%).
- Repair rate tracks CWE specificity: concrete classes such as CWE-74 injection are
  repaired far more often than abstract ones such as CWE-20 input validation.

See `results/published/` for the full tables.

## Citing

A `CITATION.cff` will be added on acceptance. Until then, please cite the artifact's
archived release (see the Data Availability statement in the paper).

## License

Apache-2.0. See [LICENSE](LICENSE).
