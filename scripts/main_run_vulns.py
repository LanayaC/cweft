"""
The vulnerability list for the main open-weight runs: data/main_run_vulns.txt.

An entry is in the list when its baseline shows it can be graded at least at
L0/L1, that is, when the L0 check is known to work on it:

  Vul4J      the vulnerable original compiled offline in the baseline
             (the entry has an `original_run`)
  PatchEval  the baseline's L0 check passed on the original file and failed on
             a deliberately broken copy (`l0.passes_on_original` and
             `l0.fails_on_broken_copy`)

Entries whose baseline is not `ok` but passed that check are kept. Their cells
can be told apart at L0/L1 (and further where the PoV works), even though
evaluate.py does not yet grade them: generating them now costs a little GPU
time and saves a second run if a partial grade is wanted later.

    python scripts/main_run_vulns.py            # write the list, print the report
    python scripts/main_run_vulns.py --check    # exit 1 if the file is out of date

The order is config.SUBSET then config.PATCHEVAL_SUBSET, as `--dataset all`.
"""

import argparse
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from config import PATCHEVAL_SUBSET, SUBSET  # noqa: E402

OUT = PROJECT_ROOT / "data" / "main_run_vulns.txt"
VUL4J_BASELINE = PROJECT_ROOT / "data" / "vul4j" / "baseline.json"
PATCHEVAL_BASELINE = PROJECT_ROOT / "data" / "patcheval" / "baseline.json"


def _entries(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8")).get("entries") or {}


def vul4j_reason(entry) -> str:
    """Why this Vul4J entry cannot be graded even at L0/L1, or "" when it can."""
    if not entry:
        return "not in data/vul4j/baseline.json"
    if "original_run" not in entry:
        msg = (entry.get("message") or "").splitlines()[0][:120] if entry.get("message") else ""
        return (f"baseline status {entry.get('status')!r} at phase {entry.get('phase')!r}: "
                f"the original does not compile offline" + (f" ({msg})" if msg else ""))
    return ""


def patcheval_reason(entry) -> str:
    """Why this PatchEval entry cannot be graded even at L0/L1, or "" when it can."""
    if not entry:
        return "not in data/patcheval/baseline.json"
    l0 = entry.get("l0") or {}
    if l0.get("passes_on_original") and l0.get("fails_on_broken_copy"):
        return ""
    problem = str(entry.get("problem") or "").splitlines()[0][:160] if entry.get("problem") else ""
    return (f"baseline status {entry.get('status')!r} at phase {entry.get('phase')!r}, "
            f"before the L0 check was validated" + (f": {problem}" if problem else ""))


def ceiling(dataset: str, entry: dict) -> str:
    """The highest rung the baseline lets a grade reach, for the report."""
    if entry.get("status") == "ok":
        return "L3"
    if dataset == "vul4j":
        return "L2 (PoV works, no judged set)" if entry.get("pov") else "L1 (no PoV)"
    return "L2 (PoC works, no judged set)" if entry.get("phase") in ("test_plan", "runs", "judge", "done") \
        else "L1 (PoC unusable)"


def select():
    """(included ids in run order, {dataset: [(id, reason)]}, {id: ceiling})."""
    v4, pe = _entries(VUL4J_BASELINE), _entries(PATCHEVAL_BASELINE)
    included, excluded, ceilings = [], {"vul4j": [], "patcheval": []}, {}
    for dataset, ids, entries, why in (("vul4j", SUBSET, v4, vul4j_reason),
                                       ("patcheval", PATCHEVAL_SUBSET, pe, patcheval_reason)):
        for vid in ids:
            reason = why(entries.get(vid))
            if reason:
                excluded[dataset].append((vid, reason))
            else:
                included.append(vid)
                ceilings[vid] = ceiling(dataset, entries[vid])
    return included, excluded, ceilings


def render(included) -> str:
    n_v = sum(v.startswith("VUL4J-") for v in included)
    header = [
        "# Main open-weight run: every vulnerability gradable at least at L0/L1",
        "# under data/vul4j/baseline.json and data/patcheval/baseline.json.",
        "# Written by scripts/main_run_vulns.py; do not edit by hand.",
        f"# {len(included)} entries: {n_v} Vul4J, {len(included) - n_v} PatchEval.",
    ]
    return "\n".join(header + included) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--check", action="store_true",
                    help="exit 1 if data/main_run_vulns.txt differs from the baselines")
    args = ap.parse_args()

    included, excluded, ceilings = select()
    text = render(included)
    if args.check:
        current = OUT.read_text(encoding="utf-8") if OUT.exists() else ""
        if current != text:
            print(f"{OUT} is out of date; run python scripts/main_run_vulns.py")
            return 1
        print(f"{OUT} is up to date ({len(included)} entries)")
        return 0

    OUT.write_text(text, encoding="utf-8", newline="\n")
    for dataset, ids in (("Vul4J", SUBSET), ("PatchEval", PATCHEVAL_SUBSET)):
        key = dataset.lower()
        kept = [v for v in included if v in set(ids)]
        full = sum(ceilings[v] == "L3" for v in kept)
        print(f"{dataset}: {len(kept)} of {len(ids)} included "
              f"({full} gradable to L3, {len(kept) - full} capped lower); "
              f"{len(excluded[key])} excluded")
        for vid in kept:
            if ceilings[vid] != "L3":
                print(f"    capped  {vid}: up to {ceilings[vid]}")
        for vid, reason in excluded[key]:
            print(f"    EXCLUDED {vid}: {reason}")
    print(f"Wrote {OUT.relative_to(PROJECT_ROOT)} ({len(included)} entries)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
