"""
The vulnerability list for the main open-weight runs: data/main_run_vulns.txt.

An entry is in the list exactly when the grader scores it today, i.e. when its
baseline is fully gradable (L0 to L3):

  Vul4J      evaluate.refusal(entry) is empty: status `ok`, PoV tests, judged set
  PatchEval  patcheval_eval.refusal(entry) is empty: status `ok`, judged set,
             image digest and test command recorded

The graders' own checks are used, not a copy of them, so the list cannot drift
from what evaluate.py will accept.

    python scripts/main_run_vulns.py            # write the list, print the report
    python scripts/main_run_vulns.py --check    # exit 1 if the file is out of date

The order is config.SUBSET then config.PATCHEVAL_SUBSET, as `--dataset all`.
"""

import argparse
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import evaluate  # noqa: E402
import patcheval_eval  # noqa: E402
from config import PATCHEVAL_SUBSET, SUBSET  # noqa: E402

OUT = PROJECT_ROOT / "data" / "main_run_vulns.txt"
DETAIL_CHARS = 140


def _detail(entry) -> str:
    """The baseline's own account of what went wrong: phase and first line of its message."""
    if not entry:
        return ""
    text = str(entry.get("message") or entry.get("problem") or "").strip()
    first = text.splitlines()[0][:DETAIL_CHARS] if text else ""
    return f"at phase {entry.get('phase')!r}" + (f": {first}" if first else "")


def reason(dataset: str, entry) -> str:
    """Why the grader will not score this entry, or "" when it will."""
    why = evaluate.refusal(entry) if dataset == "vul4j" else patcheval_eval.refusal(entry)
    if not why:
        return ""
    detail = _detail(entry)
    return f"{why} ({detail})" if detail else why


def select():
    """(included ids in run order, {dataset: [(id, reason)]})."""
    baselines = {"vul4j": evaluate.load_baseline(), "patcheval": patcheval_eval.load_baseline()}
    included, excluded = [], {"vul4j": [], "patcheval": []}
    for dataset, ids in (("vul4j", SUBSET), ("patcheval", PATCHEVAL_SUBSET)):
        for vid in ids:
            why = reason(dataset, baselines[dataset].get(vid))
            if why:
                excluded[dataset].append((vid, why))
            else:
                included.append(vid)
    return included, excluded


def render(included) -> str:
    n_v = sum(v.startswith("VUL4J-") for v in included)
    header = [
        "# Main open-weight run: every vulnerability the grader scores today (L0-L3),",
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

    included, excluded = select()
    text = render(included)
    if args.check:
        current = OUT.read_text(encoding="utf-8") if OUT.exists() else ""
        if current != text:
            print(f"{OUT} is out of date; run python scripts/main_run_vulns.py")
            return 1
        print(f"{OUT} is up to date ({len(included)} entries)")
        return 0

    OUT.write_text(text, encoding="utf-8", newline="\n")
    for name, key, ids in (("Vul4J", "vul4j", SUBSET), ("PatchEval", "patcheval", PATCHEVAL_SUBSET)):
        kept = sum(v in set(ids) for v in included)
        print(f"{name}: {kept} of {len(ids)} included; {len(excluded[key])} excluded")
        for vid, why in excluded[key]:
            print(f"    EXCLUDED {vid}: {why}")
    print(f"Wrote {OUT.relative_to(PROJECT_ROOT)} ({len(included)} entries)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
