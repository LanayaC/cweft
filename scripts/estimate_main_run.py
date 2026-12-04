"""
Cells and GPU hours for the main open-weight run, from the pilot's speeds.

One job is one (model, temperature, repetition): every vulnerability in
data/main_run_vulns.txt at L1 L2 L3a L3b. The estimate, per model:

  1. Speed. The pilot (logs/pilot/<model>/t0.0/r1/, 36 cells, one at a time)
     gives output tokens per second of request time, and characters per output
     token from the responses.
  2. Work. Each response is the whole file again, so a cell's output is about
     the file's length (x OUTPUT_GROWTH) in that model's tokens, capped at what
     the 64k window leaves after the prompt. Checked on the pilot itself: this
     predicts its output tokens to within a few percent.
  3. Hours at concurrency 1 = work / speed. Hours at concurrency 8 = that
     divided by --speedup, which is an ASSUMPTION: every pilot cell ran
     sequentially, so no batched speed has been measured. The default, 2, is
     below what the first main-run jobs allow: granite-8b did not finish in
     3 hours on the shared card, so its gain there was under about 2.5.
  4. Time limit = hours at concurrency 8 x (1 + --margin) + START_UP_H for
     loading the model + GPU_WAIT_H, the longest run_model.sbatch waits for
     room on the card (its --gpu-wait), rounded up to 15 minutes and capped at
     the partition's 12 hours.
  5. "gain for 12 h": the least speed-up with which one job still finishes
     inside the 12-hour cap after a full GPU wait. A model whose gain is
     likely to be below it will time out; resubmitting continues the job.

    python scripts/estimate_main_run.py
    python scripts/estimate_main_run.py --speedup 3 --margin 0.5

The pilot logs are not in git; this runs where logs/pilot/ was copied back.
"""

import argparse
import glob
import json
import math
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from config import PROMPT_LEVELS  # noqa: E402
from vuln_data import get_vuln_payload  # noqa: E402

LIST = PROJECT_ROOT / "data" / "main_run_vulns.txt"
PILOT = {                       # model key -> its pilot folder under logs/pilot/
    "granite-8b-bf16":  "granite8b",
    "gemma-12b-bf16":   "gemma12b",
    "granite-30b-bf16": "granite30b",
    "gemma-31b-bf16":   "gemma31b",
}
TEMPERATURES, REPETITIONS = 3, 3
WINDOW, MARGIN_TOKENS, PROMPT_SCAFFOLD_TOKENS = 65536, 64, 700
OUTPUT_GROWTH = 1.02            # median response/file length in the pilot
START_UP_H = 0.25               # loading the model and compiling, per job
GPU_WAIT_H = 1.0                # run_model.sbatch's --gpu-wait default, 3600 s
PARTITION_CAP_H = 12.0


def pilot_speed(folder: str):
    """(output tokens per second, characters per output token, request seconds, cells)."""
    rows = [json.loads(Path(f).read_text(encoding="utf-8"))
            for f in glob.glob(str(PROJECT_ROOT / "logs" / "pilot" / folder / "t0.0" / "r1" / "**" / "*.json"),
                               recursive=True)]
    if not rows:
        sys.exit(f"no pilot logs in logs/pilot/{folder}/t0.0/r1/")
    out = sum(r["usage"]["output_tokens"] for r in rows)
    secs = sum(r["usage"]["latency_s"] for r in rows)
    chars = sum(len(r.get("response") or "") for r in rows)
    return out / secs, chars / out, secs, len(rows)


def cell_tokens(file_chars: int, chars_per_token: float) -> float:
    """Expected output tokens of one cell: the file again, within the window."""
    want = file_chars * OUTPUT_GROWTH / chars_per_token
    room = WINDOW - MARGIN_TOKENS - (file_chars / chars_per_token + PROMPT_SCAFFOLD_TOKENS)
    return max(0.0, min(want, room))


def hhmm(hours: float) -> str:
    minutes = int(round(hours * 60))
    return f"{minutes // 60:02d}:{minutes % 60:02d}:00"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--speedup", type=float, default=2.0,
                    help="assumed throughput gain of concurrency 8 over 1 on the shared "
                         "card (default 2)")
    ap.add_argument("--margin", type=float, default=0.5,
                    help="added to the estimate for the time limit (default 0.5 = +50%%)")
    args = ap.parse_args()

    vulns = [ln.split("#", 1)[0].strip() for ln in LIST.read_text(encoding="utf-8").splitlines()]
    vulns = [v for v in vulns if v]
    file_chars = {v: len(get_vuln_payload(v)["primary_content"]) for v in vulns}
    cells_job = len(vulns) * len(PROMPT_LEVELS)
    jobs_model = TEMPERATURES * REPETITIONS

    print(f"{len(vulns)} vulnerabilities x {len(PROMPT_LEVELS)} levels = {cells_job} cells per job; "
          f"{jobs_model} jobs per model = {cells_job * jobs_model} cells per model")
    print(f"concurrency-8 speed-up assumed: x{args.speedup:g} (not measured); margin +{args.margin:.0%}; "
          f"plus {START_UP_H:g} h to load and up to {GPU_WAIT_H:g} h waiting for the card\n")
    print(f"{'model':18s} {'pilot tok/s':>11s} {'Mtok/job':>8s} {'h/job c1':>8s} {'h/job c8':>8s} "
          f"{'limit':>8s} {'h/model c8':>10s} {'gain for 12 h':>13s}")
    total = 0.0
    for model, folder in PILOT.items():
        rate, cpt, _, _ = pilot_speed(folder)
        tokens = len(PROMPT_LEVELS) * sum(cell_tokens(c, cpt) for c in file_chars.values())
        h1 = tokens / rate / 3600
        h8 = h1 / args.speedup
        limit_h = min(PARTITION_CAP_H,
                      math.ceil((h8 * (1 + args.margin) + START_UP_H + GPU_WAIT_H) * 4) / 4)
        capped = " (capped)" if limit_h == PARTITION_CAP_H else ""
        need = h1 / (PARTITION_CAP_H - START_UP_H - GPU_WAIT_H)
        total += h8 * jobs_model
        print(f"{model:18s} {rate:11.1f} {tokens / 1e6:8.2f} {h1:8.1f} {h8:8.1f} "
              f"{hhmm(limit_h):>8s} {h8 * jobs_model:10.1f} {'x' + format(need, '.2f'):>13s}{capped}")
    print(f"\nall four models at concurrency 8: {total:.0f} GPU hours "
          f"({total / 2:.0f} h of wall time on two cards)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
