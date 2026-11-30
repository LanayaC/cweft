"""
The main open-weight run: its vulnerability list (scripts/main_run_vulns.py),
generate.py --vulns-file, and the chain that leylak/submit_main.sh submits.

The submit script is run for real under bash, with --dry-run or a stub sbatch
that hands out job ids and records its arguments. Skipped where no bash is
found (on Windows: Git Bash; WSL's bash would see other paths).
"""

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))
sys.path.insert(0, str(PROJECT_ROOT / "scripts"))

import generate  # noqa: E402
import main_run_vulns as mrv  # noqa: E402
from config import DATASETS  # noqa: E402

MODELS = ["granite-8b-bf16", "gemma-12b-bf16", "granite-30b-bf16", "gemma-31b-bf16"]


# ── the list ──────────────────────────────────────────────────────────────

def test_the_committed_list_matches_the_baselines():
    included, _, _ = mrv.select()
    assert mrv.OUT.read_text(encoding="utf-8") == mrv.render(included)


def test_the_list_counts_and_exclusions():
    included, excluded, _ = mrv.select()
    assert sum(v.startswith("VUL4J-") for v in included) == 41
    assert len(included) - 41 == 107
    assert [v for v, _ in excluded["vul4j"]] == ["VUL4J-36"]
    assert sorted(v for v, _ in excluded["patcheval"]) == ["CVE-2019-7539", "CVE-2020-10691"]
    # Vul4J first, then PatchEval, each in its dataset's order
    assert included == [v for v in DATASETS["all"] if v in set(included)]


def test_vul4j_rule_is_the_original_compiling():
    assert mrv.vul4j_reason(None)
    assert mrv.vul4j_reason({"status": "compile_failed_original", "phase": "original"})
    # no judged set, or no PoV, still leaves L0/L1 gradable
    assert mrv.vul4j_reason({"status": "no_judged_set", "original_run": {}}) == ""
    assert mrv.vul4j_reason({"status": "pov_not_found", "original_run": {}}) == ""


def test_patcheval_rule_is_a_validated_l0_check():
    good = {"passes_on_original": True, "fails_on_broken_copy": True}
    assert mrv.patcheval_reason({"status": "setup_failed", "phase": "poc", "l0": good}) == ""
    assert mrv.patcheval_reason({"status": "setup_failed", "phase": "l0"})
    assert mrv.patcheval_reason({"status": "ok", "l0": {**good, "fails_on_broken_copy": False}})
    assert mrv.patcheval_reason(None)


# ── generate.py --vulns-file ─────────────────────────────────────────────

def test_read_vulns_file(tmp_path):
    p = tmp_path / "list.txt"
    p.write_text("# header\nVUL4J-1\n\n  CVE-2022-1992  # a comment\nVUL4J-1\n", encoding="utf-8")
    assert generate.read_vulns_file(p) == ["VUL4J-1", "CVE-2022-1992", "VUL4J-1"]


@pytest.mark.parametrize("text, message", [
    ("# nothing\n\n", "lists no vulnerabilities"),
    ("VUL4J-1\nVUL4J-99999\n", "VUL4J-99999"),
])
def test_read_vulns_file_refuses(tmp_path, text, message):
    p = tmp_path / "list.txt"
    p.write_text(text, encoding="utf-8")
    with pytest.raises(ValueError, match=message):
        generate.read_vulns_file(p)


def _run_generate(monkeypatch, tmp_path, *args):
    monkeypatch.setattr(sys, "argv", ["generate.py", "--dry-run", "--temperature", "0",
                                      "--models", "granite-8b-bf16", "--levels", "L1",
                                      "--logs-dir", str(tmp_path / "logs"), *args])
    generate.main()


def test_generate_reads_the_main_list(monkeypatch, tmp_path, capsys):
    _run_generate(monkeypatch, tmp_path, "--vulns-file", str(mrv.OUT))
    assert "Plan: 148 cells" in capsys.readouterr().out


def test_vulns_and_vulns_file_are_exclusive(monkeypatch, tmp_path):
    with pytest.raises(SystemExit):
        _run_generate(monkeypatch, tmp_path, "--vulns", "VUL4J-1", "--vulns-file", str(mrv.OUT))


def test_a_missing_vulns_file_stops_the_run(monkeypatch, tmp_path):
    with pytest.raises(SystemExit):
        _run_generate(monkeypatch, tmp_path, "--vulns-file", str(tmp_path / "nope.txt"))


# ── leylak/submit_main.sh ────────────────────────────────────────────────

def _bash():
    if sys.platform == "win32":
        for p in (r"C:\Program Files\Git\bin\bash.exe", r"C:\Program Files\Git\usr\bin\bash.exe"):
            if Path(p).exists():
                return p
        return None
    return shutil.which("bash")


BASH = _bash()
needs_bash = pytest.mark.skipif(BASH is None, reason="no bash to run leylak/submit_main.sh")
SCRIPT = "leylak/submit_main.sh"

STUB = """#!/bin/bash
f="$STUB_DIR/count"; n=$(( $(cat "$f" 2>/dev/null || echo 500) + 1 )); echo $n > "$f"
echo "CVD=$CUDA_VISIBLE_DEVICES $*" >> "$STUB_DIR/calls"
[[ -n "${FAIL_AT:-}" && "$n" == "$FAIL_AT" ]] && { echo "sbatch: error: refused" >&2; exit 1; }
echo "$n;leylak"
"""


def submit(*args, stub_dir=None, env=None):
    e = dict(os.environ, **(env or {}))
    if stub_dir is not None:
        e["STUB_DIR"] = str(stub_dir).replace("\\", "/")
        e["PATH"] = f"{stub_dir}{os.pathsep}{e['PATH']}"
    return subprocess.run([BASH, SCRIPT, *args], cwd=PROJECT_ROOT, env=e,
                          capture_output=True, text=True, timeout=60)


@pytest.fixture
def stub(tmp_path):
    p = tmp_path / "sbatch"
    p.write_text(STUB, encoding="utf-8", newline="\n")
    p.chmod(0o755)
    return tmp_path


def _commands(out: str):
    return [ln for ln in out.splitlines() if ln.startswith("CUDA_VISIBLE_DEVICES=")]


@needs_bash
def test_dry_run_prints_the_whole_chain_in_order():
    r = submit("--card", "1", "--port", "8001", "--dry-run")
    assert r.returncode == 0, r.stderr
    cmds = _commands(r.stdout)
    assert len(cmds) == 4 * 3 * 3
    expected = [(m, t, rep) for m in MODELS for t in ("0.0", "0.5", "1.0") for rep in "123"]
    for i, (cmd, (model, t, rep)) in enumerate(zip(cmds, expected), start=1):
        assert cmd.startswith("CUDA_VISIBLE_DEVICES=1 sbatch --parsable ")
        assert f" leylak/run_model.sbatch {model} --port 8001 --max-model-len 65536 -- " in cmd
        assert (f"--vulns-file data/main_run_vulns.txt --levels L1 L2 L3a L3b "
                f"--temperature {t} --repetition {rep} --concurrency 8 "
                f"--logs-dir logs/main/{model}") in cmd
        if i == 1:
            assert "--dependency" not in cmd
        else:
            assert f"--dependency=afterany:<job{i - 1}>" in cmd
    assert "--time=03:15:00" in cmds[0] and "--time=12:00:00" in cmds[-1]


@needs_bash
def test_models_keep_the_design_order_and_subsets_apply():
    r = submit("--card", "0", "--port", "8000", "--dry-run", "--models", MODELS[3], MODELS[0],
               "--temperatures", "1", "--repetitions", "2", "--after", "77", "--time", "04:00:00")
    assert r.returncode == 0, r.stderr
    cmds = _commands(r.stdout)
    assert len(cmds) == 2
    assert f"run_model.sbatch {MODELS[0]} " in cmds[0] and f"run_model.sbatch {MODELS[3]} " in cmds[1]
    assert "--dependency=afterany:77 " in cmds[0]
    assert all("--temperature 1.0 --repetition 2 " in c and "--time=04:00:00" in c for c in cmds)


@needs_bash
def test_submits_a_chain_and_prints_the_job_ids(stub):
    r = submit("--card", "0", "--port", "8000", "--models", MODELS[1], stub_dir=stub)
    assert r.returncode == 0, r.stderr
    calls = (stub / "calls").read_text().splitlines()
    assert len(calls) == 9
    assert all(c.startswith("CVD=0 --parsable ") for c in calls)
    assert "--dependency" not in calls[0]
    for i in range(1, 9):
        assert f"--dependency=afterany:{500 + i} " in calls[i]
    assert "Job IDs: " + " ".join(str(501 + i) for i in range(9)) in r.stdout


@needs_bash
def test_a_refused_submission_stops_the_chain(stub):
    r = submit("--card", "0", "--port", "8000", "--models", MODELS[0], stub_dir=stub,
               env={"FAIL_AT": "503"})
    assert r.returncode == 1
    assert len((stub / "calls").read_text().splitlines()) == 3
    assert "Already submitted: 501 502" in r.stderr


@needs_bash
@pytest.mark.parametrize("args, message", [
    (["--port", "8000"], "--card is required"),
    (["--card", "0"], "--port is required"),
    (["--card", "0,1", "--port", "8000"], "one card number"),
    (["--card", "0", "--port", "80"], "1024 to 65535"),
    (["--card", "0", "--port", "8000", "--models", "gemma-7b"], "unknown model"),
    (["--card", "0", "--port", "8000", "--temperatures", "0.7"], "unknown temperature"),
    (["--card", "0", "--port", "8000", "--repetitions", "4"], "unknown repetition"),
    (["--card", "0", "--port", "8000", "--time", "12:30:00"], "12 h cap"),
    (["--card", "0", "--port", "8000", "--after", "x"], "numeric job id"),
])
def test_bad_arguments_are_refused(args, message):
    r = submit(*args, "--dry-run")
    assert r.returncode == 2
    assert message in r.stderr
