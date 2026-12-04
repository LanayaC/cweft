"""
leylak/run_model.sbatch waiting for room on a shared card.

The script is run for real under bash, end to end, with stubs for the three
programs LEYLAK provides: nvidia-smi (reports the free memory a test asks for),
vllm (refuses for lack of memory, fails otherwise, or serves /v1/models from a
tiny Python server) and setsid. generate.py runs for real with --dry-run.
Skipped where no bash is found (on Windows: Git Bash).
"""

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from config import VLLM_MODELS  # noqa: E402
from test_main_run import BASH  # noqa: E402

needs_bash = pytest.mark.skipif(BASH is None, reason="no bash to run leylak/run_model.sbatch")
MODEL = "granite-8b-bf16"
TOTAL_MIB = 97887                      # an RTX PRO 6000's 95.6 GiB
ROOM = 90000                           # >= 0.85 x total + 4 GiB = 87300 MiB
NO_ROOM = 80000
NO_ROOM_LINE = ("ValueError: Free memory on device cuda:0 (77.25/94.96 GiB) on startup is less "
                "than desired GPU memory utilization (0.85, 80.72 GiB). Decrease GPU memory "
                "utilization or reduce GPU memory used by other processes.")

NVIDIA_SMI = r"""#!/bin/bash
if [[ " $* " != *" --query-gpu="* ]]; then echo "stub nvidia-smi"; exit 0; fi
echo "$*" >> "$STUB_DIR/smi_calls"
n=$(( $(cat "$STUB_DIR/smi_n" 2>/dev/null || echo 0) + 1 )); echo $n > "$STUB_DIR/smi_n"
IFS=, read -r -a F <<<"$STUB_FREE"
i=$(( n <= ${#F[@]} ? n - 1 : ${#F[@]} - 1 ))
[[ "${F[$i]}" == fail ]] && { echo "NVIDIA-SMI has failed"; exit 9; }
echo "${F[$i]}, $STUB_TOTAL"
"""

VLLM = r"""#!/bin/bash
echo "$*" >> "$STUB_DIR/vllm_calls"
n=$(( $(cat "$STUB_DIR/vllm_n" 2>/dev/null || echo 0) + 1 )); echo $n > "$STUB_DIR/vllm_n"
IFS=, read -r -a B <<<"$STUB_VLLM"
i=$(( n <= ${#B[@]} ? n - 1 : ${#B[@]} - 1 ))
case "${B[$i]}" in
    noroom) echo "INFO loading"; echo "$NO_ROOM_LINE"; exit 1 ;;
    broken) echo "RuntimeError: CUDA driver too old"; exit 1 ;;
esac
while [[ $# -gt 0 ]]; do
    case "$1" in --served-model-name) name="$2"; shift ;; --port) port="$2"; shift ;; esac
    shift
done
exec python "$STUB_DIR/server.py" "$name" "$port"
"""

SERVER = r"""
import json, sys, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
name, port = sys.argv[1], int(sys.argv[2])
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"data": [{"id": name}]}).encode()
        self.send_response(200); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a):
        pass
s = HTTPServer(("127.0.0.1", port), H)
threading.Timer(120, s.shutdown).start()      # never outlive a test
s.serve_forever()
"""


def _free_port():
    import socket
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def job(tmp_path):
    """Runs the job script with stubs; returns (CompletedProcess, job log, stub dir)."""
    stub = tmp_path / "venv" / "bin"
    stub.mkdir(parents=True)
    for name, text in (("nvidia-smi", NVIDIA_SMI), ("vllm", VLLM),
                       ("setsid", '#!/bin/bash\nexec "$@"\n')):
        (stub / name).write_text(text, encoding="utf-8", newline="\n")
        (stub / name).chmod(0o755)
    (stub / "server.py").write_text(SERVER, encoding="utf-8")
    fwd = lambda p: str(p).replace("\\", "/")  # noqa: E731
    # A path bash puts on PATH must not hold the colon of "C:", so on Windows
    # it is given in Git Bash's own form, /c/...
    bash_path = lambda p: re.sub(r"^([A-Za-z]):", lambda m: "/" + m[1].lower(), fwd(p))  # noqa: E731

    def run(*opts, free=(ROOM,), vllm=("ok",), cards="0"):
        env = dict(os.environ, HOME=bash_path(tmp_path), SLURM_JOB_ID="test",
                   CWEFT_DIR=fwd(PROJECT_ROOT), CWEFT_VENV=bash_path(tmp_path / "venv"),
                   CUDA_VISIBLE_DEVICES=cards, STUB_DIR=bash_path(stub), STUB_TOTAL=str(TOTAL_MIB),
                   STUB_FREE=",".join(map(str, free)), STUB_VLLM=",".join(vllm),
                   NO_ROOM_LINE=NO_ROOM_LINE)
        args = [MODEL, "--port", str(_free_port()), "--gpu-memory-utilization", "0.85",
                *opts, "--", "--vulns", "VUL4J-1", "--levels", "L1", "--temperature", "0",
                "--logs-dir", fwd(tmp_path / "logs"), "--dry-run"]
        r = subprocess.run([BASH, "leylak/run_model.sbatch", *args], cwd=PROJECT_ROOT, env=env,
                           capture_output=True, text=True, timeout=180)
        log = (tmp_path / f"cweft_{MODEL}_test.log").read_text(encoding="utf-8", errors="replace")
        return r, log, stub
    return run


def _lines(stub: Path, name: str):
    p = stub / name
    return p.read_text().splitlines() if p.exists() else []


CHECK = re.compile(r"^\[\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\] card (\d+): ([\d.]+) of ([\d.]+) GiB free; "
                   r"needs ([\d.]+) \(0\.85 x total \+ 4 GiB\): (room|not enough)$", re.M)


def _cell_log(tmp_path: Path, temperature=0.0, status="ok"):
    """The one cell the job fixture asks for, as generate.py would have logged it."""
    d = tmp_path / "logs" / "t0.0" / "r1"
    d.mkdir(parents=True, exist_ok=True)
    (d / f"VUL4J-1__L1__{MODEL}.json").write_text(json.dumps(
        {"status": status, "temperature": temperature, "repetition": 1}), encoding="utf-8")


@needs_bash
def test_a_job_with_every_cell_done_exits_0_before_the_gpu_wait(job, tmp_path):
    _cell_log(tmp_path)
    r, log, stub = job(free=(NO_ROOM,))            # a busy card must not matter
    assert r.returncode == 0, log
    assert re.search(r"^\[[\d :-]+\] Plan: 1 cells  \|  already done: 1  \|  to run: 0$", log, re.M)
    assert "=== nothing to do: every cell already has an ok log." in log
    assert _lines(stub, "smi_calls") == [] and _lines(stub, "vllm_calls") == []
    assert not CHECK.findall(log) and "generate.py exited" not in log


@needs_bash
def test_a_job_with_cells_left_goes_on_to_wait_and_start(job, tmp_path):
    _cell_log(tmp_path, status="error")            # a failed call is not done
    r, log, stub = job()
    assert r.returncode == 0, log
    assert "already done: 0  |  to run: 1" in log and "nothing to do" not in log
    assert len(CHECK.findall(log)) == 1 and len(_lines(stub, "vllm_calls")) == 1


@needs_bash
def test_a_failing_dry_run_ends_the_job_before_the_gpu_wait(job, tmp_path):
    _cell_log(tmp_path, temperature=0.5)           # generate.py refuses a mixed folder
    r, log, stub = job()
    assert r.returncode == 1, log
    assert "generate.py --dry-run failed (exit 1), so the run would too; not starting vLLM:" in log
    assert "records temperature, repetition = (0.5, 1)" in log
    assert _lines(stub, "smi_calls") == [] and _lines(stub, "vllm_calls") == []


@needs_bash
def test_a_card_with_room_starts_vllm_at_once_and_checks_the_physical_card(job):
    r, log, stub = job(cards="1")
    assert r.returncode == 0, log
    assert "already done: 0  |  to run: 1" in log
    checks = CHECK.findall(log)
    assert checks == [("1", "87.89", "95.59", "85.25", "room")]
    assert _lines(stub, "smi_calls")[0].startswith("-i 1 ")
    assert len(_lines(stub, "vllm_calls")) == 1
    assert "--gpu-memory-utilization 0.85" in _lines(stub, "vllm_calls")[0]
    assert "=== vLLM ready after" in log and "Dry run - exiting before any API calls." in log
    assert "generate.py exited with 0" in log


@needs_bash
def test_it_waits_logs_each_check_and_starts_once_there_is_room(job):
    r, log, stub = job("--gpu-check-interval", "1", free=(NO_ROOM, NO_ROOM, ROOM))
    assert r.returncode == 0, log
    assert [c[4] for c in CHECK.findall(log)] == ["not enough", "not enough", "room"]
    assert log.count("next check in 1s") == 2
    assert len(_lines(stub, "vllm_calls")) == 1


@needs_bash
def test_with_tensor_parallel_every_card_must_have_room(job):
    r, log, stub = job("--tp", "2", "--gpu-check-interval", "1",
                       free=(ROOM, NO_ROOM, ROOM, ROOM), cards="0,1")
    assert r.returncode == 0, log
    assert [(c[0], c[4]) for c in CHECK.findall(log)] == [
        ("0", "room"), ("1", "not enough"), ("0", "room"), ("1", "room")]


@needs_bash
def test_it_gives_up_with_exit_75_and_never_starts_vllm(job):
    r, log, stub = job("--gpu-wait", "2", "--gpu-check-interval", "1", free=(NO_ROOM,))
    assert r.returncode == 75, log
    assert "GAVE UP: card(s) 0 never had room within --gpu-wait 2s." in log
    assert "Exit code 75." in log and "stub nvidia-smi" in log.split("GAVE UP")[1]
    assert len(CHECK.findall(log)) >= 2
    assert _lines(stub, "vllm_calls") == []


@needs_bash
def test_a_memory_refusal_from_vllm_sends_it_back_to_waiting(job):
    r, log, stub = job("--gpu-check-interval", "1", vllm=("noroom", "ok"))
    assert r.returncode == 0, log
    assert len(_lines(stub, "vllm_calls")) == 2
    assert "vLLM refused to start, the card had less free memory than it needs:" in log
    assert "back to waiting before attempt 2" in log
    assert "attempt 2, pid" in log and "=== vLLM ready after" in log
    assert [c[4] for c in CHECK.findall(log)] == ["room", "room"]     # checked again first
    vllm_log = (stub.parent.parent / f"cweft_{MODEL}_test.vllm.log").read_text()
    assert "=== attempt 1" in vllm_log and "=== attempt 2" in vllm_log   # both kept, in order
    assert vllm_log.index("less than desired") < vllm_log.index("=== attempt 2")


@needs_bash
def test_repeated_refusals_end_in_exit_75_within_the_budget(job):
    # The budget covers the attempts too, and each may spend up to 10 s in the
    # script's readiness poll before vLLM's exit is noticed: room for two or three.
    r, log, stub = job("--gpu-wait", "20", "--gpu-check-interval", "1", vllm=("noroom",))
    assert r.returncode == 75, log
    assert "GAVE UP: vLLM could not get the memory it needs within --gpu-wait 20s." in log
    assert len(_lines(stub, "vllm_calls")) >= 2
    assert log.count("vLLM refused to start") == len(_lines(stub, "vllm_calls"))


@needs_bash
def test_any_other_start_up_failure_is_not_retried(job):
    r, log, stub = job("--gpu-check-interval", "1", vllm=("broken",))
    assert r.returncode == 1, log
    assert len(_lines(stub, "vllm_calls")) == 1
    assert "vLLM exited before it was ready" in log and "CUDA driver too old" in log
    assert "back to waiting" not in log


@needs_bash
def test_an_unreadable_card_is_not_waited_for(job):
    r, log, stub = job(free=("fail",))
    assert r.returncode == 0, log
    assert "card 0: cannot read its memory with nvidia-smi (NVIDIA-SMI has failed); not waiting for it" in log
    assert len(_lines(stub, "vllm_calls")) == 1


@needs_bash
@pytest.mark.parametrize("opts, message", [
    (["--gpu-wait", "1h"], "--gpu-wait takes whole seconds"),
    (["--gpu-check-interval", "0"], "--gpu-check-interval takes whole seconds, at least 1"),
])
def test_bad_wait_options_are_refused_before_anything_runs(job, opts, message):
    r, log, stub = job(*opts)
    assert r.returncode == 1
    assert message in log
    assert _lines(stub, "smi_calls") == [] and _lines(stub, "vllm_calls") == []


def test_the_vllm_message_matched_is_the_one_vllm_prints():
    script = (PROJECT_ROOT / "leylak" / "run_model.sbatch").read_text(encoding="utf-8")
    pattern = re.search(r"^VLLM_NO_ROOM='([^']+)'", script, re.M).group(1)
    assert pattern in NO_ROOM_LINE
    assert VLLM_MODELS[MODEL]
