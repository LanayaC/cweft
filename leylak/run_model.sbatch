#!/bin/bash
#SBATCH --job-name=cweft
#SBATCH --partition=GPU_nvrtx6000pro
#SBATCH --nodelist=gpu5
#SBATCH --cpus-per-task=8
#SBATCH --time=12:00:00
#SBATCH --output=/dev/null
#
# One unattended generation job for one vLLM model: start vLLM, wait until it
# answers, run generate.py for that model against it, then stop the server so
# the GPU is freed. See leylak/README.md.
#
#   sbatch [slurm options] leylak/run_model.sbatch MODEL [options] [-- generate.py args]
#
# MODEL is a key of VLLM_MODELS in config.py (e.g. granite-8b-bf16); its
# Hugging Face id and pinned revision (VLLM_REVISIONS) are read from there.
#
# Options:
#   --max-model-len N   vLLM context window, also given to generate.py as
#                       VLLM_MAX_MODEL_LEN (default 65536)
#   --tp N              tensor parallel across the first N cards in
#                       CUDA_VISIBLE_DEVICES (default 1), e.g. --tp 2 with
#                       CUDA_VISIBLE_DEVICES=0,1 for gpu5's two cards.
#   --gpu-memory-utilization F
#                       fraction of each card's memory vLLM may use for
#                       weights, activations and KV cache (default 0.92)
#   --port N            local port for vLLM (default 8000)
#   --wait-timeout S    seconds to wait for the server to answer (default 3600)
#   --gpu-wait S        longest time, in seconds and in total, to wait for the
#                       job's cards to have room for vLLM (default 3600)
#   --gpu-check-interval S
#                       seconds between those checks (default 300)
#
# Waiting for room: the cards are shared with other users, and vLLM refuses to
# start when a card has less free memory than --gpu-memory-utilization x its
# total. So before starting it, the job checks each of its cards with
# nvidia-smi until every one has that much free plus 4 GiB, logging each check.
# If vLLM still refuses for lack of memory, the job waits again and retries.
# All of this shares the one --gpu-wait budget; when it runs out the job exits
# with code 75, so `sacct` tells "the card was busy" apart from a real failure.
#
# Everything after -- goes to generate.py (--temperature, --repetition, --vulns,
# --levels, --dataset, --logs-dir, --dry-run ...). --temperature is required, and
# --models is set from MODEL and may not be passed.
#
# Choosing a card: LEYLAK has no GPU gres, so Slurm does not assign cards.
# Set CUDA_VISIBLE_DEVICES when submitting and the job inherits it, e.g.
#   CUDA_VISIBLE_DEVICES=1 sbatch leylak/run_model.sbatch granite-8b-bf16 ...
# Without it the job uses cards 0..N-1 for --tp N.
#
# Time: the GPU partitions cap jobs at 12 h. A longer run is split into several
# jobs; generate.py skips cells already logged, so resubmitting continues it.
# A job with nothing left to do (generate.py --dry-run reports "to run: 0")
# exits 0 at once, before waiting for the card or loading the model.
#
# Output: ~/cweft_<MODEL>_<jobid>.log, and vLLM's own output in
# ~/cweft_<MODEL>_<jobid>.vllm.log (every start-up attempt, one after another).
#
# Exit codes: generate.py's own; 1 for a failure here; 75 for giving up on
# free GPU memory (nothing was generated); 143 when Slurm stops the job.

set -uo pipefail

MODEL="${1:-}"
JOB="${SLURM_JOB_ID:-local$$}"
LOG="$HOME/cweft_${MODEL:-nomodel}_${JOB}.log"
VLLM_LOG="$HOME/cweft_${MODEL:-nomodel}_${JOB}.vllm.log"
exec >"$LOG" 2>&1

die() { echo "ERROR: $*"; exit 1; }

[[ -n "$MODEL" && "$MODEL" != -* ]] || die "first argument must be the model key (see config.VLLM_MODELS)"
shift

MAX_LEN=65536
TP=1
GPU_MEM=0.92
PORT=8000
WAIT_TIMEOUT=3600
GPU_WAIT=3600
GPU_CHECK_INTERVAL=300
GPU_HEADROOM_GIB=4      # on top of vLLM's share: what other users may grow into meanwhile
EXIT_GPU_BUSY=75        # EX_TEMPFAIL: the card never had room; try again later
GEN_ARGS=()
while [[ $# -gt 0 ]]; do
    case "$1" in
        --max-model-len) MAX_LEN="$2"; shift 2 ;;
        --tp)            TP="$2"; shift 2 ;;
        --gpu-memory-utilization) GPU_MEM="$2"; shift 2 ;;
        --port)          PORT="$2"; shift 2 ;;
        --wait-timeout)  WAIT_TIMEOUT="$2"; shift 2 ;;
        --gpu-wait)      GPU_WAIT="$2"; shift 2 ;;
        --gpu-check-interval) GPU_CHECK_INTERVAL="$2"; shift 2 ;;
        --)              shift; GEN_ARGS=("$@"); break ;;
        *)               die "unknown option $1 (generate.py arguments go after --)" ;;
    esac
done
for a in ${GEN_ARGS[@]+"${GEN_ARGS[@]}"}; do
    [[ "$a" == --models* ]] && die "--models is set from MODEL; do not pass it after --"
done
# Checked now: generate.py would only refuse it after the server has loaded.
TEMPERATURE_ARG='(^| )--temperature[= ](0|0\.0|0\.5|1|1\.0)( |$)'
[[ "${GEN_ARGS[*]-}" =~ $TEMPERATURE_ARG ]] || die "generate.py needs --temperature 0, 0.5 or 1.0 after --"
# Also checked now: vLLM rejects an out-of-range fraction only once it has
# started loading the model onto the card.
GPU_MEM_RE='^(0?\.0*[1-9][0-9]*|1|1\.0+)$'
[[ "$GPU_MEM" =~ $GPU_MEM_RE ]] || die "--gpu-memory-utilization takes a fraction in (0,1], e.g. 0.92 (got $GPU_MEM)"
[[ "$GPU_WAIT" =~ ^[0-9]+$ ]] || die "--gpu-wait takes whole seconds, e.g. 3600 (got $GPU_WAIT)"
[[ "$GPU_CHECK_INTERVAL" =~ ^[1-9][0-9]*$ ]] \
    || die "--gpu-check-interval takes whole seconds, at least 1 (got $GPU_CHECK_INTERVAL)"

CWEFT_DIR="${CWEFT_DIR:-$HOME/cweft}"
CWEFT_VENV="${CWEFT_VENV:-$CWEFT_DIR/venv312}"
# vLLM compiles kernels at start-up and needs `ninja`, which lives in the venv.
export PATH="$CWEFT_VENV/bin:$PATH"
export no_proxy="127.0.0.1,localhost${no_proxy:+,$no_proxy}"
export NO_PROXY="$no_proxy"
cd "$CWEFT_DIR" || die "no repository at $CWEFT_DIR"

# One GPU per tensor-parallel rank. LEYLAK has no GPU gres, so Slurm leaves
# CUDA_VISIBLE_DEVICES alone: use the submitter's value, or cards 0..TP-1.
if [[ -z "${CUDA_VISIBLE_DEVICES:-}" ]]; then
    CUDA_VISIBLE_DEVICES="$(seq -s, 0 $((TP - 1)))"
    export CUDA_VISIBLE_DEVICES
fi
NGPU=$(awk -F, '{print NF}' <<<"$CUDA_VISIBLE_DEVICES")
(( NGPU >= TP )) || die "--tp $TP needs $TP GPUs but CUDA_VISIBLE_DEVICES=$CUDA_VISIBLE_DEVICES; submit with CUDA_VISIBLE_DEVICES set to $TP cards (e.g. 0,1)"
# The cards vLLM will use: the first TP entries. Number them the way
# nvidia-smi does (PCI bus order), so the card checked below is the card vLLM
# gets; CUDA's own default order may differ on a node with unlike cards.
export CUDA_DEVICE_ORDER=PCI_BUS_ID
IFS=, read -r -a CARDS <<<"$CUDA_VISIBLE_DEVICES"
CARDS=("${CARDS[@]:0:TP}")

# Model id and revision come from config.py, the single source of truth.
MODEL_INFO="$(python - "$MODEL" <<'PY'
import sys
import config
key = sys.argv[1]
hf_id = config.VLLM_MODELS.get(key)
rev = config.VLLM_REVISIONS.get(key)
if hf_id is None:
    sys.exit(f"{key} is not in config.VLLM_MODELS ({', '.join(config.VLLM_MODELS)})")
if hf_id.startswith(config.VLLM_PLACEHOLDER):
    sys.exit(f"{key} has no Hugging Face id yet; fill it in under VLLM_MODELS in config.py")
if not rev:
    sys.exit(f"{key} has no pinned revision; add it to VLLM_REVISIONS in config.py")
print(hf_id)
print(rev)
PY
)" || die "cannot serve $MODEL (see the message above)"
HF_ID="$(sed -n 1p <<<"$MODEL_INFO")"
REVISION="$(sed -n 2p <<<"$MODEL_INFO")"

echo "=== cweft job $JOB  $(date -Is)  on $(hostname)"
echo "model:        $MODEL = $HF_ID @ $REVISION"
echo "window:       --max-model-len $MAX_LEN   tensor parallel: $TP   port: $PORT"
echo "GPUs:         CUDA_VISIBLE_DEVICES=$CUDA_VISIBLE_DEVICES   memory utilization: $GPU_MEM"
echo "GPU wait:     card(s) ${CARDS[*]} need $GPU_MEM x total + $GPU_HEADROOM_GIB GiB free; checked every ${GPU_CHECK_INTERVAL}s, for up to ${GPU_WAIT}s in all"
echo "--- nvidia-smi (driver and CUDA version in its header)"
nvidia-smi 2>&1 || echo "nvidia-smi failed or is not available"
echo "---"
echo "repository:   $CWEFT_DIR @ $(git rev-parse --short HEAD 2>/dev/null) ($(git rev-parse --abbrev-ref HEAD 2>/dev/null))"
echo "python:       $(command -v python)   vllm: $(python -c 'import vllm; print(vllm.__version__)' 2>/dev/null)"
echo "generate.py:  --models $MODEL ${GEN_ARGS[*]-}"
echo "vLLM output:  $VLLM_LOG"
echo

SERVER_PID=""
server_alive() {
    [[ -n "$SERVER_PID" ]] && { kill -0 -- "-$SERVER_PID" 2>/dev/null || kill -0 "$SERVER_PID" 2>/dev/null; }
}
# Stops the server's whole process group, which may outlive the server itself
# (vLLM's engine runs in a child process that can still hold the card).
stop_server() {
    if server_alive; then
        echo "=== stopping vLLM (pid $SERVER_PID)  $(date -Is)"
        kill -TERM -- "-$SERVER_PID" 2>/dev/null || kill -TERM "$SERVER_PID" 2>/dev/null
        for _ in $(seq 1 30); do
            server_alive || break
            sleep 2
        done
        kill -KILL -- "-$SERVER_PID" 2>/dev/null || kill -KILL "$SERVER_PID" 2>/dev/null || true
    fi
    SERVER_PID=""
}
trap stop_server EXIT
trap 'echo "=== job signalled; shutting down"; exit 143' TERM INT

# ── Anything to do? ──────────────────────────────────────────────────────

# generate.py's own dry run, with the job's own arguments: it counts the
# cells that already have an ok log, by generate.py's rule, without a server.
# A job whose cells are all done (an earlier job in the chain, or a
# resubmission, finished them) ends here, before it waits for the card or
# loads the model. A dry run that fails would fail the real run too.
PLAN_OUT=$(python generate.py --models "$MODEL" ${GEN_ARGS[@]+"${GEN_ARGS[@]}"} --dry-run 2>&1)
PLAN_RC=$?
PLAN_LINE=$(grep -m1 '^Plan: ' <<<"$PLAN_OUT" | tr -d '\r')
if (( PLAN_RC != 0 )); then
    echo "generate.py --dry-run failed (exit $PLAN_RC), so the run would too; not starting vLLM:"
    tail -n 30 <<<"$PLAN_OUT"
    exit "$PLAN_RC"
fi
echo "[$(date '+%Y-%m-%d %H:%M:%S')] ${PLAN_LINE:-generate.py --dry-run printed no plan line}"
if [[ "$PLAN_LINE" =~ \|\ +to\ run:\ +0$ ]]; then
    echo "=== nothing to do: every cell already has an ok log. Not waiting for the card or loading the model."
    exit 0
fi
echo

# ── Waiting for room on the card ─────────────────────────────────────────

stamp() { date '+%Y-%m-%d %H:%M:%S'; }

# One check of every card of the job, one log line each. 0 if all have room.
# A card nvidia-smi cannot read is reported and not waited for: vLLM then
# decides, and its refusal is caught below like any other.
gpu_has_room() {
    local card out free total verdict all=0
    for card in "${CARDS[@]}"; do
        out=$(nvidia-smi -i "$card" --query-gpu=memory.free,memory.total \
                         --format=csv,noheader,nounits 2>&1)
        if ! read -r free total < <(awk -F', *' 'NF == 2 && $1 ~ /^[0-9]+$/ && $2 ~ /^[0-9]+$/ {print $1, $2; exit}' <<<"$out") \
                || [[ -z "${total:-}" ]]; then
            echo "[$(stamp)] card $card: cannot read its memory with nvidia-smi (${out:0:200}); not waiting for it"
            continue
        fi
        # nvidia-smi reports MiB; vLLM wants GPU_MEM x total free at start-up
        if awk -v f="$free" -v t="$total" -v u="$GPU_MEM" -v h="$GPU_HEADROOM_GIB" \
               'BEGIN { exit !(f >= u * t + h * 1024) }'; then verdict="room"; else verdict="not enough"; all=1; fi
        awk -v c="$card" -v f="$free" -v t="$total" -v u="$GPU_MEM" -v h="$GPU_HEADROOM_GIB" \
            -v s="$(stamp)" -v v="$verdict" \
            'BEGIN { printf "[%s] card %s: %.2f of %.2f GiB free; needs %.2f (%s x total + %d GiB): %s\n",
                     s, c, f / 1024, t / 1024, (u * t + h * 1024) / 1024, u, h, v }'
    done
    return $all
}

GPU_DEADLINE=$((SECONDS + GPU_WAIT))
gpu_wait_left() { local left=$((GPU_DEADLINE - SECONDS)); echo $(( left > 0 ? left : 0 )); }

# Sleeps one check interval, or what is left of the budget if that is less.
nap() {
    local left; left=$(gpu_wait_left)
    local s=$(( left < GPU_CHECK_INTERVAL ? left : GPU_CHECK_INTERVAL ))
    echo "[$(stamp)] next check in ${s}s ($((left / 60)) min of the wait left)"
    sleep "$s" & wait $!        # in the background, so a TERM from Slurm is handled at once
}

# Returns once every card has room; ends the job with EXIT_GPU_BUSY if the
# budget runs out first.
wait_for_room() {
    while ! gpu_has_room; do
        (( $(gpu_wait_left) > 0 )) || give_up "card(s) ${CARDS[*]} never had room"
        nap
    done
}

give_up() {
    echo
    echo "GAVE UP: $1 within --gpu-wait ${GPU_WAIT}s. Nothing was generated."
    echo "Other users hold memory on the card; see nvidia-smi below. Resubmit when"
    echo "it is free, or lower --gpu-memory-utilization. Exit code $EXIT_GPU_BUSY."
    echo "--- nvidia-smi  $(stamp)"
    nvidia-smi 2>&1 || true
    exit "$EXIT_GPU_BUSY"
}

# ── Starting vLLM ────────────────────────────────────────────────────────

ready() {
    python - "$PORT" "$HF_ID" <<'PY'
import json, sys, urllib.request
port, hf_id = sys.argv[1], sys.argv[2]
try:
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/v1/models", timeout=5) as r:
        ids = [m["id"] for m in json.load(r)["data"]]
except Exception:
    sys.exit(1)
sys.exit(0 if hf_id in ids else 2)
PY
}

# What vLLM says when the card has less free memory than it was told to take
# (vllm/v1/worker/utils.py: "Free memory on device ... on startup is less than
# desired GPU memory utilization ...").
VLLM_NO_ROOM='less than desired GPU memory utilization'

# Starts vLLM and waits for it to answer. 0: ready. 3: it refused to start for
# lack of free memory, and has been stopped. Any other failure ends the job.
start_vllm() {
    local attempt="$1" from start rc
    from=$(( $(wc -c <"$VLLM_LOG") + 1 ))     # this attempt's part of the log
    echo "=== attempt $attempt  $(date -Is)" >>"$VLLM_LOG"
    # --generation-config vllm: plain vLLM sampling defaults, not the model
    # repo's generation_config.json, so every model is sampled the same way.
    setsid vllm serve "$HF_ID" \
        --revision "$REVISION" \
        --served-model-name "$HF_ID" \
        --generation-config vllm \
        --max-model-len "$MAX_LEN" \
        --tensor-parallel-size "$TP" \
        --gpu-memory-utilization "$GPU_MEM" \
        --host 127.0.0.1 --port "$PORT" \
        >>"$VLLM_LOG" 2>&1 &
    SERVER_PID=$!
    echo "=== vLLM starting (attempt $attempt, pid $SERVER_PID); waiting up to ${WAIT_TIMEOUT}s"

    start=$SECONDS
    while true; do
        ready; rc=$?
        if (( rc == 0 )); then
            echo "=== vLLM ready after $((SECONDS - start))s"
            return 0
        fi
        if (( rc == 2 )); then
            die "the server on port $PORT answers but does not serve $HF_ID (another server on that port?)"
        fi
        if ! kill -0 "$SERVER_PID" 2>/dev/null; then
            if tail -c +"$from" "$VLLM_LOG" | grep -q "$VLLM_NO_ROOM"; then
                echo "[$(stamp)] vLLM refused to start, the card had less free memory than it needs:"
                tail -c +"$from" "$VLLM_LOG" | grep -m1 "$VLLM_NO_ROOM" | cut -c1-300
                stop_server
                return 3
            fi
            echo "vLLM exited before it was ready. Last lines of $VLLM_LOG:"
            tail -n 60 "$VLLM_LOG"
            exit 1
        fi
        if (( SECONDS - start >= WAIT_TIMEOUT )); then
            echo "vLLM did not answer within ${WAIT_TIMEOUT}s. Last lines of $VLLM_LOG:"
            tail -n 60 "$VLLM_LOG"
            exit 1
        fi
        sleep 10
    done
}

: >"$VLLM_LOG"
attempt=1
while true; do
    wait_for_room
    start_vllm "$attempt" && break
    # Refused for lack of memory: someone took it between the check and the
    # load. Wait at least one interval before checking again, so a card that
    # nvidia-smi and vLLM judge differently is not reloaded every few seconds.
    (( $(gpu_wait_left) > 0 )) || give_up "vLLM could not get the memory it needs"
    echo "[$(stamp)] back to waiting before attempt $((attempt + 1))"
    nap
    attempt=$((attempt + 1))
done
echo

VLLM_BASE_URL="http://127.0.0.1:$PORT/v1" VLLM_MAX_MODEL_LEN="$MAX_LEN" \
    python generate.py --models "$MODEL" ${GEN_ARGS[@]+"${GEN_ARGS[@]}"}
STATUS=$?
echo
echo "=== generate.py exited with $STATUS  $(date -Is)"
exit "$STATUS"
