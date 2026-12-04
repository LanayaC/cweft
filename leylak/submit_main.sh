#!/bin/bash
#
# Submit the main open-weight run as one dependency chain on one GPU card of
# gpu5: one Slurm job per (model, temperature, repetition), each starting when
# the one before it has ended. See leylak/README.md, "The main run".
#
#   leylak/submit_main.sh --card N --port P [options]
#
# Required:
#   --card N           the GPU card for the whole chain (CUDA_VISIBLE_DEVICES=N)
#   --port P           the vLLM port for the whole chain; give a second chain on
#                      the other card a different one
# Options:
#   --models M ...     which models (default: all four). They always run in the
#                      design's order: granite-8b, gemma-12b, granite-30b, gemma-31b.
#   --temperatures T ...   which of 0.0 0.5 1.0 (default: all three)
#   --repetitions R ...    which of 1 2 3 (default: all three)
#   --after JOBID      the first job waits for this job too (to append to a chain)
#   --time HH:MM:SS    one time limit for every job, instead of the per-model ones
#   --gpu-memory-utilization F
#                      fraction of the card vLLM may claim, passed to every job
#                      (default 0.85). gpu5 is shared: at run_model.sbatch's own
#                      default, 0.92, vLLM ran out of memory during warm-up while
#                      another user held about 3.6 GiB of the same card.
#   --dry-run          print the sbatch commands and submit nothing
#
# Every job: --max-model-len 65536, levels L1 L2 L3a L3b, --concurrency 8, the
# vulnerabilities in data/main_run_vulns.txt, logs in logs/main/<model>/
# (t<temperature>/r<repetition>/ inside, as generate.py lays them out).
#
# Jobs are chained with afterany, not afterok: a job that fails or hits its time
# limit must not leave the card idle with the rest of the chain stuck behind it.
# generate.py skips cells that already have a good log, so submitting a
# (model, temperature, repetition) again finishes whatever it left undone.

set -euo pipefail

MODELS_ALL=(granite-8b-bf16 gemma-12b-bf16 granite-30b-bf16 gemma-31b-bf16)
TEMPERATURES_ALL=(0.0 0.5 1.0)
REPETITIONS_ALL=(1 2 3)
LEVELS=(L1 L2 L3a L3b)
MAX_MODEL_LEN=65536
GPU_MEM_DEFAULT=0.85
CONCURRENCY=8
VULNS_FILE=data/main_run_vulns.txt

# Per-job time limits from scripts/estimate_main_run.py: the concurrency-8
# estimate plus 50%, 15 minutes to load the model and 1 hour for
# run_model.sbatch to wait for room on the shared card (its --gpu-wait). The
# estimate assumes a x2 gain from batching: the first jobs on the shared card
# showed less than x2.5 (granite-8b did not finish in 3 hours). The two large
# models reach the partition's 12 h cap and still need a gain of about x2.1
# (granite-30b) and x2.8 (gemma-31b) to finish one job in it; a job that runs
# out of time is continued by submitting the same combination again.
declare -A TIME_LIMIT=(
    [granite-8b-bf16]=06:30:00
    [gemma-12b-bf16]=10:15:00
    [granite-30b-bf16]=12:00:00
    [gemma-31b-bf16]=12:00:00
)
declare -A SHORT=(
    [granite-8b-bf16]=granite8b
    [gemma-12b-bf16]=gemma12b
    [granite-30b-bf16]=granite30b
    [gemma-31b-bf16]=gemma31b
)

die() { echo "submit_main.sh: $*" >&2; exit 2; }
usage() { sed -n '3,/^$/p' "$0" | sed '/^$/d; s/^# \{0,1\}//'; exit "${1:-0}"; }

in_list() {   # in_list VALUE ITEM...
    local v="$1"; shift
    local x
    for x in "$@"; do [[ "$x" == "$v" ]] && return 0; done
    return 1
}

CARD="" PORT="" AFTER="" TIME_ALL="" DRY_RUN=0 GPU_MEM="$GPU_MEM_DEFAULT"
SEL_MODELS=() SEL_TEMPS=() SEL_REPS=()
while [[ $# -gt 0 ]]; do
    case "$1" in
        --card)  [[ $# -ge 2 ]] || die "--card needs a value"; CARD="$2"; shift 2 ;;
        --port)  [[ $# -ge 2 ]] || die "--port needs a value"; PORT="$2"; shift 2 ;;
        --after) [[ $# -ge 2 ]] || die "--after needs a job id"; AFTER="$2"; shift 2 ;;
        --time)  [[ $# -ge 2 ]] || die "--time needs HH:MM:SS"; TIME_ALL="$2"; shift 2 ;;
        --gpu-memory-utilization)
            [[ $# -ge 2 ]] || die "--gpu-memory-utilization needs a fraction"
            GPU_MEM="$2"; shift 2 ;;
        --dry-run) DRY_RUN=1; shift ;;
        --models|--temperatures|--repetitions)
            opt="$1"; shift
            vals=()
            while [[ $# -gt 0 && "$1" != --* ]]; do vals+=("$1"); shift; done
            [[ ${#vals[@]} -gt 0 ]] || die "$opt needs at least one value"
            case "$opt" in
                --models)       SEL_MODELS+=("${vals[@]}") ;;
                --temperatures) SEL_TEMPS+=("${vals[@]}") ;;
                --repetitions)  SEL_REPS+=("${vals[@]}") ;;
            esac ;;
        -h|--help) usage 0 ;;
        *) die "unknown argument $1 (see --help)" ;;
    esac
done

[[ -n "$CARD" ]] || die "--card is required (0 or 1 on gpu5)"
[[ -n "$PORT" ]] || die "--port is required (e.g. 8000 for card 0, 8001 for card 1)"
[[ "$CARD" =~ ^[0-9]+$ ]] || die "--card takes one card number, e.g. 0 (got $CARD)"
[[ "$PORT" =~ ^[0-9]+$ ]] && (( PORT >= 1024 && PORT <= 65535 )) \
    || die "--port takes a number from 1024 to 65535 (got $PORT)"
[[ -z "$AFTER" || "$AFTER" =~ ^[0-9]+$ ]] || die "--after takes a numeric job id (got $AFTER)"
[[ -z "$TIME_ALL" || "$TIME_ALL" =~ ^[0-9]{1,2}:[0-5][0-9]:[0-5][0-9]$ ]] \
    || die "--time takes HH:MM:SS (got $TIME_ALL)"
# The rule run_model.sbatch applies, checked here so a typo is refused now
# rather than by every job in the chain as it starts.
GPU_MEM_RE='^(0?\.0*[1-9][0-9]*|1|1\.0+)$'
[[ "$GPU_MEM" =~ $GPU_MEM_RE ]] \
    || die "--gpu-memory-utilization takes a fraction in (0,1], e.g. 0.85 (got $GPU_MEM)"
if [[ -n "$TIME_ALL" ]]; then
    IFS=: read -r th tm ts <<<"$TIME_ALL"
    (( 10#$th * 3600 + 10#$tm * 60 + 10#$ts <= 12 * 3600 )) \
        || die "--time $TIME_ALL is over the partition's 12 h cap; the job would never start"
fi

for m in ${SEL_MODELS[@]+"${SEL_MODELS[@]}"}; do
    in_list "$m" "${MODELS_ALL[@]}" || die "unknown model $m (one of: ${MODELS_ALL[*]})"
done
for i in ${SEL_TEMPS[@]+"${!SEL_TEMPS[@]}"}; do
    case "${SEL_TEMPS[$i]}" in 0) SEL_TEMPS[$i]=0.0 ;; 1) SEL_TEMPS[$i]=1.0 ;; esac
    in_list "${SEL_TEMPS[$i]}" "${TEMPERATURES_ALL[@]}" \
        || die "unknown temperature ${SEL_TEMPS[$i]} (one of: ${TEMPERATURES_ALL[*]})"
done
for r in ${SEL_REPS[@]+"${SEL_REPS[@]}"}; do
    in_list "$r" "${REPETITIONS_ALL[@]}" || die "unknown repetition $r (one of: ${REPETITIONS_ALL[*]})"
done
# The design's order, whatever order they were given in.
MODELS=() TEMPS=() REPS=()
for m in "${MODELS_ALL[@]}"; do
    [[ ${#SEL_MODELS[@]} -eq 0 ]] || in_list "$m" "${SEL_MODELS[@]}" && MODELS+=("$m")
done
for t in "${TEMPERATURES_ALL[@]}"; do
    [[ ${#SEL_TEMPS[@]} -eq 0 ]] || in_list "$t" "${SEL_TEMPS[@]}" && TEMPS+=("$t")
done
for r in "${REPETITIONS_ALL[@]}"; do
    [[ ${#SEL_REPS[@]} -eq 0 ]] || in_list "$r" "${SEL_REPS[@]}" && REPS+=("$r")
done

# Submit from the repository root, which is where run_model.sbatch is found and
# where the jobs' relative paths (the list, logs/main/) point.
cd "$(dirname "$0")/.."
[[ -f leylak/run_model.sbatch ]] || die "leylak/run_model.sbatch not found in $(pwd)"
[[ -f "$VULNS_FILE" ]] || die "$VULNS_FILE not found in $(pwd)"
N_VULNS=$(grep -cv '^[[:space:]]*\(#\|$\)' "$VULNS_FILE" || true)
(( N_VULNS > 0 )) || die "$VULNS_FILE lists no vulnerabilities"
if (( ! DRY_RUN )); then
    command -v sbatch >/dev/null || die "sbatch not found: run this on LEYLAK (or use --dry-run)"
fi

N_JOBS=$(( ${#MODELS[@]} * ${#TEMPS[@]} * ${#REPS[@]} ))
echo "Chain on card $CARD, port $PORT, --gpu-memory-utilization $GPU_MEM: $N_JOBS jobs, $N_VULNS vulnerabilities x ${#LEVELS[@]} levels = $(( N_VULNS * ${#LEVELS[@]} )) cells each"
echo "Repository: $(pwd) @ $(git rev-parse --short HEAD 2>/dev/null || echo '?')"
(( DRY_RUN )) && echo "Dry run: nothing is submitted; <jobN> stands for the id job N would get."
echo

ROWS=()
SUBMITTED=()
PREV="$AFTER"
n=0
for model in "${MODELS[@]}"; do
    limit="${TIME_ALL:-${TIME_LIMIT[$model]}}"
    for t in "${TEMPS[@]}"; do
        for r in "${REPS[@]}"; do
            n=$((n + 1))
            cmd=(sbatch --parsable
                 --job-name="cweft-${SHORT[$model]}-t$t-r$r"
                 --time="$limit")
            [[ -n "$PREV" ]] && cmd+=(--dependency="afterany:$PREV")
            cmd+=(leylak/run_model.sbatch "$model"
                  --port "$PORT" --max-model-len "$MAX_MODEL_LEN"
                  --gpu-memory-utilization "$GPU_MEM"
                  -- --vulns-file "$VULNS_FILE" --levels "${LEVELS[@]}"
                  --temperature "$t" --repetition "$r"
                  --concurrency "$CONCURRENCY" --logs-dir "logs/main/$model")
            if (( DRY_RUN )); then
                echo "CUDA_VISIBLE_DEVICES=$CARD ${cmd[*]}"
                id="<job$n>"
            else
                if ! out=$(CUDA_VISIBLE_DEVICES="$CARD" "${cmd[@]}"); then
                    echo "sbatch failed for $model t$t r$r; nothing after it was submitted." >&2
                    if [[ ${#SUBMITTED[@]} -gt 0 ]]; then
                        echo "Already submitted: ${SUBMITTED[*]}  (scancel ${SUBMITTED[*]} to withdraw them)" >&2
                    fi
                    exit 1
                fi
                id="${out%%;*}"         # --parsable prints "id" or "id;cluster"
                [[ "$id" =~ ^[0-9]+$ ]] || { echo "sbatch printed '$out', not a job id" >&2; exit 1; }
                SUBMITTED+=("$id")
            fi
            ROWS+=("$(printf '%-8s %-18s %-5s %-3s %-9s %-8s %s' "$id" "$model" "t$t" "r$r" "$limit" "$GPU_MEM" "${PREV:--}")")
            PREV="$id"
        done
    done
done

(( DRY_RUN )) && echo
printf '%-8s %-18s %-5s %-3s %-9s %-8s %s\n' "job" "model" "temp" "rep" "limit" "gpu-mem" "after"
printf '%s\n' "${ROWS[@]}"
if (( ! DRY_RUN )); then
    echo
    echo "Job IDs: ${SUBMITTED[*]}"
    echo "Withdraw the whole chain with: scancel ${SUBMITTED[*]}"
fi
