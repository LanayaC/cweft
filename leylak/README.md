# Running a model on LEYLAK

One Slurm job generates everything for one model. It starts a vLLM server for
that model on a GPU node, waits until it answers, runs `generate.py` against it,
and stops the server when it is done, so the GPU is freed even if something fails.
Grading happens afterwards on the Windows machine, which has the Docker images.

## 1. One-time setup

```bash
cd ~
git clone https://github.com/LanayaC/cweft.git
cd ~/cweft
git checkout journal-extension

python3.12 -m venv ~/cweft/venv312
~/cweft/venv312/bin/pip install --upgrade pip
~/cweft/venv312/bin/pip install vllm openai anthropic httpx "python-dotenv>=1.0.0"
```

vLLM needs `ninja` at start-up; it comes with the vllm install and lives in
`~/cweft/venv312/bin`, which the job puts on its PATH.

Download each model's weights once, at the revision pinned in `config.py`
(`VLLM_REVISIONS`), so the job does not need internet access:

```bash
~/cweft/venv312/bin/hf download ibm-granite/granite-4.1-8b \
    --revision 1504002f650e656a0a3789d99574df12e3e94ed0
~/cweft/venv312/bin/hf download ibm-granite/granite-4.1-30b \
    --revision 4fae6278f7132abf5e971f9de49ebbad09c54cce
~/cweft/venv312/bin/hf download google/gemma-4-12B-it \
    --revision 707f0a3b8a3c7ad586ed01e27eafbad8a27dd0f7
~/cweft/venv312/bin/hf download google/gemma-4-31B-it \
    --revision 842da3794eaa0b77d5f08bae87a17459d91ff475
```

If you keep the Hugging Face cache somewhere other than `~/.cache/huggingface`,
set `HF_HOME` in your shell before submitting; the job inherits it.

## 2. Before every job: update the code

```bash
cd ~/cweft && git pull
```

## 3. Submit a job

Always submit from `~/cweft`. The first argument is the model key from
`VLLM_MODELS` in `config.py`. Anything after `--` goes to `generate.py`.

Every job needs `--temperature` (0, 0.5 or 1.0) after `--`, and the job stops
straight away without it. `--repetition` defaults to 1. Each repetition sends a
different seed for every request, so repetitions differ from each other, and
the same cell and repetition always send the same seed. Logs go to
`t<temperature>/r<repetition>/` inside the folder you name, so runs at different
settings can never mix.

A full run on gpu5 (the default: partition `GPU_nvrtx6000pro`, 64k window).
Its logs go to `logs/granite-8b-bf16/t0.5/r2/`, so they are easy to copy back:

```bash
sbatch leylak/run_model.sbatch granite-8b-bf16 -- --dataset all --temperature 0.5 --repetition 2 --logs-dir logs/granite-8b-bf16
```

Across both of gpu5's cards (tensor parallel), for the larger models:

```bash
CUDA_VISIBLE_DEVICES=0,1 sbatch leylak/run_model.sbatch granite-30b-bf16 --tp 2 -- --dataset all --temperature 0.5 --logs-dir logs/granite-30b-bf16
```

LEYLAK has no GPU gres, so Slurm does not pick a card for you and you must not
pass `--gres`. The job uses card 0 unless you set `CUDA_VISIBLE_DEVICES` when
submitting, which the job inherits. To use gpu5's second card:

```bash
CUDA_VISIBLE_DEVICES=1 sbatch leylak/run_model.sbatch granite-8b-bf16 -- --dataset all --temperature 0.5 --logs-dir logs/granite-8b-bf16
```

Check which cards are free first with `nvidia-smi` on the node (for example
`srun -p GPU_nvrtx6000pro -w gpu5 nvidia-smi`).

A small test on gpu4 (partition `GPU_nvrtx4090`, whose card fits a 16k window).
Test logs go to `logs/plumbing_test/`, never into a real run's folder:

```bash
sbatch -p GPU_nvrtx4090 -w gpu4 leylak/run_model.sbatch granite-8b-bf16 --max-model-len 16384 \
    -- --vulns VUL4J-77 CVE-2022-1992 --levels L1 --temperature 0.5 --logs-dir logs/plumbing_test
```

Other options before `--`: `--port N` (default 8000; change it if another
server already uses that port on the node) and `--wait-timeout S` (default
3600 seconds for the server to come up). Add `--dry-run` after `--` to check a
plan without generating anything.

Waiting for room on a shared card: vLLM refuses to start when the card has
less free memory than `--gpu-memory-utilization` × its total, which happens
when other users hold memory on it. So before starting vLLM the job checks
each of its cards with `nvidia-smi` (by physical index, from
`CUDA_VISIBLE_DEVICES`) until each has that much free plus 4 GiB, and logs
every check with a timestamp. If vLLM still refuses for lack of memory, the
job goes back to waiting and tries again. `--gpu-wait S` (default 3600) is the
most time all of this may take in total, and `--gpu-check-interval S` (default
300) is the time between checks. When the wait runs out the job prints
`GAVE UP`, then `nvidia-smi`, and exits with code 75 having generated
nothing; `sacct -j <id> -o JobName,State,ExitCode` shows `75:0`.

To let vLLM batch requests, add `--concurrency N` after `--`; generate.py then
keeps up to N cells in flight, and each log records the N it ran under. The
default, 1, sends one cell at a time. Batching can change floating-point
results, so a T=0 run with `--concurrency 8` may not reproduce a sequential one
token for token. vLLM 0.28.0 has a beta batch-invariant mode
(`VLLM_BATCH_INVARIANT=1` in the server's environment) meant to remove that
difference; it is not enabled here.

The GPU partitions cap a job at 12 hours (the script asks for 12:00:00; ask
for less with `--time` if you like, never more, or the job waits forever with
reason `PartitionTimeLimit`). A full run that needs longer is split into several
jobs: when one ends, submit the same command again. `generate.py` skips every
cell that already has a good log in the chosen folder, so each job continues
where the last one stopped. The same goes for a run that fails part-way.

## 4. Watch it

```bash
squeue -u $USER                           # is it queued or running?
tail -f ~/cweft_granite-8b-bf16_<jobid>.log
scancel <jobid>                           # stop it (the server is shut down too)
```

The job log shows the model, revision, window, GPUs, `nvidia-smi` output (with
the driver and CUDA versions) and git commit, then `generate.py`'s progress line
by line. Each generation log records the temperature, repetition, seed and the
sampling parameters sent (`sampling_params`: temperature, top_p, top_k, max_tokens,
seed). vLLM's own output is in
`~/cweft_<model>_<jobid>.vllm.log`; if the server fails to start, its last lines
are copied into the job log as well.

## 5. Copy the logs back to Windows

From PowerShell on the Windows machine (replace `user` and the host name with
yours). For a test:

```powershell
scp -r user@leylak:cweft/logs/plumbing_test C:\Users\lanay\cweft\logs\
```

For a full run, copy that model's folder the same way:

```powershell
scp -r user@leylak:cweft/logs/granite-8b-bf16 C:\Users\lanay\cweft\logs\
```

## 6. Grade

On Windows, from `C:\Users\lanay\cweft`, once for Vul4J and once for PatchEval.

A test, kept apart from the real results:

```powershell
python evaluate.py --temperature 0.5 --logs-dir logs/plumbing_test --results-dir results/plumbing_test
python evaluate.py --dataset patcheval --temperature 0.5 --logs-dir logs/plumbing_test --results-dir results/plumbing_test
```

A full run. Give the temperature and repetition it was generated with, and the
results go to `results/t0.5/r2/results.csv` and `results_patcheval.csv` beside it:

```powershell
python evaluate.py --temperature 0.5 --repetition 2 --logs-dir logs/granite-8b-bf16
python evaluate.py --dataset patcheval --temperature 0.5 --repetition 2 --logs-dir logs/granite-8b-bf16
```

Logs from before temperatures existed have no `t<temperature>/r<repetition>/`
folders. Leave out `--temperature` to grade them from the folder you name.

Grading is resumable too: cells already in the results file are skipped.

## 7. The main run

The main open-weight run is 36 jobs: one per model, temperature and
repetition.

| | |
|---|---|
| Models, in this order | granite-8b-bf16, gemma-12b-bf16, granite-30b-bf16, gemma-31b-bf16 |
| Temperatures | 0, 0.5, 1.0 |
| Repetitions | 1, 2, 3 at every temperature |
| Levels | L1 L2 L3a L3b |
| Server | `--max-model-len 65536`, one card, `--concurrency 8` |
| Vulnerabilities | the 122 in `data/main_run_vulns.txt` |

One job is 122 x 4 = 488 cells, so one model is 4,392 cells and the whole run
is 17,568 cells.

### The vulnerability list

`data/main_run_vulns.txt` holds exactly the entries the grader scores today,
from L0 to L3: 39 of 42 Vul4J and 83 of 109 PatchEval. The script uses the
graders' own checks, `evaluate.refusal` and `patcheval_eval.refusal`, so the
list cannot drift from what grading accepts. For Vul4J that means status `ok`,
PoV tests and a judged set. For PatchEval it means status `ok`, a judged set,
and a recorded image digest and test command. `python scripts/main_run_vulns.py`
rebuilds the list and prints every excluded entry with its reason. Add
`--check` to see whether the file is still up to date.

Excluded from Vul4J (3), as also listed in the main README:

| Entry | Status | Why |
|---|---|---|
| VUL4J-2 | `no_judged_set` | No test passes in all three reference-fix runs. |
| VUL4J-36 | `compile_failed_original` | The build downloads NER models whose URLs are gone (`data/vul4j/VUL4J36.md`). |
| VUL4J-62 | `pov_not_found` | The PoV is an LDAP integration test the build never runs. |

Excluded from PatchEval (26):

| Entry | Status, phase | Why |
|---|---|---|
| CVE-2015-1326 | `setup_failed`, poc | `vul-run.sh` timed out after 900 s. |
| CVE-2016-1000232 | `setup_failed`, poc | `vul-run.sh` passes on the vulnerable code: the PoC does not show the bug. |
| CVE-2019-7539 | `setup_failed`, frozen_file | The file in the image differs from the dataset's copy. |
| CVE-2020-10691 | `setup_failed`, l0 | `fix-run.sh` names no Python interpreter for the L0 check. |
| CVE-2020-15278 | `setup_failed`, poc | The reference fix fails its own PoC. |
| CVE-2020-26294 | `setup_failed`, poc | `fix-run.sh` fetches Go modules from the network and fails offline. |
| CVE-2020-28494 | `setup_failed`, poc | The reference fix fails its own PoC. |
| CVE-2021-3281 | `setup_failed`, poc | The reference fix fails its own PoC. |
| CVE-2020-7795 | `setup_failed`, test_plan | `unit_test.sh` uses a runner whose output cannot be made machine-readable. |
| CVE-2018-16482, CVE-2020-7631, CVE-2021-21321, CVE-2021-23376, CVE-2023-24623, CVE-2023-28155 | `no_judged_set` | No test passes in all three reference-fix runs. |
| CVE-2020-26299 | `no_judged_set` | No reference-fix run completed. |
| CVE-2019-19499, CVE-2020-7675, CVE-2021-23363, CVE-2021-33420, CVE-2024-23334 | `no_judged_set` | The test output cannot be parsed in any reference-fix run. |
| CVE-2021-21354, CVE-2021-43798, CVE-2023-33977, CVE-2023-49736 | `no_judged_set` | Test collection fails in every reference-fix run. |
| CVE-2022-4643 | `no_judged_set` | No tests match the test command. |

### Time per job

`python scripts/estimate_main_run.py` estimates each job's time from the
pilot (`logs/pilot/<model>/t0.0/r1/`, which must be copied back first). Each
response is the whole file again, so a job's work is about the total length of
its files. The pilot's speed turns that into hours: this predicts the pilot's
own output tokens to within 2%. The main list's files are about 2.4 times the
pilot's on average, and VUL4J-78 and -79 alone are about 10% of the work.

| Model | Pilot tok/s | Output per job | h/job, one at a time | h/job at concurrency 8 | Time limit | h/model | Gain needed for 12 h |
|---|--:|--:|--:|--:|--:|--:|--:|
| granite-8b-bf16 | 74.1 | 1.8 M tok | 6.9 | 3.5 | 06:30:00 | 31 | ×0.65 |
| gemma-12b-bf16 | 52.2 | 2.2 M tok | 12.0 | 6.0 | 10:15:00 | 54 | ×1.11 |
| granite-30b-bf16 | 22.3 | 1.8 M tok | 23.0 | 11.5 | 12:00:00 (cap) | 103 | ×2.14 |
| gemma-31b-bf16 | 21.0 | 2.2 M tok | 29.7 | 14.9 | 12:00:00 (cap) | 134 | ×2.77 |

That is about 322 GPU hours in all, or about 161 hours of wall time on gpu5's
two cards.

**The concurrency-8 speed is an assumption, not a measurement.** Every pilot
cell ran one at a time, so the column above divides the sequential time by an
assumed gain of 2. The first estimate assumed 4. The first main-run jobs on the
shared card showed less than about 2.5: granite-8b, estimated at 1.7 h, did not
finish in 3 hours. The time limit is the estimate plus 50%, plus 15 minutes to
load the model, plus 1 hour for the job to wait for room on the card
(`--gpu-wait`, section 3), rounded up to 15 minutes and capped at the
partition's 12 hours.

The last column is the least gain with which one job still fits in 12 hours
after a full hour's wait. The two small models have ample room. granite-30b
needs about ×2.1 and gemma-31b about ×2.8, which is more than the shared card
has shown so far, so **expect gemma-31b jobs, and possibly granite-30b jobs, to
time out**. A job that runs out of time is not lost: submit the same
combination again and it continues (see "A job that did not finish"). After the
first job of each model, compare its elapsed time (`sacct -j <id> -o
JobName,Elapsed,State`) with the table, re-run the script with `--speedup` set to
the measured gain, and give later submissions `--time` if the limits need to
change.

### Submit

`leylak/submit_main.sh` submits one chain on one card. Each job starts when
the one before it ends (`afterany`), so a job that fails or runs out of time
does not stop the rest of the chain. Card and port are required. Always look
at the plan with `--dry-run` first; it only prints the sbatch commands:

```bash
cd ~/cweft && git pull
bash leylak/submit_main.sh --card 0 --port 8000 --dry-run
```

To use both cards, run two chains with different ports. This split gives each
card about the same hours (about 165 and 157 by the table above):

```bash
bash leylak/submit_main.sh --card 0 --port 8000 --models granite-8b-bf16 gemma-31b-bf16
bash leylak/submit_main.sh --card 1 --port 8001 --models gemma-12b-bf16 granite-30b-bf16
```

Within a chain, models always run in the design's order, then temperature
0, 0.5, 1.0, then repetition 1, 2, 3. The script prints a table of the job
ids and a `scancel` line that withdraws the whole chain. Other options:

- `--temperatures` and `--repetitions` pick a subset.
- `--after JOBID` makes the first job wait for another job as well.
- `--time HH:MM:SS` sets one limit for every job.
- `--gpu-memory-utilization F` sets the fraction of the card vLLM may claim,
  for every job (default 0.85). gpu5 is shared with other users. At
  `run_model.sbatch`'s own default, 0.92, vLLM's budget was 87.4 GiB, it peaked
  at 90.7 GiB during warm-up, and the job ran out of memory while another user
  held about 3.6 GiB of the same card. Check `nvidia-smi` on gpu5 before
  submitting, and lower the value if someone else is using more.

Generation logs go to `logs/main/<model>/t<temperature>/r<repetition>/`. Each
job's own log is `~/cweft_<model>_<jobid>.log`, as in section 4.

### A job that did not finish

`generate.py` skips every cell that already has a good log. Submitting the
same model, temperature and repetition again therefore finishes only what is
missing. For example, after `cweft-gemma31b-t0.5-r2` times out:

```bash
bash leylak/submit_main.sh --card 0 --port 8000 --models gemma-31b-bf16 --temperatures 0.5 --repetitions 2
```

A job whose cells are all done exits 0 within seconds. Before waiting for the
card, it runs `generate.py --dry-run` with its own arguments, and if that
reports `to run: 0` it logs the plan line and stops, without loading the model.
A resubmitted or chained combination that is already finished therefore costs
no GPU time.

A job that exited with code 75 gave up waiting for room on the card and
generated nothing. Because the chain uses `afterany`, the next job starts
anyway and waits for the card in its turn. Resubmit the combinations that
gave up the same way.

### Copy back

```powershell
scp -r user@leylak:cweft/logs/main C:\Users\lanay\cweft\logs\
```

Then grade each model's folder as in section 6, with
`--logs-dir logs/main/<model>`.
