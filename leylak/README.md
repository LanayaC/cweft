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
| Vulnerabilities | the 148 in `data/main_run_vulns.txt` |

One job is 148 x 4 = 592 cells, so one model is 5,328 cells and the whole run
is 21,312 cells.

### The vulnerability list

`data/main_run_vulns.txt` holds every Vul4J and PatchEval entry that can be
graded at least at L0/L1 under the current baselines, which means its baseline
shows that the L0 check works. For Vul4J, the original compiled offline. For
PatchEval, the L0 checker passed on the original and failed on a broken copy.
`python scripts/main_run_vulns.py` rebuilds the list from the baselines and
prints the report. Add `--check` to see whether the file is still up to date.

| Dataset | Included | Up to L3 | Lower ceiling | Excluded |
|---|--:|--:|--:|--:|
| Vul4J | 41 of 42 | 39 | 2 | 1 |
| PatchEval | 107 of 109 | 83 | 24 | 2 |

Excluded, because not even L0 can be graded:

- VUL4J-36 (`compile_failed_original`): its build downloads NER models whose
  URLs are gone (see `data/vul4j/VUL4J36.md`).
- CVE-2019-7539 (`setup_failed` at `frozen_file`): the file in the image
  differs from the dataset's commit, so the prompt would show other code.
- CVE-2020-10691 (`setup_failed` at `l0`): `fix-run.sh` names no Python
  interpreter, so the L0 check cannot run.

The 26 entries with a lower ceiling are generated but `evaluate.py` refuses
them today, since it grades only `ok` baselines. Their highest gradable level:

- PoV or PoC works but there is no judged set, so L2 and L3 cannot be told
  apart (19): VUL4J-2, CVE-2020-7795 and the 17 PatchEval `no_judged_set`
  entries.
- The PoV or PoC is unusable, so only L0 vs. compiles (7): VUL4J-62,
  CVE-2015-1326, CVE-2016-1000232, CVE-2020-15278, CVE-2020-26294,
  CVE-2020-28494 and CVE-2021-3281.

### Time per job

`python scripts/estimate_main_run.py` estimates each job's time from the
pilot (`logs/pilot/<model>/t0.0/r1/`, which must be copied back first). Each
response is the whole file again, so a job's work is about the total length of
its files. The pilot's speed turns that into hours: this predicts the pilot's
own output tokens to within 2%. The main list's files are about 2.3 times the
pilot's on average, and VUL4J-78 and -79 alone are about 9% of the work.

| Model | Pilot tok/s | Output per job | h/job, one at a time | h/job at concurrency 8 | Time limit | h/model |
|---|--:|--:|--:|--:|--:|--:|
| granite-8b-bf16 | 74.1 | 2.1 M tok | 8.0 | 2.0 | 03:15:00 | 18 |
| gemma-12b-bf16 | 52.2 | 2.6 M tok | 13.8 | 3.4 | 05:30:00 | 31 |
| granite-30b-bf16 | 22.3 | 2.1 M tok | 26.4 | 6.6 | 10:15:00 | 59 |
| gemma-31b-bf16 | 21.0 | 2.6 M tok | 34.2 | 8.5 | 12:00:00 | 77 |

That is about 185 GPU hours in all, or about 93 hours of wall time on gpu5's
two cards.

**The concurrency-8 speed is an assumption, not a measurement.** Every pilot
cell ran one at a time, so the column above simply divides the sequential time
by 4. The time limit is that estimate plus 50%, plus 15 minutes to load the
model, capped at the partition's 12 hours. gemma-31b reaches the cap, so it
has the least margin: if batching gains less than about 2.9 times, its jobs
will not finish within 12 hours. After the first job of each model, compare its
elapsed time (`sacct -j <id> -o JobName,Elapsed,State`) with the table.
Re-run the script with `--speedup` set to the measured gain, and give later
submissions `--time` if the limits need to change.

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
card about the same hours (about 95 and 90 by the table above):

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

Generation logs go to `logs/main/<model>/t<temperature>/r<repetition>/`. Each
job's own log is `~/cweft_<model>_<jobid>.log`, as in section 4.

### A job that did not finish

`generate.py` skips every cell that already has a good log. Submitting the
same model, temperature and repetition again therefore finishes only what is
missing. For example, after `cweft-gemma31b-t0.5-r2` times out:

```bash
bash leylak/submit_main.sh --card 0 --port 8000 --models gemma-31b-bf16 --temperatures 0.5 --repetitions 2
```

A job whose cells are all done exits as soon as its server is up.

### Copy back

```powershell
scp -r user@leylak:cweft/logs/main C:\Users\lanay\cweft\logs\
```

Then grade each model's folder as in section 6, with
`--logs-dir logs/main/<model>`.
