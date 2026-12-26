#!/usr/bin/env python3
"""Run index rows across several lab instances at once.

Each instance is a full copy of the lab (containerlab lab anti-d-k<k>, OVS
bridge core-k<k>, host veths k<k>p<nn>). One row runs per instance at a time;
when a run finishes the instance takes the next pending row. State is the
manifests on disk (resume) plus an append-only JSONL of finished jobs.

    python3 analysis/run_parallel.py --instances 8 --shard 0/1
    python3 analysis/run_parallel.py --instances 2 --limit 2 --post "python3 analysis/post_run.py {run_dir}"

Run it under `sg docker -c ...` (or as a user in the docker group) because
run.py drives docker exec.
"""

import argparse
import glob
import json
import os
import queue
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
INDEX = os.path.join(ROOT, "runs", "matrix", "index.jsonl")
RUNS = os.path.join(ROOT, "runs")
SCHED = os.path.join(RUNS, "_sched")


def load_index(path):
    with open(path) as f:
        return [json.loads(line) for line in f]


def completed(runs_dir):
    done = set()
    for man in glob.glob(os.path.join(runs_dir, "*", "manifest.json")):
        try:
            with open(man) as f:
                m = json.load(f)
        except (OSError, ValueError):
            continue
        name = (m.get("scenario") or {}).get("name")
        if name:
            done.add((name, int(m.get("seed", -1))))
    return done


def lab_name(instance):
    return "anti-d" if instance == 0 else "anti-d-k%d" % instance


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--index", default=INDEX)
    ap.add_argument("--runs", default=RUNS)
    ap.add_argument("--instances", type=int, default=1, help="use instances 0..K-1")
    ap.add_argument("--instance-base", type=int, default=0)
    ap.add_argument("--instance-ids", default="", help="explicit comma list, e.g. 2,5 (overrides base/count)")
    ap.add_argument("--shard", default="0/1")
    ap.add_argument("--start", type=int, default=0)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--post", default="", help="command run after each finished run; {run_dir} is substituted")
    ap.add_argument("--keep-going", action="store_true")
    ap.add_argument("--no-resume", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--state", default="")
    args = ap.parse_args()

    rows = load_index(args.index)
    i, n = (int(x) for x in args.shard.split("/"))
    rows = [r for r in rows if r["order"] % n == i]
    rows = rows[args.start:]
    if args.limit:
        rows = rows[:args.limit]
    done = set() if args.no_resume else completed(args.runs)
    pending = [r for r in rows if (os.path.basename(r["scenario"])[:-5], r["seed"]) not in done]
    print(json.dumps({"shard": args.shard, "rows": len(rows), "done": len(rows) - len(pending),
                      "pending": len(pending), "instances": args.instances}), flush=True)
    if args.dry_run:
        for k, r in enumerate(pending):
            print("inst %s <- %s" % (lab_name(args.instance_base + k % args.instances), r["run_id"]))
        return 0

    os.makedirs(SCHED, exist_ok=True)
    state_path = args.state or os.path.join(SCHED, "state_%s.jsonl" % time.strftime("%Y%m%dT%H%M%S"))
    state_lock = threading.Lock()
    work = queue.Queue()
    for r in pending:
        work.put(r)
    failures = []

    def worker(instance):
        name = lab_name(instance)
        while True:
            try:
                r = work.get_nowait()
            except queue.Empty:
                return
            run_id = r["run_id"]
            log_path = os.path.join(SCHED, "%s_%s.log" % (run_id, name))
            cmd = "LAB_NAME=%s python3 %s --scenario %s --seed %d" % (
                name, os.path.join(ROOT, "lab", "scripts", "run.py"), r["scenario"], r["seed"])
            t0 = time.time()
            run_dir = ""
            rc = -1
            with open(log_path, "w") as lf:
                proc = subprocess.Popen(["sg", "docker", "-c", cmd], cwd=ROOT, stdout=lf, stderr=subprocess.STDOUT)
                rc = proc.wait()
            for line in open(log_path):
                if line.startswith("done -> "):
                    run_dir = line.split("done -> ", 1)[1].strip()
            post_rc = None
            if rc == 0 and run_dir and args.post:
                post = args.post.format(run_dir=run_dir)
                post_rc = subprocess.run(post, shell=True, cwd=ROOT).returncode
            rec = {"run_id": run_id, "instance": name, "rc": rc, "post_rc": post_rc, "run_dir": run_dir,
                   "started": round(t0, 1), "ended": round(time.time(), 1)}
            with state_lock:
                with open(state_path, "a") as sf:
                    sf.write(json.dumps(rec) + "\n")
                print(json.dumps(rec), flush=True)
                if rc != 0 or (post_rc not in (None, 0)):
                    failures.append(rec)
            work.task_done()

    ids = ([int(x) for x in args.instance_ids.split(",") if x.strip()]
           if args.instance_ids else [args.instance_base + k for k in range(args.instances)])
    threads = [threading.Thread(target=worker, args=(i,), daemon=True) for i in ids]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    print(json.dumps({"finished": len(pending), "failures": len(failures), "state": state_path}), flush=True)
    return 0 if (not failures or args.keep_going) else 1


if __name__ == "__main__":
    sys.exit(main())
