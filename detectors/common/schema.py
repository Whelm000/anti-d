#!/usr/bin/env python3
"""The one output format every detector writes.

    {"run_id": "t2_login_bg40_s17", "detector": "d1_entropy",
     "t_start": 432.0, "t_end": 433.0, "score": 0.83, "alarm": true}

t_start/t_end are seconds relative to the start of the capture, so pcaps from
different runs line up without touching absolute clocks. Extra keys are
allowed and ignored by the aggregator.
"""

import json


def record(run_id, detector, t_start, t_end, score, alarm, **extra):
    rec = {
        "run_id": run_id,
        "detector": detector,
        "t_start": round(float(t_start), 3),
        "t_end": round(float(t_end), 3),
        "score": round(float(score), 6),
        "alarm": bool(alarm),
    }
    rec.update(extra)
    return rec


def write_jsonl(path, records):
    with open(path, "w") as f:
        for r in records:
            f.write(json.dumps(r) + "\n")


def read_jsonl(path):
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]
