#!/usr/bin/env python3
"""Reference wrapper around ymirsky/Kitsune-py.

The adapter (detectors/d3_kitsune/detector.py) runs this as a subprocess:

    run_kitsune.py --pcap sample.pcap --model /models/d3          # score
    run_kitsune.py --pcap sample.pcap --model /models/d3 --train  # learn

and expects one RMSE per line on stdout, one per packet processed.

Why a wrapper instead of importing upstream directly in the adapter: every
assumption about Kitsune's API lives in this one file. The upstream project
has moved its entry points between releases, and the image build runs
--selftest on the pinned commit, so a mismatch fails the build here rather
than producing quietly wrong scores at experiment time.

Pinned upstream: ymirsky/Kitsune-py commit 7c8ea51 (Kitsune.py). Its API:
  * Kitsune(file_path, limit, max_autoencoder_size, FM_grace_period,
            AD_grace_period, learning_rate, hidden_ratio)
  * proc_next_packet() returns one RMSE per packet, -1 at the end
  * training happens during the FM/AD grace periods as packets flow; the
    trained KitNET is pickled to <model>/kitnet.pkl by this wrapper

If the pinned commit differs, fix this file only.
"""

import argparse
import io
import os
import sys

REPO = os.environ.get("KITSUNE_REPO", "/opt/kitsune")


def _import_upstream():
    if REPO not in sys.path:
        sys.path.insert(0, REPO)
    try:
        from Kitsune import Kitsune  # noqa: F401
        return Kitsune
    except ImportError as e:
        raise SystemExit(
            "cannot import Kitsune from %s: %s\n"
            "check that the image built from the pinned commit and that "
            "%s/Kitsune.py exists" % (REPO, e, REPO))


def selftest():
    Kitsune = _import_upstream()
    print("kitsune import ok: %s" % Kitsune)
    import inspect
    print("constructor: %s" % inspect.signature(Kitsune.__init__))
    for name in ("proc_next_packet",):
        print("has %s: %s" % (name, hasattr(Kitsune, name)))
    if not hasattr(Kitsune, "proc_next_packet"):
        raise SystemExit("pinned Kitsune API not found: proc_next_packet missing")
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pcap")
    ap.add_argument("--model", default="/models/d3")
    ap.add_argument("--train", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--max-ae", type=int, default=10)
    ap.add_argument("--fm-grace", type=int, default=1000)
    ap.add_argument("--ad-grace", type=int, default=10000)
    args = ap.parse_args()

    if args.selftest:
        return selftest()
    if not args.pcap:
        raise SystemExit("need --pcap")

    os.makedirs(args.model, exist_ok=True)
    Kitsune = _import_upstream()
    model_file = os.path.join(args.model, "kitnet.pkl")

    # Pinned upstream API (ymirsky/Kitsune-py, Kitsune.py):
    #   Kitsune(file_path, limit, max_autoencoder_size, FM_grace_period,
    #           AD_grace_period, learning_rate, hidden_ratio)
    #   proc_next_packet() -> RMSE per packet, or -1 when the capture ends.
    # The wrapper used to expect process_pcap()/save()/load(); the repo has
    # proc_next_packet() only, so the trained KitNET is pickled here.
    buf = io.StringIO()
    old = sys.stdout
    scores = []
    try:
        sys.stdout = buf
        k = Kitsune(args.pcap, float("inf"), args.max_ae, args.fm_grace, args.ad_grace, 0.1, 0.75)
        if args.train:
            while k.proc_next_packet() != -1:
                pass
            import pickle
            with open(model_file, "wb") as f:
                pickle.dump(k.AnomDetector, f)
        else:
            import pickle
            with open(model_file, "rb") as f:
                k.AnomDetector = pickle.load(f)
            while True:
                r = k.proc_next_packet()
                if r == -1:
                    break
                scores.append(float(r))
    finally:
        sys.stdout = old

    if args.train:
        return 0
    out = "\n".join(repr(v) for v in scores)
    sys.stdout.write(out + ("\n" if out else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
