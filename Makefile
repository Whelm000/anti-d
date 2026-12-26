SHELL := /bin/bash
PY ?= python3
TOPOLOGY := lab/topology/core.clab.yml
IMAGES := victim:0.3 bgclient:0.1 obs:0.1 txgen:0.1 frr:9
SCENARIO ?= scenarios/t2_login_bg40.json
SEED ?= 17

.PHONY: gen up down images smoke smoke-txgen run dry check test addresses shape sflow clean matrix matrix-dry sim synth replay-demo

gen:
	$(PY) lab/scripts/gen_topology.py

images:
	@for d in $(IMAGES); do n=$${d%%:*}; echo "build anti-d/$$d"; docker build --network host -q -t anti-d/$$d lab/images/$$n || exit 1; done

up: gen
	containerlab deploy -t $(TOPOLOGY) --reconfigure
	@sleep 4
	$(PY) lab/scripts/topology_ops.py addresses
	$(PY) lab/scripts/topology_ops.py routes
	$(PY) lab/scripts/topology_ops.py shape
	$(PY) lab/scripts/topology_ops.py sflow
	$(PY) lab/scripts/topology_ops.py check

down:
	containerlab destroy -t $(TOPOLOGY) --cleanup

addresses:
	$(PY) lab/scripts/topology_ops.py addresses

shape:
	$(PY) lab/scripts/topology_ops.py shape

sflow:
	$(PY) lab/scripts/topology_ops.py sflow

check:
	$(PY) lab/scripts/topology_ops.py check

# Local, docker-free checks: victim + bgclient, then txgen against the victim.
smoke:
	$(PY) lab/scripts/smoke_local.py
	$(PY) lab/scripts/smoke_txgen.py

# detectors/common and agents/common share a package name, so the two suites
# run in separate processes; discovery in one process would resolve both to
# whichever loaded first.
test:
	$(PY) -m unittest tests.test_detectors tests.test_analysis tests.test_matrix -v
	$(PY) -m unittest tests.test_agents tests.test_coordination tests.test_sim -v

dry:
	$(PY) lab/scripts/run.py --scenario $(SCENARIO) --seed $(SEED) --dry-run

# M7: 36 cell scenarios, 1080-run index, then a five-row scheduler smoke.
matrix:
	$(PY) analysis/matrix.py

matrix-dry: matrix
	$(PY) analysis/run_matrix.py --dry-run --limit 5

# M6 acceptance runs in the closed-loop simulator (FakeLLM until the 8B is up).
sim:
	@for m in b3 t1 t2 t3; do \
		$(PY) agents/sim/closed_loop.py --mode $$m --family p1 --seconds 200 \
			--out runs/sim/$$m.json > /dev/null || exit 1; \
	done
	@ls runs/sim

# M8: synthetic traces through D1/D2 and the statistics table.
synth:
	$(PY) analysis/synth.py --out runs/synth

replay-demo: synth
	rm -f runs/synth/results.jsonl
	$(PY) analysis/replay.py --benign runs/synth/benign.pcap \
		--run runs/synth/pulse_s07.json runs/synth/staggered_s07.json \
		--out runs/synth/results.jsonl
	$(PY) analysis/report.py --results runs/synth/results.jsonl --out runs/synth/results.md

run:
	$(PY) lab/scripts/run.py --scenario $(SCENARIO) --seed $(SEED)

clean:
	rm -rf runs/* data/calibration/*.json
