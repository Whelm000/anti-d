#!/usr/bin/env bash
# Bring the testbed up: generate the topology, deploy it, address the sources,
# shape the links, wire sFlow and the victim mirror.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

python3 "$ROOT/lab/scripts/gen_topology.py"
containerlab deploy -t "$ROOT/lab/topology/core.clab.yml" --reconfigure
sleep 4
python3 "$ROOT/lab/scripts/topology_ops.py" addresses
python3 "$ROOT/lab/scripts/topology_ops.py" shape
python3 "$ROOT/lab/scripts/topology_ops.py" sflow
python3 "$ROOT/lab/scripts/topology_ops.py" check
