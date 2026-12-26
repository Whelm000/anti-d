#!/usr/bin/env bash
# Tear the testbed down and remove the veths and the OVS bridge container.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
containerlab destroy -t "$ROOT/lab/topology/core.clab.yml" --cleanup
