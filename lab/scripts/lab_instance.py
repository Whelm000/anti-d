#!/usr/bin/env python3
"""Bring parallel copies of the lab up or down.

    sg docker -c "python3 lab/scripts/lab_instance.py up 2"     # lab anti-d-k2
    sg docker -c "python3 lab/scripts/lab_instance.py up 1 2 3" # several in a row
    sg docker -c "python3 lab/scripts/lab_instance.py down 2"

Instance 0 is the original lab (lab anti-d, bridge core) and is handled by
`make up`. Instance k >= 1 is a full copy: lab anti-d-k<k>, management subnet
172.20.<20+k>.0/24, OVS bridge core-k<k>, host veths k<k>p<nn>. Its containers
carry the same 10.20.x.x addresses as the original; they never meet because
each copy has its own bridge and network namespaces.
"""

import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))


def sh(cmd, check=True):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise SystemExit("failed: %s\n%s\n%s" % (cmd, r.stdout[-500:], r.stderr[-500:]))
    return r.stdout.strip()


def topo(k):
    return os.path.join(ROOT, "lab", "topology", "instances", "core-k%d.clab.yml" % k)


def up(k):
    assert k >= 1
    sh("sudo -n ovs-vsctl --may-exist add-br core-k%d" % k)
    sh("python3 %s --instance %d" % (os.path.join(HERE, "gen_topology.py"), k))
    out = sh("sudo -n containerlab deploy -t %s --reconfigure" % topo(k), check=False)
    time.sleep(4)
    env = "LAB_NAME=anti-d-k%d" % k
    for step in ("addresses", "routes", "shape", "sflow"):
        sh("%s python3 %s %s" % (env, os.path.join(HERE, "topology_ops.py"), step))
    chk = sh("%s python3 %s check" % (env, os.path.join(HERE, "topology_ops.py")))
    print("instance %d: %s" % (k, " | ".join(chk.splitlines()[-2:])))


def down(k):
    assert k >= 1
    sh("sudo -n containerlab destroy -t %s --cleanup" % topo(k), check=False)
    sh("sudo -n ovs-vsctl --if-exists del-br core-k%d" % k, check=False)
    print("instance %d down" % k)


def main():
    if len(sys.argv) < 3:
        raise SystemExit(__doc__)
    cmd = sys.argv[1]
    for a in sys.argv[2:]:
        k = int(a)
        if cmd == "up":
            up(k)
        elif cmd == "down":
            down(k)
        else:
            raise SystemExit("unknown command %s" % cmd)


if __name__ == "__main__":
    main()
