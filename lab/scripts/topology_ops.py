#!/usr/bin/env python3
"""On-host operations for the anti-d testbed.

    topology_ops.py addresses   add the 32 source aliases to every attacker
    topology_ops.py shape       htb + netem on attacker, victim and bgclient links
    topology_ops.py sflow       point OVS sFlow at obs and mirror the victim port
    topology_ops.py capture start|stop RUN=<name>
    topology_ops.py collect RUN=<name> SECONDS=<n>
    topology_ops.py check       report what is up and whether sFlow/mirror are wired

Every command talks to containers through the docker CLI; the containerlab
prefix is clab-anti-d-. Commands are idempotent where the kernel allows it
(addresses and qdiscs are replaced, not duplicated).
"""

import ipaddress
import json
import os
import shlex
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
LAB = os.path.dirname(HERE)
PARAMS = json.load(open(os.path.join(LAB, "topology", "params.json")))
PORTS = json.load(open(os.path.join(LAB, "topology", "ports.json")))
# Parallel copies of the lab (instance k) differ in lab name, OVS bridge and
# host veth names; LAB_NAME/LAB_BRIDGE select which copy a command talks to.
LAB_NAME = os.environ.get("LAB_NAME", "anti-d")
PREFIX = "clab-%s-" % LAB_NAME


def sh(cmd, check=True, capture=True):
    r = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=capture, text=True)
    if check and r.returncode != 0:
        raise SystemExit("failed: %s\n%s" % (cmd, (r.stderr or "").strip()))
    return r.stdout.strip() if capture else ""


def dexe(node, cmd, check=True):
    return sh("docker exec %s%s sh -c %s" % (PREFIX, node, json.dumps(cmd)), check=check)


# The core switch is the host's Open vSwitch bridge (containerlab's ovs-bridge
# kind references an existing bridge rather than starting a container), so
# its tc queues and ovs-vsctl commands run on the host.
HOST_BRIDGE = os.environ.get("LAB_BRIDGE", "core" if LAB_NAME == "anti-d" else LAB_NAME.replace("anti-d-", "core-"))


def host_sh(cmd, check=True):
    return sh("sudo -n sh -c %s" % json.dumps(cmd), check=check)


def ovs(cmd, check=True):
    # Pass argv without a shell: the sFlow target needs literal quotes around
    # "ip:port", which a shell would strip and ovs-vsctl would read as a set.
    return sh(["sudo", "-n", "ovs-vsctl"] + shlex.split(cmd), check=check)


def addresses():
    for a in PARAMS["attackers"]:
        base = ipaddress.ip_address(a["base"])
        cmds = ["ip addr add %s/24 dev eth1" % (base + i) for i in range(a["aliases"])]
        dexe(a["name"], " ; ".join(cmds), check=False)
        print("addresses: %s +%d" % (a["name"], a["aliases"]))
    for i in range(PARAMS["bgclients"]["count"]):
        ip = ipaddress.ip_address(PARAMS["bgclients"]["base"]) + i
        dexe("%s-%02d" % (PARAMS["bgclients"]["prefix"], i + 1), "ip addr add %s/24 dev eth1" % ip, check=False)


def _topology_links():
    """[(node_a, if_a, node_b, if_b)] parsed from the generated clab file."""
    path = os.path.join(LAB, "topology", "core.clab.yml")
    out = []
    for line in open(path):
        if "endpoints:" not in line:
            continue
        a, b = line.split("[", 1)[1].rsplit("]", 1)[0].split(",")
        an, ai = a.strip().strip('"').split(":")
        bn, bi = b.strip().strip('"').split(":")
        out.append((an, ai, bn, bi))
    return out


def routes():
    """Static L3 between the zones.

    The OVS core is a flat L2 segment: the core-facing side of r1-r3, the
    victim, obs (10.20.0.250) and the user zone all sit on 10.20.0.0/24.
    Each router bridges its attacker-side links into br0 and carries the zone
    address (10.20.10.1 etc.) there. r1 is the hub: it routes to r2/r3 and to
    the victim and user subnets; everyone else defaults to r1.
    """
    links = _topology_links()
    routers = {r["name"]: r["ip"] for r in PARAMS["routers"]}
    core_ip = {"r1": "10.20.0.1", "r2": "10.20.0.2", "r3": "10.20.0.3"}
    attacker_zone = {a["name"]: a["zone"] for a in PARAMS["attackers"]}
    for rname, rip in routers.items():
        att_if = []
        core_if = None
        for an, ai, bn, bi in links:
            if an == rname and bn in attacker_zone:
                att_if.append((ai, attacker_zone[bn]))
            elif bn == rname and an in attacker_zone:
                att_if.append((bi, attacker_zone[an]))
            elif an == rname and bn == "core":
                core_if = ai
            elif bn == rname and an == "core":
                core_if = bi
        cmds = ["ip link add br0 type bridge 2>/dev/null || true"]
        for iface, _ in att_if:
            cmds += ["ip link set %s master br0" % iface, "ip link set %s up" % iface]
        cmds += ["ip link set br0 up", "ip addr replace %s/24 dev br0" % rip,
                 "ip link set %s up" % core_if,
                 "ip addr replace %s/24 dev %s" % (core_ip[rname], core_if)]
        if rname == "r1":
            cmds += ["ip route replace 10.20.100.0/24 dev %s" % core_if,
                     "ip route replace 10.20.200.0/24 dev %s" % core_if,
                     "ip route replace 10.20.20.0/24 via 10.20.0.2",
                     "ip route replace 10.20.30.0/24 via 10.20.0.3"]
        else:
            cmds.append("ip route replace default via 10.20.0.1")
        dexe(rname, " ; ".join(cmds))
        print("routes: %s br0=%s core %s=%s" % (rname, rip, core_if, core_ip[rname]))

    for a in PARAMS["attackers"]:
        router = PARAMS["zones"][a["zone"]]["router"]
        dexe(a["name"], "ip route replace default via %s dev eth1" % routers[router])
    dexe("victim", "ip route replace default via 10.20.0.1 dev eth1 onlink")
    for i in range(PARAMS["bgclients"]["count"]):
        dexe("%s-%02d" % (PARAMS["bgclients"]["prefix"], i + 1),
             "ip route replace default via 10.20.0.1 dev eth1 onlink")
    dexe("prober", "ip route replace default via 10.20.0.1 dev eth1 onlink")
    print("routes: attackers -> zone router; victim, bgclients, prober -> 10.20.0.1")


def shape_qdisc(dev, spec):
    rate = spec["rate"]
    delay = spec.get("delay")
    jitter = spec.get("jitter")
    q = ("tc qdisc replace dev %s root handle 1: htb default 10 ; "
         "tc class replace dev %s parent 1: classid 1:10 htb rate %s ceil %s ; " % (dev, dev, rate, rate))
    if delay:
        q += "tc qdisc replace dev %s parent 1:10 handle 20: netem delay %s%s limit 20000" % (
            dev, delay, (" " + jitter) if jitter else "")
    return q


def shape_one(node, dev, spec):
    dexe(node, shape_qdisc(dev, spec))


def shape():
    for a in PARAMS["attackers"]:
        shape_one(a["name"], "eth1", PARAMS["links"]["attacker_uplink"])
    # The victim's 100 Mbit uplink is its egress on eth1: responses queue in
    # the container's own qdisc before crossing the veth, the same place the
    # attacker and bgclient links are shaped.
    shape_one("victim", "eth1", PARAMS["links"]["victim_uplink"])
    for i in range(PARAMS["bgclients"]["count"]):
        shape_one("%s-%02d" % (PARAMS["bgclients"]["prefix"], i + 1), "eth1",
                  PARAMS["links"]["bgclient_uplink"])
    print("shape: attacker 100mbit/5ms, victim 100mbit/2ms (eth1 egress), bgclient 20mbit/5ms")


def ovs_ports():
    out = ovs("list-ports %s" % HOST_BRIDGE, check=False)
    return [p for p in out.splitlines() if p]


def resolve_port(node, ifname="eth1"):
    """Map a container interface to its OVS port name via the host veth ifindex.

    A container's iflink is the ifindex of the peer veth in the host namespace
    (host eth4@if37 has ifindex 36; the container side reports iflink 36).
    """
    iflink = dexe(node, "cat /sys/class/net/%s/iflink" % ifname, check=False).strip()
    if not iflink:
        return None
    host = None
    for line in sh("ip -o link", check=False).splitlines():
        idx, _, rest = line.partition(": ")
        if idx.strip() == iflink:
            host = rest.split("@")[0].strip()
            break
    if host and host in ovs_ports():
        return host
    return None


def sflow():
    collector = "10.20.0.250"
    bridge = HOST_BRIDGE
    ovs("-- --id=@s create sFlow agent=%s target='\"%s:%d\"' sampling=%d polling=10 "
        "-- set Bridge %s sflow=@s" % (bridge, collector, PARAMS["sflow"]["collector_port"],
                                       PARAMS["sflow"]["sample_rate"], bridge))
    victim_port = resolve_port(PARAMS["victim"]["name"])
    obs_port = resolve_port("obs")
    if not victim_port or not obs_port:
        print("sflow: configured; mirror NOT wired — could not map the victim/obs port to an OVS port name.\n"
              "       run `ovs-vsctl list-ports %s` and pass the names to "
              "`topology_ops.py mirror <victim_port> <obs_port>`" % bridge)
        return
    # Only the victim port is mirrored, in both directions: packets received
    # from the victim (select_src_port) and packets sent to it (select_dst_port).
    # select_all=true copies every packet on the bridge once at ingress and
    # again at egress, which doubled the capture.
    ovs("-- --id=@v get Port %s -- --id=@o get Port %s "
        "-- --id=@m create Mirror name=victim select_src_port=@v select_dst_port=@v output_port=@o "
        "-- set Bridge %s mirrors=@m" % (victim_port, obs_port, bridge))
    print("sflow: %d:1 -> %s:%d ; mirror: %s -> %s" % (
        PARAMS["sflow"]["sample_rate"], collector, PARAMS["sflow"]["collector_port"], victim_port, obs_port))


def capture(action):
    run = os.environ.get("RUN")
    if not run:
        raise SystemExit("capture needs RUN=<name>")
    pcap = "/runs/%s/mirror.pcap" % run
    if action == "start":
        dexe("obs", "mkdir -p /runs/%s && (pgrep tcpdump >/dev/null && pkill -INT tcpdump || true) && sleep 1" % run)
        # -d detaches; the obs container keeps running between runs.
        sh("docker exec -d %sobs tcpdump -i eth1 -s %d -B %d --time-stamp-precision=nano -w %s"
           % (PREFIX, PARAMS["capture"]["snaplen"], PARAMS["capture"]["buffer_kb"], pcap))
        print("capture: -> %s" % pcap)
    else:
        dexe("obs", "pkill -INT tcpdump || true")
        time.sleep(2)
        dexe("obs", "sync")
        print("capture: stopped")


def collect():
    run = os.environ.get("RUN", "manual")
    secs = int(os.environ.get("SECONDS", "60"))
    out_dir = os.path.join(LAB, "..", "runs", run)
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, "counters.csv")
    with open(path, "w") as f:
        f.write("t,victim_active,victim_p50,victim_p95,victim_p99,victim_err,tc_victim_bytes\n")
        t0 = time.time()
        while time.time() - t0 < secs:
            m = dexe("victim", "python3 -c \"import urllib.request;"
                     "print(urllib.request.urlopen('http://127.0.0.1:8080/metrics').read().decode())\"",
                     check=False)
            vals = {"active": "", "p50": "", "p95": "", "p99": "", "err": ""}
            for line in m.splitlines():
                for q in ("p50", "p95", "p99"):
                    if 'quantile="%s"' % q in line:
                        vals[q] = line.split()[-1]
                if line.startswith("victim_active_connections"):
                    vals["active"] = line.split()[-1]
                if line.startswith("victim_errors_total"):
                    vals["err"] = line.split()[-1]
            tc = dexe("victim", "tc -s qdisc show dev eth1", check=False)
            sent = ""
            for line in tc.splitlines():
                if "Sent" in line:
                    sent = line.split()[1]
            f.write("%.1f,%s,%s,%s,%s,%s,%s\n" % (time.time() - t0, vals["active"], vals["p50"],
                                                  vals["p95"], vals["p99"], vals["err"], sent))
            f.flush()
            time.sleep(1.0)
    print("collect: %s" % path)


def check():
    print("params: %d attackers, %d aliases, victim %s" % (
        len(PARAMS["attackers"]), sum(a["aliases"] for a in PARAMS["attackers"]),
        PARAMS["victim"]["ip"]))
    up = sh("docker ps --format '{{.Names}}' | grep -c '^%s' || true" % PREFIX, check=False)
    print("containers up: %s" % up)
    print("ovs ports: %s" % ", ".join(ovs_ports()))


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "check"
    if cmd == "addresses":
        addresses()
    elif cmd == "routes":
        routes()
    elif cmd == "shape":
        shape()
    elif cmd == "sflow":
        sflow()
    elif cmd == "capture":
        capture(sys.argv[2] if len(sys.argv) > 2 else "start")
    elif cmd == "collect":
        collect()
    elif cmd == "check":
        check()
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main()
