#!/usr/bin/env python3
"""Runs net_bench for both clients, alternating, N times per scenario, and
prints the median of every metric (lower is better for ms/us, higher for
MiB/s and req/s).

  bench/run.py BUILD_DIR [N]

Starts bench/servers.mjs (Node, from tests/interop) on free ports first."""
import os, re, socket, statistics, subprocess, sys, tempfile, time

build, n = sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 5
here = os.path.dirname(os.path.abspath(__file__))
certs = open(os.path.join(here, "..", "tests", "test_certs.h")).read()
tmp = tempfile.mkdtemp()
for var, name in (("kLocalhostCert", "cert.pem"), ("kLocalhostKey", "key.pem")):
    pem = re.search(var + r' = R"\((.*?)\n\)";', certs, re.S).group(1)
    open(os.path.join(tmp, name), "w").write(pem + "\n")

def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p

ports = {k: free_port() for k in ("ws", "wss", "http", "https")}
srv = subprocess.Popen(["node", os.path.join(here, "servers.mjs"), *map(str, ports.values()),
                        os.path.join(tmp, "cert.pem"), os.path.join(tmp, "key.pem")],
                       stdout=subprocess.PIPE, cwd=here)
assert srv.stdout.readline().strip() == b"ready"
line_re = re.compile(r"^(.{34})\s+([\d.]+)\s+(\S+)\s+cpu ([\d.]+)s")
try:
    for scen in ("ws", "wss", "http", "https"):
        results = {"ours": {}, "ix": {}}
        for _ in range(n):
            for client in ("ours", "ix"):
                out = subprocess.run([os.path.join(build, "bench", "net_bench"), client, scen, str(ports[scen])],
                                     capture_output=True, text=True, timeout=600).stdout
                for line in out.splitlines():
                    m = line_re.match(line)
                    if m:
                        name = m.group(1).strip()
                        results[client].setdefault(name, []).append((float(m.group(2)), m.group(3), float(m.group(4))))
        print(f"\n{scen}: median of {n} runs {'':>9}{'ours':>14}{'ix':>14}   cpu ours / ix")
        for name, vals in results["ours"].items():
            o = statistics.median(v[0] for v in vals)
            ivals = results["ix"].get(name, [])
            i = statistics.median(v[0] for v in ivals) if ivals else float("nan")
            unit = vals[0][1]
            oc = statistics.median(v[2] for v in vals)
            ic = statistics.median(v[2] for v in ivals) if ivals else float("nan")
            cpu = "" if unit == "KiB" else f"{oc:.2f}s / {ic:.2f}s"
            print(f"  {name:<34}{o:>12.1f}{i:>14.1f} {unit:<6} {cpu}")
finally:
    srv.kill()
