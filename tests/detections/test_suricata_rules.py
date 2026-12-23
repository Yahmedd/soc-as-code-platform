"""Fire every custom Suricata rule with generated traffic and check that the right alert comes out.

For each rule: build a small pcap (documentation IP ranges only), replay it through the real
Suricata engine with detections/suricata/custom.rules, and read the alerts from eve.json.
A last pcap holds ordinary traffic, to see which rules also fire when nothing is wrong.

Usage:  python tests/detections/test_suricata_rules.py
Needs:  suricata 7+, scapy. SURICATA and SURICATA_YAML override the binary and its config file.
"""
import json
import os
import re
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from scapy.all import DNS, DNSQR, ICMP, IP, TCP, UDP, Ether, Raw, wrpcap

REPO = Path(__file__).resolve().parents[2]
RULES = REPO / "detections" / "suricata" / "custom.rules"
MAPPING = REPO / "compliance" / "detection-mapping.md"
SURICATA = os.environ.get("SURICATA", "suricata")
CONFIG = os.environ.get("SURICATA_YAML", "/etc/suricata/suricata.yaml")

HOME, SERVER, OUTSIDE = "192.0.2.10", "192.0.2.20", "198.51.100.7"
T0 = 1_760_000_000


def at(packets, step=0.1):
    for i, p in enumerate(packets):
        p.time = T0 + i * step
    return packets


def eth(ip):
    return Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / ip


def syn(src, dst, dport, sport=40000):
    return eth(IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="S", seq=1))


def session(src, dst, dport, payloads, sport=40000):
    """TCP handshake, then each payload sent by the client and acknowledged by the server."""
    def c(flags, seq, ack, data=None):
        p = IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack)
        return eth(p / Raw(data) if data else p)

    def s(flags, seq, ack):
        return eth(IP(src=dst, dst=src) / TCP(sport=dport, dport=sport, flags=flags, seq=seq, ack=ack))

    out, seq = [c("S", 100, 0), s("SA", 500, 101), c("A", 101, 501)], 101
    for data in payloads:
        out.append(c("PA", seq, 501, data))
        seq += len(data)
        out.append(s("A", 501, seq))
    return out


def dns(name, sport=50000):
    return eth(IP(src=HOME, dst="198.51.100.53") / UDP(sport=sport, dport=53) / DNS(rd=1, qd=DNSQR(qname=name)))


def http(path):
    return f"GET {path} HTTP/1.1\r\nHost: shop.example\r\nUser-Agent: lab\r\n\r\n".encode()


def touches(ip, port):
    return at([syn(OUTSIDE, ip, port, 41000 + i) for i in range(4)])


CASES = {
    1000001: at([syn(OUTSIDE, SERVER, 22, 41000 + i) for i in range(12)]),
    1000002: at([syn(OUTSIDE, SERVER, p) for p in (21, 23, 25, 110, 139)]),
    1000003: at([eth(IP(src=OUTSIDE, dst=f"192.0.2.{i}") / ICMP(type=8)) for i in range(1, 13)]),
    1000004: at(session(OUTSIDE, SERVER, 80, [http("/item?id=1%20UNION%20SELECT%20user,pass%20FROM%20users")])),
    1000005: at(session(OUTSIDE, SERVER, 80, [http("/download?file=../../../../etc/passwd")])),
    1000006: at(session(HOME, OUTSIDE, 4444, [b"id\n"])),
    1000007: at(session(HOME, OUTSIDE, 443, [b"ping"] * 12), step=5),
    1000008: at(session(HOME, OUTSIDE, 443, [b"A" * 1400] * 40), step=0.01),
    1000009: at([dns(f"{i:032x}.t.example", 50000 + i) for i in range(25)]),
    1000010: touches("192.0.2.52", 9200),
    1000011: touches("192.0.2.52", 5601),
    1000012: touches("192.0.2.54", 9000),
    1000013: touches("192.0.2.55", 443),
    1000014: at([dns("exampleonionaddress.onion")]),
    1000015: touches("192.0.2.52", 3000),
    1000016: touches("192.0.2.52", 55000),
    1000017: touches("192.0.2.53", 9001),
    1000018: touches("192.0.2.51", 8000),
    1000019: touches("192.0.2.51", 8889),
}

# One person browsing: three DNS lookups and two short web requests.
NORMAL = at(
    [dns(n, 51000 + i) for i, n in enumerate(("news.example", "cdn.example", "mail.example"))]
    + session(HOME, OUTSIDE, 443, [b"hello", b"page"], 42000)
    + session(HOME, "198.51.100.8", 443, [b"hello"], 42001)
)


def replay(name, packets, workdir):
    out = Path(workdir) / str(name)
    out.mkdir()
    wrpcap(str(out / "in.pcap"), packets)
    subprocess.run(
        [SURICATA, "-c", CONFIG, "-r", str(out / "in.pcap"), "-S", str(RULES), "-l", str(out), "-k", "none",
         "--set", "vars.address-groups.HOME_NET=[192.0.2.0/24]",
         "--set", "vars.address-groups.EXTERNAL_NET=!$HOME_NET"],
        check=True, capture_output=True, text=True)
    events = [json.loads(line) for line in (out / "eve.json").read_text().splitlines()]
    return [e["alert"] for e in events if e["event_type"] == "alert"]


def attack_techniques():
    """SID -> MITRE technique ID, read from the published mapping."""
    rows = re.findall(r"^\| (\d{7}) \|[^|]*\| (T[\d.]+)", MAPPING.read_text(encoding="utf-8"), re.M)
    return {int(sid): technique for sid, technique in rows}


def main():
    sids = {int(s) for s in re.findall(r"^alert .*?sid:(\d+);", RULES.read_text(encoding="utf-8"), re.M)}
    if sids != set(CASES):
        sys.exit(f"Rules and tests do not match: {sorted(sids ^ set(CASES))}")
    technique = attack_techniques()

    failed, noisy = [], []
    with tempfile.TemporaryDirectory() as tmp, ThreadPoolExecutor(4) as pool:
        jobs = {sid: pool.submit(replay, sid, pkts, tmp) for sid, pkts in CASES.items()}
        normal = pool.submit(replay, "normal", NORMAL, tmp)
        for sid, job in jobs.items():
            hit = next((a for a in job.result() if a["signature_id"] == sid), None)
            if not hit:
                failed.append(sid)
            print(f"{'FIRED ' if hit else 'MISSED'} {sid}  {technique.get(sid, '-'):<10} "
                  f"{hit['signature'] if hit else ''}", flush=True)
        noisy = sorted({a["signature_id"] for a in normal.result()})

    print(f"\n{len(CASES) - len(failed)}/{len(CASES)} rules fired on their attack traffic.")
    print(f"Also fired on normal browsing: {', '.join(map(str, noisy)) or 'none'}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
