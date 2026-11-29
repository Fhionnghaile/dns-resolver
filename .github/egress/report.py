"""Summarise a tcpdump egress log: hosts looked up, outbound connections, and anything off the allowlist."""
import ipaddress, os, re, sys

log, allow_file = sys.argv[1], sys.argv[2]
enforce = os.environ.get("EGRESS_ENFORCE", "0") == "1"
patterns = [l.strip().lower() for l in open(allow_file) if l.strip() and not l.startswith("#")]

def allowed(host):
    host = host.lower().rstrip(".")
    for p in patterns:
        if p.startswith("*.") and (host == p[2:] or host.endswith(p[1:])): return True
        if host == p: return True
    return False

Q = re.compile(r" (?:A|AAAA|HTTPS|SVCB)\? ([A-Za-z0-9._-]+)\. ")
SYN = re.compile(r"IP6? [0-9a-fA-F.:]+\.\d+ > ([0-9a-fA-F.:]+)\.(\d+): Flags \[S\]")
hosts, conns = set(), set()
try:
    for line in open(log, errors="replace"):
        m = Q.search(line)
        if m: hosts.add(m.group(1).lower()); continue
        m = SYN.search(line)
        if m:
            ip = m.group(1)
            try:
                a = ipaddress.ip_address(ip)
                if a.is_private or a.is_loopback or a.is_link_local: continue
            except ValueError:
                continue
            conns.add(f"{ip}:{m.group(2)}")
except FileNotFoundError:
    print("egress: no log (monitor did not start)"); sys.exit(0)

# names the resolver uses internally, not real destinations
hosts = {h for h in hosts if not h.endswith((".internal", ".local", ".in-addr.arpa", ".ip6.arpa")) and "." in h}
unknown = sorted(h for h in hosts if not allowed(h))
out = ["### Egress (runner network monitor)", "",
       f"{len(hosts)} host names looked up, {len(conns)} distinct outbound connections to public addresses.",
       f"Mode: {'ENFORCE' if enforce else 'report only'}.", ""]
if unknown:
    out += ["**Not on the allowlist:**", ""] + [f"- `{h}`" for h in unknown] + [""]
else:
    out += ["All hosts are on the allowlist.", ""]
out += ["<details><summary>All hosts</summary>", ""] + [f"- `{h}`" for h in sorted(hosts)] + ["", "</details>"]
text = "\n".join(out)
print(text)
s = os.environ.get("GITHUB_STEP_SUMMARY")
if s:
    with open(s, "a") as f: f.write(text + "\n")
sys.exit(1 if (enforce and unknown) else 0)
