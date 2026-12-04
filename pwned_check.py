"""pwned-check: has this password shown up in a data breach? Without ever sending it anywhere.

Uses the Have I Been Pwned "range" API with k-anonymity: only the first 5 characters of
the password's SHA-1 leave your machine, the match happens locally. Free, no API key.
"""
from __future__ import annotations

import argparse
import getpass
import hashlib
import sys
import urllib.request

__version__ = "0.1.0"
RANGE = "https://api.pwnedpasswords.com/range/"


def sha1(pw: str) -> str:
    return hashlib.sha1(pw.encode("utf-8")).hexdigest().upper()


def parse_range(body: str) -> dict[str, int]:
    out = {}
    for line in body.splitlines():
        suffix, _, count = line.strip().partition(":")
        if suffix and count.isdigit():
            out[suffix.upper()] = int(count)
    return out


def fetch_range(prefix: str) -> dict[str, int]:
    req = urllib.request.Request(RANGE + prefix, headers={"User-Agent": "pwned-check/0.1", "Add-Padding": "true"})
    with urllib.request.urlopen(req, timeout=15) as r:
        return parse_range(r.read().decode())


def times_pwned(pw: str, fetch=fetch_range) -> int:
    h = sha1(pw)
    return fetch(h[:5]).get(h[5:], 0)


def check_hash_list(lines, fetch=fetch_range):
    """For auditing: SHA-1 hashes (one per line), results cached per prefix."""
    cache: dict[str, dict[str, int]] = {}
    for h in lines:
        h = h.strip().upper()
        if len(h) != 40:
            continue
        if h[:5] not in cache:
            cache[h[:5]] = fetch(h[:5])
        rng = cache[h[:5]]
        yield h, rng.get(h[5:], 0)


def verdict(n: int) -> str:
    if n == 0:
        return "not found in any known breach"
    if n < 10:
        return f"seen {n}× in breaches: change it"
    return f"seen {n:,}× in breaches: attackers try this one early, change it now"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="pwned-check", description="check passwords against known breaches (k-anonymity)")
    ap.add_argument("--hashes", metavar="FILE", help="file of SHA-1 hashes to audit instead of typing passwords")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    a = ap.parse_args(argv)
    if a.hashes:
        bad = 0
        with open(a.hashes) as f:
            for h, n in check_hash_list(f):
                if n:
                    bad += 1
                    print(f"{h}  {n:,}")
        print(f"\n{bad} breached", file=sys.stderr)
        return 1 if bad else 0
    print("type passwords to check (hidden). empty line to quit. only 5 hash characters ever leave this machine.")
    worst = 0
    while True:
        pw = getpass.getpass("password: ")
        if not pw:
            break
        n = times_pwned(pw)
        worst = max(worst, n)
        print("  " + verdict(n))
    return 1 if worst else 0


if __name__ == "__main__":
    sys.exit(main())
