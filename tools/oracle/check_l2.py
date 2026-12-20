#!/usr/bin/env python3
"""WP-12 oracle: feed RLC/PDCP/SDAP PDUs with per-vector expectations to tshark and assert.

Usage: check_l2.py <vectors.jsonl> [--dump]
Each line: {"name":..,"kind":"rlc-nr|pdcp-nr|sdap","hex":..,"meta":{..},"expect":{field:value|[..]|{"present":bool}},
"allow_expert":[regex,..]}. Framing (WP-07 framing.py) tells Wireshark which RLC mode / PDCP SN length applies.
Fails on `_ws.malformed` / `_ws.expert` (except allow-listed) and on any expectation mismatch.
Exit 0 on success or when tshark is missing (set ORACLE_REQUIRE=1 to make that fatal).
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import oracle  # noqa: E402


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    dump = "--dump" in sys.argv
    if not oracle.have_tshark():
        print("SKIP: tshark not installed (set ORACLE_REQUIRE=1 to make this fatal)")
        return 1 if os.environ.get("ORACLE_REQUIRE") else 0
    vecs = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
    failed = 0
    for v in vecs:
        raw = bytes.fromhex(v["hex"])
        try:
            frames, _ = oracle.dissect(v["kind"], raw, v.get("meta", {}), v["name"])
        except Exception as ex:  # noqa: BLE001
            print("FAIL %s: tshark error %s" % (v["name"], ex))
            failed += 1
            continue
        if dump:
            for fr in frames:
                print("== %s" % v["name"])
                for k, val in fr:
                    if k.startswith(("rlc-nr", "pdcp-nr", "sdap", "ip.dst", "_ws")):
                        print("   %s = %s" % (k, val))
        if len(frames) != 1:
            print("FAIL %s: expected 1 frame, got %d" % (v["name"], len(frames)))
            failed += 1
            continue
        probs = oracle.bad_findings(frames[0], v.get("allow_expert", ())) + oracle.check_expect(frames, v.get("expect", {}))
        print("%s %s" % ("FAIL" if probs else "PASS", v["name"]))
        for p in probs:
            print("      " + p)
        failed += bool(probs)
    print("tshark: %s; vectors: %d, failed: %d" % (oracle.tshark_version(), len(vecs), failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
