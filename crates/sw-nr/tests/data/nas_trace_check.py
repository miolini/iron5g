#!/usr/bin/env python3
"""WP-14: dissect a trace of plain NAS PDUs with tshark nas-5gs and report per-PDU findings as JSON.

usage: nas_trace_check.py <tools/oracle dir> <file with one hex PDU per line>
Output: JSON list, one entry per PDU: {"types": [message type hex strings in dissection order],
"bad": [_ws.malformed / _ws.expert findings], "fields": {name: [values]}} for a few fields.
Exit 0 with output "SKIP" when tshark is missing."""
import json
import os
import sys
import tempfile

oracle_dir, hexfile = sys.argv[1], sys.argv[2]
sys.path.insert(0, oracle_dir)
import oracle  # noqa: E402

if not oracle.have_tshark():
    print("SKIP")
    sys.exit(0)
pdus = [oracle.hex_to_bytes(l.strip()) for l in open(hexfile) if l.strip()]
out = []
with tempfile.TemporaryDirectory() as d:
    for i, p in enumerate(pdus):
        path, prefs, extra = oracle.pcap_for("nas-5gs", p, d, {}, "m%d" % i)
        frames, _ = oracle.run_tshark(path, extra, prefs)
        f = frames[0] if frames else []
        out.append({
            "types": [str(v) for k, v in f if k in ("nas-5gs.mm.message_type", "nas-5gs.sm.message_type")],
            "bad": oracle.bad_findings(f),
            "fields": {k: [str(v) for kk, v in f if kk == k] for k in (
                "nas-5gs.mm.5gs_reg_type", "nas-5gs.mm.nas_sec_algo_enc", "nas-5gs.mm.nas_sec_algo_int",
                "nas-5gs.mm.5gmm_cause", "nas-5gs.sm.5gsm_cause", "nas-5gs.mm.type_id", "nas-5gs.mm.suci.scheme_id",
                "nas-5gs.sm.pdu_session_type", "nas-5gs.mm.dreg_switch_off", "nas-5gs.mm.serv_type")},
        })
print(json.dumps(out))
