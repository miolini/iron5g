#!/usr/bin/env python3
"""WP-07 oracle core: build pcaps from hex PDUs, run tshark, flatten JSON, assert.

Library used by tshark_assert.py, check_vectors.py and selftest.py. Python 3.8+,
standard library only. Wireshark (tshark) is the independent oracle; nothing here
decodes protocols itself. See docs/5g-conformance.md section 0.3.
"""
import json
import os
import re
import shutil
import struct
import subprocess
import tempfile

LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_USER0 = 147

# ---------------------------------------------------------------- tshark ----


def tshark_path():
    return os.environ.get("TSHARK") or shutil.which("tshark")


def have_tshark():
    return tshark_path() is not None


def tshark_version():
    out = subprocess.run([tshark_path(), "-v"], capture_output=True, text=True).stdout
    return out.splitlines()[0] if out else "unknown"


# Heuristic UDP framings used for MAC/RLC/PDCP (+SDAP via the PDCP tag).
HEURISTICS = {"mac-nr": "mac_nr_udp", "rlc-nr": "rlc_nr_udp", "pdcp-nr": "pdcp_nr_udp"}


def user_dlt_opt(dissector, dlt_index=0):
    # Columns: DLT, Payload protocol, Header size, Header protocol, Trailer size, Trailer protocol.
    return 'uat:user_dlts:"User %d (DLT=%d)","%s","0","","0",""' % (dlt_index, 147 + dlt_index, dissector)


def run_tshark(pcap, extra=(), prefs=()):
    """Return list of flattened frames: each a list of (field, value) in tree order."""
    cmd = [tshark_path(), "-r", pcap, "-T", "json"]
    for p in prefs:
        cmd += ["-o", p]
    cmd += list(extra)
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0 and not r.stdout.strip():
        raise RuntimeError("tshark failed: %s" % r.stderr.strip())
    frames = json.loads(r.stdout or "[]", object_pairs_hook=lambda p: p)
    return [flatten(f) for f in frames], r.stderr


def flatten(node, out=None):
    """Flatten tshark's ordered-pair JSON into [(key, scalar)] preserving duplicates."""
    if out is None:
        out = []
    if isinstance(node, list):
        if node and all(isinstance(x, tuple) and len(x) == 2 and isinstance(x[0], str) for x in node):
            for k, v in node:
                if isinstance(v, (list,)) and not (v and all(isinstance(x, tuple) for x in v)):
                    # list of values or objects
                    for item in v:
                        if isinstance(item, list):
                            out.append((k, None))
                            flatten(item, out)
                        else:
                            out.append((k, item))
                elif isinstance(v, list):
                    out.append((k, None))
                    flatten(v, out)
                else:
                    out.append((k, v))
        else:
            for x in node:
                flatten(x, out)
    return out


def bad_findings(frame, allow_expert=()):
    """Return list of strings for _ws.malformed / _ws.expert items (expert filtered by regex allow-list)."""
    bad = []
    for i, (k, v) in enumerate(frame):
        if k.startswith("_ws.malformed"):
            bad.append("%s=%s" % (k, v))
        elif k == "_ws.expert":
            # message is a sibling key following in tree order
            msg = next((str(vv) for kk, vv in frame[i + 1:i + 8] if kk == "_ws.expert.message"), "")
            sev = next((str(vv) for kk, vv in frame[i + 1:i + 8] if kk == "_ws.expert.severity"), "")
            if not any(re.search(a, msg) for a in allow_expert):
                bad.append("expert[%s] %s" % (sev, msg))
    return bad


def values(frame, field):
    return [v for k, v in frame if k == field and v is not None]


_NUM = re.compile(r"^(0[xX][0-9a-fA-F]+|-?(0|[1-9]\d*))$")


def _norm(x):
    s = str(x).strip()
    if _NUM.match(s):
        return int(s, 0)
    return s.lower()


def check_expect(frames, expect):
    """expect: {field: value | [values] | {"regex": ..} | {"present": bool}}; any frame may satisfy.

    Returns list of failure strings (empty = pass). A field with a list of
    values must contain them all (as a subset, in any order).
    """
    fails = []
    for field, want in expect.items():
        got = []
        for f in frames:
            got += values(f, field)
        if isinstance(want, dict):
            if "present" in want:
                if bool(got) != bool(want["present"]):
                    fails.append("%s: present=%s, wanted %s" % (field, bool(got), want["present"]))
            if "regex" in want and not any(re.search(want["regex"], str(g)) for g in got):
                fails.append("%s: no value matches /%s/ (got %s)" % (field, want["regex"], got[:6]))
            continue
        wants = want if isinstance(want, list) else [want]
        ng = [_norm(g) for g in got]
        for w in wants:
            if _norm(w) not in ng:
                fails.append("%s: wanted %r, got %s" % (field, w, [str(g) for g in got[:8]]))
    return fails


# ---------------------------------------------------------------- pcap ------


def write_pcap(path, linktype, packets, ts0=1_700_000_000):
    """packets: iterable of bytes. Classic pcap, microsecond timestamps."""
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype))
        for i, p in enumerate(packets):
            f.write(struct.pack("<IIII", ts0 + i // 1000, (i % 1000) * 1000, len(p), len(p)))
            f.write(p)


def _csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def ipv4(proto, payload, src="10.0.0.1", dst="10.0.0.2", ident=0):
    ip = lambda a: bytes(int(x) for x in a.split("."))
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident, 0x4000, 64, proto, 0, ip(src), ip(dst))
    h = h[:10] + struct.pack("!H", _csum(h)) + h[12:]
    return h + payload


def _pseudo(src, dst, proto, n):
    ip = lambda a: bytes(int(x) for x in a.split("."))
    return ip(src) + ip(dst) + struct.pack("!BBH", 0, proto, n)


def udp(sport, dport, payload, src="10.0.0.1", dst="10.0.0.2"):
    n = 8 + len(payload)
    h = struct.pack("!HHHH", sport, dport, n, 0)
    c = _csum(_pseudo(src, dst, 17, n) + h + payload) or 0xFFFF
    return struct.pack("!HHHH", sport, dport, n, c) + payload


def tcp(sport, dport, payload, seq, ack=0, flags=0x18, src="10.0.0.1", dst="10.0.0.2"):
    n = 20 + len(payload)
    h = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0)
    c = _csum(_pseudo(src, dst, 6, n) + h + payload)
    return h[:16] + struct.pack("!H", c) + h[18:] + payload


def _crc32c_table():
    t = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ 0x82F63B78 if c & 1 else c >> 1
        t.append(c)
    return t


_T = _crc32c_table()


def crc32c(data):
    c = 0xFFFFFFFF
    for b in data:
        c = _T[(c ^ b) & 0xFF] ^ (c >> 8)
    return c ^ 0xFFFFFFFF


def sctp_data_packet(sport, dport, vtag, tsn, ppid, payload, sid=0, ssn=0, flags=0x03):
    """One SCTP packet carrying a single complete DATA chunk (RFC 9260 3.3.1), CRC32c set."""
    clen = 16 + len(payload)
    chunk = struct.pack("!BBHIHHI", 0, flags, clen, tsn, sid, ssn, ppid) + payload
    chunk += b"\0" * (-clen % 4)
    hdr = struct.pack("!HHI", sport, dport, vtag) + b"\0\0\0\0"
    crc = crc32c(hdr + chunk)
    return hdr[:8] + struct.pack("<I", crc) + chunk


def hex_to_bytes(h):
    h = re.sub(r"[^0-9a-fA-F]", "", h)
    if len(h) % 2:
        raise ValueError("odd number of hex digits")
    return bytes.fromhex(h)


# ------------------------------------------------------ frame -> pcap -------

UDP_PORT = 9999


def pcap_for(kind, payload, workdir, meta=None, name="v"):
    """Wrap one PDU for the given vector kind. Returns (pcap_path, tshark_prefs, tshark_extra)."""
    import framing  # local module

    path = os.path.join(workdir, re.sub(r"[^A-Za-z0-9_.-]", "_", name) + ".pcap")
    meta = meta or {}
    prefs, extra = [], []
    if kind in ("nas-5gs", "eap") or kind.startswith("nr-rrc."):
        write_pcap(path, LINKTYPE_USER0, [payload])
        prefs.append(user_dlt_opt(kind))
    elif kind == "sctp":
        write_pcap(path, LINKTYPE_RAW, [ipv4(132, payload)])
        prefs.append("sctp.checksum:crc-32c")
    elif kind == "ngap":
        p = sctp_data_packet(38412, 38412, 0x01020304, 1, 60, payload)
        write_pcap(path, LINKTYPE_RAW, [ipv4(132, p)])
        prefs.append("sctp.checksum:crc-32c")
    elif kind == "gtpu":
        write_pcap(path, LINKTYPE_RAW, [ipv4(17, udp(2152, 2152, payload))])
    elif kind == "pfcp":
        write_pcap(path, LINKTYPE_RAW, [ipv4(17, udp(8805, 8805, payload))])
    elif kind in ("mac-nr", "rlc-nr", "pdcp-nr", "sdap"):
        framed = framing.frame(kind, payload, meta)
        write_pcap(path, LINKTYPE_RAW, [ipv4(17, udp(UDP_PORT, UDP_PORT, framed))])
        extra += ["--enable-heuristic", HEURISTICS["pdcp-nr" if kind == "sdap" else kind]]
        # MAC-I verification needs the session keys, which a bare PDU does not carry.
        prefs.append("pdcp-nr.verify_integrity:FALSE")
        # DRB1 as configured by sw-nr (drb_bearer.rs): LCID 4, RLC UM 12-bit SN.
        prefs.append('uat:drb_bearerconfig:"LCID 4","1","UM, SN Len=12","UM, SN Len=12"')
    elif kind == "mac-nr-framed":
        # the framed variant omits the "mac-nr" signature (it is the heuristic/UDP marker)
        write_pcap(path, LINKTYPE_USER0, [framing.frame("mac-nr", payload, meta)[len(b"mac-nr"):]])
        prefs.append(user_dlt_opt("mac-nr-framed"))
    else:
        raise ValueError("unknown kind %r" % kind)
    return path, prefs, extra


def dissect(kind, payload, meta=None, name="v", keep=None):
    """Wrap + run tshark; returns (frames, tshark_stderr)."""
    d = keep or tempfile.mkdtemp(prefix="oracle-")
    try:
        path, prefs, extra = pcap_for(kind, payload, d, meta, name)
        return run_tshark(path, extra, prefs)
    finally:
        if keep is None:
            shutil.rmtree(d, ignore_errors=True)
