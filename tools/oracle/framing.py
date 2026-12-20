"""Framing headers that let Wireshark dissect bare L2 PDUs (WP-07).

Formats from Wireshark's packet-mac-nr.h, packet-rlc-nr.h, packet-pdcp-nr.h
("UDP framing format" sections, fetched 2026-11-15). Each returns the bytes to
place in a UDP payload (heuristic dissectors mac_nr_udp / rlc_nr_udp /
pdcp_nr_udp) or in a user-DLT frame (mac-nr-framed).

SDAP (TS 37.324) has no framing of its own: Wireshark's SDAP dissector is
called from PDCP-NR when the PDCP_NR_SDAP_HEADER_TAG announces an SDAP header,
so SDAP PDUs are wrapped as PDCP user-plane PDUs whose payload begins with the
SDAP header (see `sdap_in_pdcp`).
"""
import struct

RADIO_FDD, RADIO_TDD = 1, 2
RNTI = {"none": 0, "p": 1, "ra": 2, "c": 3, "si": 4, "cs": 5, "msgb": 6}
RLC_MODE = {"tm": 1, "um": 2, "am": 4}
PDCP_PLANE_SIG, PDCP_PLANE_USER = 1, 2


def _i(meta, key, default):
    v = meta.get(key, default)
    return int(str(v), 0)


def mac_nr(payload, direction, rnti_type, rnti=None, ueid=None, harq=None, sfn_slot=None, radio=RADIO_TDD):
    h = b"mac-nr" + bytes([radio, direction, rnti_type])
    if rnti is not None:
        h += b"\x02" + struct.pack("!H", rnti)
    if ueid is not None:
        h += b"\x03" + struct.pack("!H", ueid)
    if harq is not None:
        h += b"\x06" + bytes([harq])
    if sfn_slot is not None:
        h += b"\x07" + struct.pack("!HH", *sfn_slot)
    return h + b"\x01" + payload


def rlc_nr(payload, mode, sn_len, direction=None, ueid=None, bearer_type=None, bearer_id=None):
    h = b"rlc-nr" + bytes([mode, sn_len])
    if direction is not None:
        h += b"\x02" + bytes([direction])
    if ueid is not None:
        h += b"\x03" + struct.pack("!H", ueid)
    if bearer_type is not None:
        h += b"\x04" + bytes([bearer_type])
    if bearer_id is not None:
        h += b"\x05" + bytes([bearer_id])
    return h + b"\x01" + payload


def pdcp_nr(payload, plane, sn_len=None, direction=None, bearer_type=None, bearer_id=None, ueid=None,
            maci=False, sdap_mask=None, cipher_disabled=False):
    h = b"pdcp-nr" + bytes([plane])
    if sn_len is not None:
        h += b"\x02" + bytes([sn_len])  # mandatory for user plane
    if direction is not None:
        h += b"\x03" + bytes([direction])
    if bearer_type is not None:
        h += b"\x04" + bytes([bearer_type])
    if bearer_id is not None:
        h += b"\x05" + bytes([bearer_id])
    if ueid is not None:
        h += b"\x06" + struct.pack("!H", ueid)
    if maci:
        h += b"\x0f"
    if sdap_mask is not None:
        h += b"\x10" + bytes([sdap_mask])
    if cipher_disabled:
        h += b"\x11"
    return h + b"\x01" + payload


def sdap_in_pdcp(sdap_pdu, direction, sn_len=12, drb=1):
    """SDAP data PDU (header + SDU) carried inside an unciphered PDCP-NR DRB data PDU.

    The PDCP header here is a minimal 12/18-bit SN data PDU with SN=0; `sdap_pdu` is what
    the SDAP entity would hand to PDCP. Direction 0=UL (UL SDAP header present), 1=DL.
    """
    if sn_len == 12:
        pdcp = bytes([0x80, 0x00]) + sdap_pdu
    else:
        pdcp = bytes([0x80, 0x00, 0x00]) + sdap_pdu
    mask = 0x01 if direction == 0 else 0x02
    return pdcp_nr(pdcp, PDCP_PLANE_USER, sn_len, direction, 5, drb, sdap_mask=mask, cipher_disabled=True)


def frame(kind, payload, meta):
    """Build the framed bytes for a vector `kind` from emitter `meta` (strings)."""
    if kind == "mac-nr":
        rnti = meta.get("rnti")
        return mac_nr(payload, _i(meta, "dir", 0), _i(meta, "rnti_type", 3),
                      rnti=int(rnti, 0) if rnti else None)
    if kind == "rlc-nr":
        return rlc_nr(payload, _i(meta, "mode", 2), _i(meta, "sn", 12), _i(meta, "dir", 1), 1, 5, 1)
    if kind == "pdcp-nr":
        plane = _i(meta, "plane", 2)
        if plane == 2:
            return pdcp_nr(payload, plane, _i(meta, "sn", 12), _i(meta, "dir", 0), 5, 1, 1, cipher_disabled=True)
        return pdcp_nr(payload, plane, None, _i(meta, "dir", 0), _i(meta, "bearer_type", 1),
                       _i(meta, "bearer_id", 1), 1, maci=bool(_i(meta, "maci", 0)))
    if kind == "sdap":
        return sdap_in_pdcp(payload, _i(meta, "dir", 1), _i(meta, "sn", 12))
    raise ValueError(kind)
