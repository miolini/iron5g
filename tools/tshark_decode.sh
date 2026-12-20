#!/bin/sh
# Decode hex PDUs with an independent Wireshark dissector.
# Usage: tools/tshark_decode.sh <dissector> <hex> [<hex> ...]
#   dissector: nas-5gs | nr-rrc.dl.dcch | nr-rrc.ul.dcch | nr-rrc.dl.ccch |
#              nr-rrc.ul.ccch | ngap (wrapped in SCTP PPID 60) | any name
#              accepted by tshark's user-DLT table.
# Exit 1 if any PDU decodes as malformed or with an error-level expert item.
# Feed encoder output programmatically; do not type hex by hand.
set -eu
command -v tshark >/dev/null || { echo "tshark not installed" >&2; exit 2; }
[ $# -ge 2 ] || { echo "usage: $0 <dissector> <hex>..." >&2; exit 2; }
diss=$1; shift
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
status=0
for hex in "$@"; do
  printf '%s\n' "$hex" | sed 's/../& /g; s/^/000000 /' > "$tmp/in.txt"
  if [ "$diss" = ngap ]; then
    text2pcap -q -S 38412,38412,60 "$tmp/in.txt" "$tmp/in.pcap"
    out=$(tshark -r "$tmp/in.pcap" -V -O ngap)
  else
    text2pcap -q -l 147 "$tmp/in.txt" "$tmp/in.pcap"
    out=$(tshark -o "uat:user_dlts:\"User 0 (DLT=147)\",\"$diss\",\"0\",\"\",\"0\",\"\"" -r "$tmp/in.pcap" -V)
  fi
  printf '%s\n' "$out" | awk 'f || /^DLT: 147|NG Application Protocol/ { f = 1; print }'
  if printf '%s\n' "$out" | grep -qiE 'malformed|Severity level: Error'; then
    echo "MALFORMED: $hex" >&2
    status=1
  fi
done
exit $status
