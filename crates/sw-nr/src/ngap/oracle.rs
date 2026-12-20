//! Test-only bridge to Wireshark's independent NGAP dissector.
//!
//! `check` wraps one NGAP PDU in SCTP DATA (PPID 60, port 38412) with
//! `text2pcap`, decodes it with `tshark`, fails on any malformed or expert
//! finding, and asserts dissected field values (`field`, `value`): the
//! value must be among the values of that field in the packet.

use std::io::Write;
use std::process::{Command, Stdio};

static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn have_tools() -> bool {
    Command::new("tshark").arg("-v").stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok()
        && Command::new("text2pcap").arg("-h").stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Decode `pdu` and assert every `(field, value)` pair. Returns the hex.
pub fn check(name: &str, pdu: &[u8], expect: &[(&str, &str)]) -> String {
    if !have_tools() {
        panic!("tshark/text2pcap not installed: NGAP oracle check for {name} cannot run");
    }
    let dir = std::env::temp_dir().join(format!("ngap_oracle_{}_{}_{}", std::process::id(), SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed), name.replace(['/', ' '], "_")));
    std::fs::create_dir_all(&dir).unwrap();
    let txt = dir.join("in.txt");
    let pcap = dir.join("in.pcap");
    let mut text = String::new();
    for (n, chunk) in pdu.chunks(16).enumerate() {
        text.push_str(&format!("{:06x}", n * 16));
        for b in chunk {
            text.push_str(&format!(" {b:02x}"));
        }
        text.push('\n');
    }
    std::fs::File::create(&txt).unwrap().write_all(text.as_bytes()).unwrap();
    let st = Command::new("text2pcap")
        .args(["-q", "-S", "38412,38412,60"])
        .arg(&txt)
        .arg(&pcap)
        .status()
        .expect("text2pcap");
    assert!(st.success(), "text2pcap failed for {name}");

    let mut fields: Vec<&str> = vec!["_ws.malformed", "_ws.expert.message", "ngap.procedureCode"];
    for (f, _) in expect {
        if !fields.contains(f) {
            fields.push(f);
        }
    }
    let mut cmd = Command::new("tshark");
    cmd.arg("-r").arg(&pcap).args(["-T", "fields", "-E", "separator=|", "-E", "occurrence=a", "-E", "aggregator=,"]);
    for f in &fields {
        cmd.args(["-e", f]);
    }
    let out = cmd.output().expect("tshark");
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let line = stdout.lines().next().unwrap_or("");
    let cols: Vec<&str> = line.split('|').collect();
    assert!(cols.len() == fields.len(), "{name}: tshark gave no packet: {stdout:?} {}", String::from_utf8_lossy(&out.stderr));
    assert!(cols[0].is_empty(), "{name}: malformed PDU {}", hex(pdu));
    assert!(cols[1].is_empty(), "{name}: expert finding {:?} for {}", cols[1], hex(pdu));
    assert!(!cols[2].is_empty(), "{name}: tshark found no NGAP procedureCode in {}", hex(pdu));
    for (f, v) in expect {
        let idx = fields.iter().position(|x| x == f).unwrap();
        let got: Vec<&str> = cols[idx].split(',').collect();
        assert!(got.contains(v), "{name}: tshark {f} = {:?}, expected {v:?} (pdu {})", cols[idx], hex(pdu));
    }
    let _ = std::fs::remove_dir_all(&dir);
    hex(pdu)
}
