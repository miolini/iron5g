//! Test-only oracle harness: feeds encoder output through Wireshark's
//! independent `nr-rrc` dissectors (tshark) and compares decoded leaf values
//! with the value that was encoded. Tests skip (not fail) when tshark or
//! text2pcap is missing; malformed packets and error-level expert items fail.

use super::engine::*;
use crate::maps::HashMap;
use std::io::Write;
use std::process::Command;

pub fn tshark_available() -> bool {
    Command::new("tshark").arg("-v").output().map(|o| o.status.success()).unwrap_or(false)
        && Command::new("text2pcap").arg("-h").output().map(|o| o.status.success()).unwrap_or(false)
}

/// Dissect every payload with `dissector` (e.g. `nr-rrc.dl.dcch`). Returns
/// the verbose per-packet text. Err on malformed / error-level expert info.
pub fn dissect(dissector: &str, payloads: &[Vec<u8>]) -> Result<Vec<String>, String> {
    let first = dissect_raw(dissector, payloads)?;
    let mut out = Vec::new();
    for (p, r) in payloads.iter().zip(first) {
        match r {
            Ok(t) => out.push(t),
            Err(e) => {
                // Wireshark quirk: an empty SEQUENCE {} (nonCriticalExtension)
                // that ends exactly at the last byte raises a bounds error.
                // Retry once with one zero padding byte (MAC padding is
                // always allowed after a PER encoding).
                let mut padded = p.clone();
                padded.push(0);
                match dissect_raw(dissector, &[padded]).map(|mut v| v.remove(0)) {
                    Ok(Ok(t)) => out.push(t),
                    _ => return Err(e),
                }
            }
        }
    }
    Ok(out)
}

fn dissect_raw(dissector: &str, payloads: &[Vec<u8>]) -> Result<Vec<Result<String, String>>, String> {
    static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let id = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("sw-nr-rrc-oracle-{}-{id}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let txt = dir.join("in.txt");
    let pcap = dir.join("in.pcap");
    {
        let mut f = std::fs::File::create(&txt).map_err(|e| e.to_string())?;
        for p in payloads {
            let hex: Vec<String> = p.iter().map(|b| format!("{b:02x}")).collect();
            writeln!(f, "000000 {}", hex.join(" ")).map_err(|e| e.to_string())?;
        }
    }
    let st = Command::new("text2pcap").args(["-q", "-l", "147"]).arg(&txt).arg(&pcap).status().map_err(|e| e.to_string())?;
    if !st.success() {
        return Err("text2pcap failed".into());
    }
    let uat = format!("uat:user_dlts:\"User 0 (DLT=147)\",\"{dissector}\",\"0\",\"\",\"0\",\"\"");
    let out = Command::new("tshark").args(["-o", &uat, "-r"]).arg(&pcap).arg("-V").output().map_err(|e| e.to_string())?;
    let _ = std::fs::remove_dir_all(&dir);
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let mut frames: Vec<String> = Vec::new();
    for line in text.lines() {
        if line.starts_with("Frame ") && line.contains(": Packet,") {
            frames.push(String::new());
        }
        if let Some(f) = frames.last_mut() {
            f.push_str(line);
            f.push('\n');
        }
    }
    if frames.len() != payloads.len() {
        return Err(format!("expected {} frames, tshark gave {}", payloads.len(), frames.len()));
    }
    let mut res = Vec::new();
    for (i, f) in frames.iter().enumerate() {
        if !f.contains("NR Radio Resource Control") {
            res.push(Err(format!("packet {i}: not dissected as NR RRC\n{f}")));
            continue;
        }
        let lower = f.to_lowercase();
        if lower.contains("malformed") || lower.contains("severity level: error") || lower.contains("expert info (error") {
            let hex: String = payloads[i].iter().map(|b| format!("{b:02x}")).collect();
            res.push(Err(format!("packet {i} malformed/expert error ({hex}):\n{}", f.lines().skip_while(|l| !l.starts_with("DLT:")).collect::<Vec<_>>().join("\n"))));
        } else {
            res.push(Ok(f.clone()));
        }
    }
    Ok(res)
}

fn parse_leaves(frame: &str) -> HashMap<(String, i64), usize> {
    let mut m = HashMap::new();
    for line in frame.lines().skip_while(|l| !l.starts_with("DLT:")) {
        let t = line.trim_start();
        let Some((name, val)) = t.split_once(": ") else { continue };
        let name = if name.ends_with(" item") {
            name.rsplit(' ').nth(1).map(|p| format!("{p}_item")).unwrap_or_default()
        } else {
            name.rsplit(' ').next().unwrap_or(name).to_string()
        };
        let name = name.as_str();
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
            continue;
        }
        let val = val.trim();
        let parsed = if let Some(rest) = val.strip_suffix(')') {
            rest.rsplit_once('(').and_then(|(_, n)| n.parse::<i64>().ok())
        } else {
            None
        }
        .or(match val {
            "True" => Some(1),
            "False" => Some(0),
            _ => val.split_whitespace().next().and_then(|n| {
                let end = n.char_indices().find(|(i, c)| !(c.is_ascii_digit() || (*i == 0 && *c == '-'))).map(|(i, _)| i).unwrap_or(n.len());
                n[..end].parse::<i64>().ok()
            }),
        });
        if let Some(n) = parsed {
            *m.entry((name.to_string(), n)).or_insert(0) += 1;
        }
    }
    m
}

fn flatten(ty: &Ty, v: &V, out: &mut Vec<(String, i64)>) {
    match (ty, v) {
        (Ty::Seq(d), V::Seq(fs)) => {
            for (n, fv) in fs {
                let f = d.root.iter().chain(d.adds.iter().flat_map(|a| a.fields.iter())).find(|f| f.name == *n);
                let Some(f) = f else { continue };
                leaf_or_recurse(n, f.ty, fv, out);
            }
        }
        (Ty::Choice(d), V::Choice(n, inner)) => {
            if let Some((_, t)) = d.alts.iter().find(|(an, _)| an == n) {
                match (t, &**inner) {
                    // tshark labels integer list items of a CHOICE alternative "<alt> item"
                    (Ty::SeqOf { elem, .. }, V::List(l)) if matches!(**elem, Ty::Int { .. }) && n.starts_with("sCS") => {
                        for e in l {
                            if let V::Int(i) = e {
                                out.push((format!("{n}_item"), *i));
                            }
                        }
                    }
                    _ => leaf_or_recurse(n, t, inner, out),
                }
            }
        }
        (Ty::SeqOf { elem, .. }, V::List(l)) => {
            for e in l {
                flatten(elem, e, out);
            }
        }
        (Ty::Contain(t), v) => flatten(t, v, out),
        _ => {}
    }
}

fn leaf_or_recurse(name: &str, ty: &Ty, v: &V, out: &mut Vec<(String, i64)>) {
    match (ty, v) {

        (Ty::Contain(t), v) => leaf_or_recurse(name, t, v, out),
        (Ty::Enum(d), V::Enum(i)) => {
            // only enumerators the dissector knows by name carry their index
            if *i < d.names.len() as u32 {
                out.push((name.to_string(), i64::from(*i)));
            }
        }
        (_, V::Int(i)) => out.push((name.to_string(), *i)),
        (_, V::Bool(b)) => out.push((name.to_string(), i64::from(*b))),
        _ => flatten(ty, v, out),
    }
}

/// Every named integer/enum/boolean leaf of `v` must appear (by name and
/// value, with multiplicity) among the leaves tshark decoded. `skip` lists
/// field names whose dissector representation differs (scaled values etc.).
pub fn compare(ty: &Ty, v: &V, frame: &str, skip: &[&str]) -> Result<(), String> {
    let mut want = Vec::new();
    flatten(ty, v, &mut want);
    let mut have = parse_leaves(frame);
    let mut missing = Vec::new();
    for (n, val) in want {
        // Wireshark 4.6.x predates the Rel-19 RRC additions (WP-NTN02): their leaves are not decoded.
        if skip.contains(&n.as_str()) || n.ends_with("-r19") {
            continue;
        }
        match have.get_mut(&(n.clone(), val)) {
            Some(c) if *c > 0 => *c -= 1,
            _ => missing.push(format!("{n}={val}")),
        }
    }
    if missing.is_empty() {
        Ok(())
    } else {
        Err(format!("tshark did not report {missing:?}"))
    }
}

/// Valid minimal 5GMM Identity Request used for random NAS-carrying fields
/// (random NAS bytes would make the nested NAS dissector report malformed).
pub const VALID_NAS: [u8; 4] = [0x7e, 0x00, 0x5b, 0x01];

/// Replace NAS payloads and drop optional fields that carry nested protocol
/// payloads tshark would decode (`drop`), so random bytes cannot trip nested
/// dissectors. Everything else keeps its random value.
fn sanitize(ty: &Ty, v: &mut V, drop: &[&str]) {
    match (ty, v) {
        (Ty::Seq(d), V::Seq(fs)) => {
            let all: Vec<&Field> = d.root.iter().chain(d.adds.iter().flat_map(|a| a.fields.iter())).collect();
            fs.retain(|(n, _)| !(drop.contains(n) && all.iter().any(|f| f.name == *n && f.optional)));
            for (n, fv) in fs.iter_mut() {
                if *n == "dedicatedNAS-Message" {
                    *fv = V::Octets(VALID_NAS.to_vec());
                } else if let Some(f) = all.iter().find(|f| f.name == *n) {
                    sanitize(f.ty, fv, drop);
                }
            }
        }
        (Ty::Choice(d), V::Choice(n, inner)) => {
            if let Some((_, t)) = d.alts.iter().find(|(an, _)| an == n) {
                sanitize(t, inner, drop);
            }
        }
        (Ty::SeqOf { elem, .. }, V::List(l)) => {
            for e in l {
                if core::ptr::eq(*elem, &super::ies_common::DEDICATED_NAS) {
                    *e = V::Octets(VALID_NAS.to_vec());
                } else {
                    sanitize(elem, e, drop);
                }
            }
        }
        (Ty::Contain(t), v) => sanitize(t, v, drop),
        _ => {}
    }
}

/// Fuzz `n` random values through tshark and compare decoded leaves.
/// Returns Ok(false) (skipped) when tshark is unavailable.
/// Optional octet-string fields holding nested protocol payloads.
const DROP_NESTED: &[&str] = &["lateNonCriticalExtension", "dedicatedSIB1-Delivery", "dedicatedSystemInformationDelivery", "nas-Container", "ue-CapabilityRAT-Container"];

pub fn tshark_fuzz(dissector: &str, ty: &Ty, n: usize, seed: u64, skip: &[&str]) -> Result<bool, String> {
    tshark_fuzz_avoid(dissector, ty, n, seed, skip, &[])
}

fn contains_alt(v: &V, names: &[&str]) -> bool {
    match v {
        V::Choice(n, i) => names.contains(n) || contains_alt(i, names),
        V::Seq(f) => f.iter().any(|(_, x)| contains_alt(x, names)),
        V::List(l) => l.iter().any(|x| contains_alt(x, names)),
        _ => false,
    }
}

/// As [`tshark_fuzz`], regenerating values that contain a CHOICE alternative
/// from `avoid` (messages whose nested payload cannot be random).
pub fn tshark_fuzz_avoid(dissector: &str, ty: &Ty, n: usize, seed: u64, skip: &[&str], avoid: &[&str]) -> Result<bool, String> {
    if !tshark_available() {
        eprintln!("SKIP: tshark/text2pcap not installed");
        return Ok(false);
    }
    let mut rng = Rng(seed | 1);
    let mut vals = Vec::new();
    for _ in 0..n {
        let mut v = random_value(&mut rng, ty, 0);
        while contains_alt(&v, avoid) {
            v = random_value(&mut rng, ty, 0);
        }
        prune_unsupported(ty, &mut v);
        sanitize(ty, &mut v, DROP_NESTED);
        let (bytes, _) = encode(ty, &v).map_err(|e| format!("encode {e:?}: {v:?}"))?;
        vals.push((bytes, v));
    }
    let frames = dissect(dissector, &vals.iter().map(|(b, _)| b.clone()).collect::<Vec<_>>()).map_err(|e| {
        let culprit = vals.iter().find(|(b, _)| {
            let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
            e.contains(&format!("({hex})"))
        });
        format!("{e}\nvalue: {:?}", culprit.map(|c| &c.1))
    })?;
    for (i, ((_, v), f)) in vals.iter().zip(frames.iter()).enumerate() {
        compare(ty, v, f, skip).map_err(|e| format!("value {i}: {e}\n{v:?}\n{f}"))?;
    }
    Ok(true)
}

/// Dissect one encoded value and return its text; `None` when tshark is missing.
pub fn tshark_text(dissector: &str, bytes: &[u8]) -> Option<String> {
    if !tshark_available() {
        eprintln!("SKIP: tshark/text2pcap not installed");
        return None;
    }
    Some(dissect(dissector, &[bytes.to_vec()]).unwrap_or_else(|e| panic!("{e}")).remove(0))
}
