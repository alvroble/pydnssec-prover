// Writes tests/data/rollover/*.bin: the mattcorallo.com. algorithm-rollover proofs that dnssec-prover
// 0.6.11 added a unit test for, rebuilt from that test's own fixtures (see fixtures.rs).
//
//     cargo run --release --locked -- ../../tests/data/rollover
//
// It prints what 0.6.11's public verify_rr_stream says about each proof as it writes it.
#[allow(unused_variables)] // the dropped verify_* calls used these
mod fixtures;
use dnssec_prover::rr::RR;
use dnssec_prover::ser::{parse_rr_stream, write_rr};
use dnssec_prover::validation::verify_rr_stream;

pub mod base64 {
    pub fn decode(s: &str) -> Result<Vec<u8>, ()> {
        const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let (mut out, mut buf, mut bits) = (Vec::new(), 0u32, 0);
        for c in s.bytes().filter(|c| *c != b'=') {
            buf = (buf << 6) | A.iter().position(|a| *a == c).ok_or(())? as u32;
            bits += 6;
            if bits >= 8 { bits -= 8; out.push((buf >> bits) as u8); }
        }
        Ok(out)
    }
}
pub trait FromHex: Sized { fn from_hex(s: &str) -> Result<Self, ()>; }
impl FromHex for Vec<u8> {
    fn from_hex(s: &str) -> Result<Self, ()> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| ())).collect()
    }
}

fn build(sigs: Vec<dnssec_prover::rr::RRSig>) -> Vec<u8> {
    let mut out = Vec::new();
    for rr in fixtures::root_dnskey().1 { write_rr(&rr, 1, &mut out); }
    for rr in fixtures::com_dnskey().1 { write_rr(&rr, 1, &mut out); }
    for rr in fixtures::mattcorallo_dnskey().1 { write_rr(&rr, 1, &mut out); }
    for txt in fixtures::mattcorallo_txt_record().0 { write_rr(&txt, 1, &mut out); }
    for sig in sigs { write_rr(&RR::RRSig(sig), 1, &mut out); }
    out
}

fn main() {
    let dir = std::env::args().nth(1).expect("output dir");
    let (_, published, unpublished) = fixtures::mattcorallo_txt_record();
    for (file, proof) in [("both-signatures.bin", build(vec![published, unpublished.clone()])),
                          ("unpublished-key-only.bin", build(vec![unpublished]))] {
        let rrs = parse_rr_stream(&proof).unwrap();
        match verify_rr_stream(&rrs) {
            Ok(v) => println!("{}: valid, {} records, valid_from {} expires {} ttl {}",
                file, v.verified_rrs.len(), v.valid_from, v.expires, v.max_cache_ttl),
            Err(e) => println!("{}: {:?}", file, e),
        }
        std::fs::write(format!("{}/{}", dir, file), &proof).unwrap();
    }
}
