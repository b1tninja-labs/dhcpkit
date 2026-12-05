//! Seeded mutation fuzzing of the `DHCPv4` codec. Every target must return
//! (never panic) on any mutation of a valid packet and on every prefix of
//! one; values that decode must survive a re-encode.
//!
//! Set `DHCPKIT_FUZZ_ITERATIONS` to run longer (default 2000 per target).

mod common;

use std::net::Ipv4Addr;

use common::*;
use dhcpkit::v4::{self, MessageType, code};

fn iterations() -> usize {
    std::env::var("DHCPKIT_FUZZ_ITERATIONS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2000)
}

fn mutate(rng: &mut SplitMix64, seed: &[u8]) -> Vec<u8> {
    let mut b = seed.to_vec();
    for _ in 0..=rng.below(4) {
        match rng.below(7) {
            0 if !b.is_empty() => {
                let i = rng.below(b.len());
                b[i] ^= 1 << rng.below(8);
            }
            1 if !b.is_empty() => {
                let i = rng.below(b.len());
                b[i] = [0, 1, 255, 254][rng.below(4)];
            }
            2 if !b.is_empty() => {
                let i = rng.below(b.len());
                b[i] = rng.byte();
            }
            3 => {
                let n = rng.below(b.len() + 1);
                b.truncate(n);
            }
            4 => {
                let i = rng.below(b.len() + 1);
                for _ in 0..=rng.below(8) {
                    b.insert(i, rng.byte());
                }
            }
            5 if !b.is_empty() => {
                let i = rng.below(b.len());
                let j = (i + rng.below(16)).min(b.len());
                b.drain(i..j);
            }
            6 if !b.is_empty() => {
                // duplicate a chunk
                let i = rng.below(b.len());
                let j = (i + rng.below(32)).min(b.len());
                let chunk = b[i..j].to_vec();
                for (k, c) in chunk.into_iter().enumerate() {
                    b.insert(i + k, c);
                }
            }
            _ => {}
        }
    }
    b
}

fn v4_seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    seeds.push(
        boot_client(MessageType::Discover, 1, 7)
            .encode(1472)
            .unwrap(),
    );
    let mut m = boot_client(MessageType::Request, 2, 0);
    m.options
        .set_ipv4(code::SERVER_ID, Ipv4Addr::new(192, 168, 1, 1));
    m.options
        .set_ipv4(code::REQUESTED_IP, Ipv4Addr::new(192, 168, 1, 100));
    m.options
        .set(code::PARAM_REQUEST_LIST, [1, 3, 6, 43, 60, 66, 67]);
    seeds.push(m.encode(1472).unwrap());
    // Overloaded message with a long option split across fields.
    let mut m = boot_client(MessageType::Inform, 3, 9);
    m.options.set(code::DOMAIN_NAME, vec![b'd'; 100]);
    m.options.set(code::HOST_NAME, vec![b'h'; 40]);
    seeds.push(m.encode(300).unwrap());
    // A vendor option with sub-options, opaque to the codec.
    let mut m = boot_client(MessageType::Request, 4, 7);
    m.options.set(
        code::VENDOR_SPECIFIC,
        [6, 1, 8, 8, 5, 1, 1, 10, 0, 0, 1, 71, 4, 0, 1, 0, 0, 255].to_vec(),
    );
    seeds.push(m.encode(1472).unwrap());
    seeds
}

/// A decoded message with a cookie must re-encode and decode equal; the
/// accessors must not panic either way.
fn exercise_v4(data: &[u8]) {
    if let Ok(m) = v4::Message::decode(data) {
        let _ = (m.client_key(), m.message_type(), m.reply_skeleton());
        if m.has_cookie {
            if let Ok(re) = m.encode(8192) {
                let back = v4::Message::decode(&re).expect("re-encoded message decodes");
                assert_eq!(back, m, "round trip of {data:?}");
            }
        }
    }
}

#[test]
fn v4_mutation_fuzz_never_panics() {
    let seeds = v4_seeds();
    let mut rng = SplitMix64(0x5EED_0001);
    for _ in 0..iterations() {
        let seed = &seeds[rng.below(seeds.len())];
        let data = mutate(&mut rng, seed);
        exercise_v4(&data);
    }
}

#[test]
fn v4_every_prefix_of_every_seed_is_safe() {
    for seed in v4_seeds() {
        for cut in 0..=seed.len() {
            exercise_v4(&seed[..cut]);
        }
    }
}

#[test]
fn v4_random_bytes_are_safe() {
    let mut rng = SplitMix64(0x5EED_0002);
    for _ in 0..iterations() / 4 {
        let n = rng.below(700);
        let data: Vec<u8> = (0..n).map(|_| rng.byte()).collect();
        exercise_v4(&data);
        // The same bytes behind a valid header and cookie.
        let mut framed = vec![0u8; 240];
        framed[0] = 1;
        framed[1] = 1;
        framed[2] = 6;
        framed[236..240].copy_from_slice(&v4::MAGIC_COOKIE);
        framed.extend_from_slice(&data);
        exercise_v4(&framed);
    }
}

#[test]
fn v4_allocation_is_bounded_under_hostile_option_floods() {
    // 1400 one-byte options with distinct-ish codes must not blow up and
    // must decode to at most 254 distinct entries.
    let mut buf = vec![0u8; 240];
    buf[0] = 1;
    buf[2] = 6;
    buf[236..240].copy_from_slice(&v4::MAGIC_COOKIE);
    for i in 0..460usize {
        let c = 1 + u8::try_from(i % 250).unwrap();
        // 52 is the overload option and has its own length rules.
        buf.extend_from_slice(&[if c == 52 { 200 } else { c }, 1, 7]);
    }
    let m = v4::Message::decode(&buf).unwrap();
    assert!(m.options.len() <= 250);
    let total: usize = m.options.iter().map(|(_, v)| v.len()).sum();
    assert!(total <= buf.len());
}

#[test]
fn splitmix64_matches_reference_vector() {
    // Reference outputs for seed 0 from the splitmix64 definition
    // (Vigna), used so a typo in the generator cannot silently weaken the
    // fuzz corpus.
    let mut r = SplitMix64(0);
    assert_eq!(r.next(), 0xE220_A839_7B1D_CDAF);
    assert_eq!(r.next(), 0x6E78_9E6A_A1B9_65F4);
}
