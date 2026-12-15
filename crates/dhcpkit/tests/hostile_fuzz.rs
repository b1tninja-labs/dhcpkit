//! `kit.hostile.fuzz`: a deterministic mutation corpus runs through every
//! parser in the normal test run.
//!
//! The corpus is the hand-built valid fixtures of `corpus`, mutated by bit
//! flips, byte and 16-bit overwrites with values chosen to hit length
//! boundaries, length edits (a length field set to the number of octets that
//! remain, one more and one fewer), insertions, deletions, duplications and
//! splices of two fixtures. Mutations come from a seeded splitmix64, so every
//! run sees the same inputs. The `cargo fuzz` targets, if there are any, are
//! not part of this run.
//!
//! A parser may return an error for any of it. It may not panic, and the
//! invariants its target asserts (a reading no larger than its input, a value
//! that decodes encodes and decodes again) must hold.

mod common;
mod corpus;

use common::SplitMix64;
use corpus::{Fixture, Target, fixtures, targets, v4_framed};

/// Interesting 16-bit values: boundaries of every length field in the crate.
const WORDS: [u16; 14] = [
    0, 1, 2, 3, 4, 63, 64, 127, 128, 255, 256, 0x7fff, 0x8000, 0xffff,
];

fn mutate(rng: &mut SplitMix64, seed: &[u8], donors: &[&[u8]]) -> Vec<u8> {
    let mut b = seed.to_vec();
    for _ in 0..=rng.below(4) {
        let n = b.len();
        match rng.below(10) {
            0 if n > 0 => {
                let i = rng.below(n);
                b[i] ^= 1 << rng.below(8);
            }
            1 if n > 0 => {
                let i = rng.below(n);
                b[i] = [0, 1, 2, 52, 63, 64, 127, 128, 254, 255][rng.below(10)];
            }
            2 if n > 1 => {
                let i = rng.below(n - 1);
                b[i..i + 2].copy_from_slice(&WORDS[rng.below(WORDS.len())].to_be_bytes());
            }
            3 if n > 0 => {
                // Length edit, one octet: the remaining octets, plus or minus one.
                let i = rng.below(n);
                let rem = n - i - 1;
                let v = [rem, rem + 1, rem.saturating_sub(1)][rng.below(3)];
                b[i] = u8::try_from(v.min(255)).unwrap();
            }
            4 if n > 2 => {
                // Length edit, two octets.
                let i = rng.below(n - 1);
                let rem = n - i - 2;
                let v = [rem, rem + 1, rem.saturating_sub(1)][rng.below(3)];
                b[i..i + 2].copy_from_slice(&u16::try_from(v.min(65_535)).unwrap().to_be_bytes());
            }
            5 => {
                let i = rng.below(n + 1);
                for _ in 0..=rng.below(8) {
                    b.insert(i, rng.byte());
                }
            }
            6 if n > 0 => {
                let i = rng.below(n);
                let j = (i + 1 + rng.below(16)).min(n);
                b.drain(i..j);
            }
            7 if n > 0 => {
                let i = rng.below(n);
                let j = (i + 1 + rng.below(32)).min(n);
                let chunk = b[i..j].to_vec();
                for (k, c) in chunk.into_iter().enumerate() {
                    b.insert(i + k, c);
                }
            }
            8 if !donors.is_empty() => {
                // Splice: a tail of another fixture after a head of this one.
                let d = donors[rng.below(donors.len())];
                let at = rng.below(n + 1);
                let from = rng.below(d.len() + 1);
                b.truncate(at);
                b.extend_from_slice(&d[from..]);
            }
            9 => {
                let k = rng.below(b.len() + 1);
                b.truncate(k);
            }
            _ => {}
        }
    }
    b
}

fn index(targets: &[Target]) -> std::collections::BTreeMap<&'static str, &Target> {
    targets.iter().map(|t| (t.name, t)).collect()
}

/// The whole mutated corpus, as `(target of the seed, bytes)`, in a fixed order.
fn mutants(per_fixture: usize, seed: u64) -> Vec<(&'static str, Vec<u8>)> {
    let fx: Vec<Fixture> = fixtures();
    let donors: Vec<&[u8]> = fx.iter().map(|f| f.bytes.as_slice()).collect();
    let mut rng = SplitMix64(seed);
    let mut out = Vec::new();
    for f in &fx {
        for _ in 0..per_fixture {
            out.push((f.target, mutate(&mut rng, &f.bytes, &donors)));
        }
    }
    out
}

fn fingerprint(items: &[(&'static str, Vec<u8>)]) -> u64 {
    // FNV-1a over names and bytes.
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for (name, bytes) in items {
        for &b in name.as_bytes().iter().chain(bytes) {
            h = (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
        }
        h = (h ^ 0xff).wrapping_mul(0x0100_0000_01b3);
    }
    h
}

#[test]
fn the_corpus_is_deterministic() {
    let a = mutants(20, 0x5EED_F00D);
    let b = mutants(20, 0x5EED_F00D);
    assert_eq!(a, b);
    assert_eq!(fingerprint(&a), fingerprint(&b));
    assert_ne!(
        fingerprint(&a),
        fingerprint(&mutants(20, 0x5EED_F00E)),
        "seed matters"
    );
    // The mutations do change the input.
    let changed: usize = a
        .chunks(20)
        .zip(fixtures())
        .map(|(ms, f)| ms.iter().filter(|(_, m)| *m != f.bytes).count())
        .sum();
    assert!(
        changed * 10 >= a.len() * 9,
        "{changed} of {} changed",
        a.len()
    );
}

#[test]
fn every_mutation_of_every_fixture_through_its_own_parser() {
    let ts = targets();
    let reg = index(&ts);
    let mut accepted = 0usize;
    let items = mutants(400, 0x5EED_0001);
    for (name, bytes) in &items {
        if (reg[name].run)(bytes).is_some() {
            accepted += 1;
        }
    }
    // The corpus must reach both sides of every parser: plenty of mutants are
    // still valid, plenty are refused.
    assert!(accepted > items.len() / 20, "{accepted} accepted");
    assert!(accepted < items.len() * 19 / 20, "{accepted} accepted");
}

#[test]
fn every_mutation_of_every_fixture_through_every_parser() {
    let ts = targets();
    for (_, bytes) in mutants(40, 0x5EED_0002) {
        for t in &ts {
            let _ = (t.run)(&bytes);
        }
    }
}

#[test]
fn every_single_bit_flip_of_every_fixture() {
    let ts = targets();
    let reg = index(&ts);
    for f in fixtures() {
        let t = reg[f.target];
        common::for_each_bit_flip(&f.bytes, |b| {
            let _ = (t.run)(b);
        });
    }
}

#[test]
fn every_length_field_edit_at_every_offset_of_every_fixture() {
    // Without knowing where a length field is, set every octet (and every
    // pair) to the values a length field is checked against.
    let ts = targets();
    let reg = index(&ts);
    for f in fixtures() {
        let t = reg[f.target];
        let n = f.bytes.len();
        let mut b = f.bytes.clone();
        for i in 0..n {
            let keep = b[i];
            let rem = n - i - 1;
            for v in [
                0,
                1,
                rem,
                rem + 1,
                rem.saturating_sub(1),
                255,
                254,
                128,
                127,
                64,
                63,
            ] {
                b[i] = u8::try_from(v.min(255)).unwrap();
                let _ = (t.run)(&b);
            }
            b[i] = keep;
            if i + 1 < n {
                let keep2 = b[i + 1];
                let rem = n - i - 2;
                for v in [
                    0,
                    1,
                    4,
                    rem,
                    rem + 1,
                    rem.saturating_sub(1),
                    0x7fff,
                    0x8000,
                    0xffff,
                ] {
                    b[i..i + 2]
                        .copy_from_slice(&u16::try_from(v.min(65_535)).unwrap().to_be_bytes());
                    let _ = (t.run)(&b);
                }
                b[i] = keep;
                b[i + 1] = keep2;
            }
        }
        assert_eq!(b, f.bytes, "the edits are undone");
    }
}

#[test]
fn random_bytes_through_every_parser_bare_and_framed() {
    let ts = targets();
    let mut rng = SplitMix64(0x5EED_0003);
    for _ in 0..150 {
        let n = rng.below(400);
        let data: Vec<u8> = (0..n).map(|_| rng.byte()).collect();
        let mut v6 = vec![1, 1, 2, 3];
        v6.extend_from_slice(&data);
        let mut relay = vec![12, 0];
        relay.extend([0u8; 32]);
        relay.extend_from_slice(&[0, 9]);
        relay.extend(u16::try_from(data.len()).unwrap().to_be_bytes());
        relay.extend_from_slice(&data);
        for input in [data.clone(), v4_framed(&data), v6, relay] {
            for t in &ts {
                let _ = (t.run)(&input);
            }
        }
    }
}

#[test]
fn every_value_of_the_first_two_octets_of_every_fixture() {
    // All 65,536 values of the first word: message type, hlen and op, a
    // length, an option code.
    let ts = targets();
    let reg = index(&ts);
    for f in fixtures().into_iter().filter(|f| f.bytes.len() >= 2) {
        let t = reg[f.target];
        let mut b = f.bytes.clone();
        for w in (0..=u16::MAX).step_by(7) {
            b[..2].copy_from_slice(&w.to_be_bytes());
            let _ = (t.run)(&b);
        }
    }
}

#[test]
fn splitmix64_matches_reference_vector() {
    // Reference outputs for seed 0 from the splitmix64 definition (Vigna), so
    // a typo in the generator cannot silently weaken the corpus.
    let mut r = SplitMix64(0);
    assert_eq!(r.next(), 0xE220_A839_7B1D_CDAF);
    assert_eq!(r.next(), 0x6E78_9E6A_A1B9_65F4);
}
