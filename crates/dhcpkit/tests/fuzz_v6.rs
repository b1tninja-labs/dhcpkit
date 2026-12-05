//! Seeded mutation fuzzing of the `DHCPv6` codec. Every target must return
//! (never panic) on any mutation of a valid packet and on every prefix of
//! one; values that decode must survive a re-encode.
//!
//! Set `DHCPKIT_FUZZ_ITERATIONS` to run longer (default 2000 per target).

use dhcpkit::v6::{
    self, IaAddr, IaNa, Message, MessageType, Nii, Opt, StatusCode, code, parse_arch_types,
    parse_bootfile_params,
};

fn iterations() -> usize {
    std::env::var("DHCPKIT_FUZZ_ITERATIONS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2000)
}

/// `SplitMix64` (Vigna), seeded explicitly so every run is the same.
struct SplitMix64(u64);

impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn byte(&mut self) -> u8 {
        self.next().to_le_bytes()[0]
    }

    /// A value in `0..n` (`n` must be non-zero).
    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % n as u64).unwrap()
    }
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

fn seeds() -> Vec<Vec<u8>> {
    let mut a = Message::new(MessageType::Solicit, [1, 2, 3]);
    a.set(code::CLIENTID, [1, 2, 3, 4]);
    a.set_oro(&[59, 60, 61]);
    a.set_client_arch_types(&[7]);
    a.set(code::NII, [1, 3, 16]);
    a.options.push(Opt::new(
        code::IA_NA,
        IaNa {
            iaid: 5,
            t1: 0,
            t2: 0,
            options: vec![Opt::new(code::IAADDR, [0u8; 24])],
        }
        .encode()
        .unwrap(),
    ));
    let mut b = Message::new(MessageType::Request, [4, 5, 6]);
    b.set(code::CLIENTID, [1, 2, 3, 4]);
    b.set(code::SERVERID, [0, 3, 0, 1, 2, 3]);
    b.set_oro(&[59]);
    let mut c = Message::new(MessageType::InformationRequest, [7, 8, 9]);
    c.set_oro(&[59, 60]);
    vec![
        a.encode().unwrap(),
        b.encode().unwrap(),
        c.encode().unwrap(),
    ]
}

/// Decode `data` and drive every accessor over the result.
fn exercise(data: &[u8]) {
    if let Ok(m) = Message::decode(data) {
        assert_eq!(Message::decode(&m.encode().unwrap()).unwrap(), m);
        let _ = m.oro();
        let _ = m.client_arch_types();
        let _ = m.nii();
        for ia in m.ia_nas() {
            for a in ia.addresses() {
                assert_eq!(IaAddr::decode(&a.encode().unwrap()).unwrap(), a);
            }
        }
        if let Some(p) = m.get(v6::code::BOOTFILE_PARAM) {
            let _ = parse_bootfile_params(p);
        }
    }
}

#[test]
fn v6_mutation_fuzz_never_panics() {
    let seeds = seeds();
    let mut rng = SplitMix64(0x5EED_0004);
    for _ in 0..iterations() {
        let idx = rng.below(seeds.len());
        let data = mutate(&mut rng, &seeds[idx]);
        exercise(&data);
    }
}

#[test]
fn v6_every_prefix_is_safe() {
    for seed in seeds() {
        for cut in 0..=seed.len() {
            exercise(&seed[..cut]);
        }
    }
}

#[test]
fn v6_random_bytes_are_safe() {
    let mut rng = SplitMix64(0x5EED_0005);
    for _ in 0..iterations() / 4 {
        let n = rng.below(300);
        let data: Vec<u8> = (0..n).map(|_| rng.byte()).collect();
        exercise(&data);
        // The same bytes behind a valid SOLICIT header.
        let mut framed = vec![1, 1, 2, 3];
        framed.extend_from_slice(&data);
        exercise(&framed);
    }
}

#[test]
fn v6_option_value_parsers_survive_mutation() {
    let ia = IaNa {
        iaid: 9,
        t1: 1,
        t2: 2,
        options: vec![Opt::new(code::IAADDR, [0u8; 24])],
    }
    .encode()
    .unwrap();
    let addr = IaAddr {
        addr: std::net::Ipv6Addr::LOCALHOST,
        preferred: 1,
        valid: 2,
        options: vec![],
    }
    .encode()
    .unwrap();
    let status = StatusCode {
        status: 2,
        message: "no addresses".into(),
    }
    .encode();
    let seeds = [
        ia,
        addr,
        status,
        vec![0, 3, b'a', b'b', b'c', 0, 0],
        vec![0, 7, 0, 16],
        vec![1, 3, 16],
    ];
    let mut rng = SplitMix64(0x5EED_0006);
    for _ in 0..iterations() {
        let idx = rng.below(seeds.len());
        let data = mutate(&mut rng, &seeds[idx]);
        if let Ok(ia) = IaNa::decode(&data) {
            if let Ok(enc) = ia.encode() {
                assert_eq!(IaNa::decode(&enc).unwrap(), ia);
            }
        }
        if let Ok(a) = IaAddr::decode(&data) {
            if let Ok(enc) = a.encode() {
                assert_eq!(IaAddr::decode(&enc).unwrap(), a);
            }
        }
        if let Ok(s) = StatusCode::decode(&data) {
            assert_eq!(s.status, u16::from_be_bytes([data[0], data[1]]));
        }
        let _ = parse_bootfile_params(&data);
        if let Ok(list) = parse_arch_types(&data) {
            assert_eq!(v6::encode_arch_types(&list), data);
        }
        if let Ok(n) = Nii::parse(&data) {
            assert_eq!(n.to_bytes().as_slice(), data.as_slice());
        }
    }
}

#[test]
fn v6_allocation_is_bounded_under_hostile_option_floods() {
    // 16000 empty options are 64 KB in; the decoder must hold exactly that
    // many entries and no more.
    let mut b = vec![1, 0, 0, 0];
    for i in 0..16_000u16 {
        b.extend_from_slice(&i.to_be_bytes());
        b.extend_from_slice(&[0, 0]);
    }
    let m = Message::decode(&b).unwrap();
    assert_eq!(m.options.len(), 16_000);
    assert!(m.options.len() <= b.len() / 4);
    let total: usize = m.options.iter().map(|o| o.data.len()).sum();
    assert_eq!(total, 0);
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
