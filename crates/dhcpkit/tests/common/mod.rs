//! Shared helpers for the codec integration tests.
//!
//! Each test binary uses a different subset, so every item is marked
//! `dead_code` individually rather than hiding the lint for the module.

use dhcpkit::v4::{MAGIC_COOKIE, Message, MessageType, Op, code};

/// splitmix64, the seeded generator used by the fuzz tests.
#[allow(dead_code)]
pub struct SplitMix64(pub u64);

#[allow(dead_code)]
impl SplitMix64 {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn byte(&mut self) -> u8 {
        self.next().to_le_bytes()[0]
    }

    /// A value in `0..n` (`n` must be non-zero).
    pub fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % n as u64).unwrap()
    }
}

/// xorshift64* (Vigna), the seeded generator used by the hostile tests.
/// The state must not be zero.
#[allow(dead_code)]
pub struct Xorshift64(pub u64);

#[allow(dead_code)]
impl Xorshift64 {
    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    pub fn byte(&mut self) -> u8 {
        self.next().to_le_bytes()[3]
    }

    /// A value in `0..n` (`n` must be non-zero).
    pub fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % n as u64).unwrap()
    }
}

/// A hardware address for client `n`.
#[allow(dead_code)]
pub fn mac(n: u8) -> [u8; 6] {
    [0x02, 0, 0, 0, 0, n]
}

/// A client message of type `mt` from `mac(n)`.
#[allow(dead_code)]
pub fn client(mt: MessageType, n: u8) -> Message {
    let mut m = Message::new(Op::Request);
    m.xid = 0x1000 + u32::from(n);
    m.chaddr[..6].copy_from_slice(&mac(n));
    m.options.set(code::MESSAGE_TYPE, [mt.to_u8()]);
    m
}

/// A client message carrying the options a network boot ROM sends: vendor
/// class, architecture, interface type and UUID. The codec treats them as
/// opaque octets; they only make the seeds realistic.
#[allow(dead_code)]
pub fn boot_client(mt: MessageType, n: u8, arch: u16) -> Message {
    let mut m = client(mt, n);
    m.options.set(
        code::VENDOR_CLASS,
        format!("PXEClient:Arch:{arch:05}:UNDI:003016"),
    );
    m.options.set(code::CLIENT_ARCH, arch.to_be_bytes());
    m.options.set(code::CLIENT_NDI, [1, 3, 16]);
    let mut uuid = vec![0u8];
    uuid.extend(0xA0u8..0xB0);
    m.options.set(code::CLIENT_UUID, uuid);
    m
}

/// Call `f` once for every single-bit flip of `seed`.
#[allow(dead_code)]
pub fn for_each_bit_flip(seed: &[u8], mut f: impl FnMut(&[u8])) {
    let mut b = seed.to_vec();
    for i in 0..b.len() {
        for bit in 0..8 {
            b[i] ^= 1 << bit;
            f(&b);
            b[i] ^= 1 << bit;
        }
    }
}

/// A BOOTREQUEST header (op 1, Ethernet, hlen 6) with the magic cookie and
/// `options` appended verbatim.
#[allow(dead_code)]
pub fn raw_v4(options: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; 240];
    b[0] = 1;
    b[1] = 1;
    b[2] = 6;
    b[236..240].copy_from_slice(&MAGIC_COOKIE);
    b.extend_from_slice(options);
    b
}
