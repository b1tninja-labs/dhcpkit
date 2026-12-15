//! Row `dhcp4.options.long`: split and repeated options (RFC 3396 sections 5 to 7).

mod common;

use common::raw_v4;
use dhcpkit::v4::{FIXED_LEN, Message, Op};

/// `(code, length)` of each option in one field, in order, stopping at END.
fn pieces(area: &[u8]) -> Vec<(u8, usize)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < area.len() && area[i] != 255 {
        if area[i] == 0 {
            i += 1;
            continue;
        }
        let len = usize::from(area[i + 1]);
        assert!(i + 2 + len <= area.len(), "a piece crosses the field end");
        out.push((area[i], len));
        i += 2 + len;
    }
    out
}

fn value(n: usize) -> Vec<u8> {
    (0..n).map(|i| u8::try_from(i % 251).unwrap()).collect()
}

#[test]
fn repeats_are_joined_in_the_order_options_file_sname() {
    let mut b = raw_v4(&[52, 1, 3, 224, 2, 1, 2, 9, 1, 0, 224, 1, 3, 255]);
    b[108..114].copy_from_slice(&[224, 1, 4, 224, 0, 255]);
    b[44..49].copy_from_slice(&[224, 2, 5, 6, 255]);
    let m = Message::decode(&b).unwrap();
    assert_eq!(m.options.get(224), Some(&[1, 2, 3, 4, 5, 6][..]));
    assert_eq!(m.options.get(9), Some(&[0][..]));
    assert_eq!(m.options.len(), 2);
}

#[test]
fn an_option_over_255_octets_is_split_and_reassembled() {
    for n in [255, 256, 510, 511, 700] {
        let mut m = Message::new(Op::Reply);
        m.options.set(224, value(n));
        let b = m.encode(1500).unwrap();
        let got = pieces(&b[FIXED_LEN..]);
        assert_eq!(got.len(), n.div_ceil(255), "{n}");
        assert!(got.iter().all(|&(c, l)| c == 224 && l <= 255), "{got:?}");
        assert_eq!(got.iter().map(|p| p.1).sum::<usize>(), n);
        let back = Message::decode(&b).unwrap();
        assert_eq!(back.options.get(224), Some(&value(n)[..]));
    }
}

#[test]
fn pieces_stay_inside_their_field() {
    // 300 octets with 60 in the options field: all three fields are needed.
    let mut m = Message::new(Op::Reply);
    m.options.set(224, value(230));
    let b = m.encode(300).unwrap();
    let main = pieces(&b[FIXED_LEN..]);
    let file = pieces(&b[108..236]);
    let sname = pieces(&b[44..108]);
    assert_eq!(main[0], (52, 1));
    assert_eq!(main[1].0, 224);
    assert_eq!((file[0].0, sname[0].0), (224, 224));
    assert_eq!(main[1].1 + file[0].1 + sname[0].1, 230);
    let back = Message::decode(&b).unwrap();
    assert_eq!(back.options.get(224), Some(&value(230)[..]));
}
