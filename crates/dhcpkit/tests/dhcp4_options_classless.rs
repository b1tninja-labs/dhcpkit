//! Row `dhcp4.options.classless`: RFC 3442 "Classless Route Option Format",
//! "Local Subnet Routes", "DHCP Server Administrator Responsibilities";
//! [MS-DHCPE] 2.2.8 for option 249.

use std::net::Ipv4Addr;

use dhcpkit::v4::Options;
use dhcpkit::v4::classless::{
    CLASSLESS_STATIC_ROUTE, ClasslessError, MS_CLASSLESS_STATIC_ROUTE, Route,
    apply_router_suppression, decode, encode, get, omit_router_options,
};

fn r(w: u8, d: [u8; 4], router: [u8; 4]) -> Route {
    Route {
        width: w,
        destination: Ipv4Addr::from(d),
        router: Ipv4Addr::from(router),
    }
}

#[test]
fn codes_are_121_and_249() {
    // RFC 3442 "Classless Route Option Format"; [MS-DHCPE] 2.2.8.
    assert_eq!(CLASSLESS_STATIC_ROUTE, 121);
    assert_eq!(MS_CLASSLESS_STATIC_ROUTE, 249);
}

#[test]
fn rfc3442_descriptor_examples_encode_as_printed() {
    // The table in "Classless Route Option Format": 0 -> 0; 10/8 -> 8.10;
    // 10.0.0/24 -> 24.10.0.0; 10.17/16 -> 16.10.17; 10.229.0.128/25 -> 25.10.229.0.128;
    // 10.198.122.47/32 -> 32.10.198.122.47.
    let router = [1, 2, 3, 4];
    let cases: [(u8, [u8; 4], &[u8]); 6] = [
        (0, [0; 4], &[0]),
        (8, [10, 0, 0, 0], &[8, 10]),
        (24, [10, 0, 0, 0], &[24, 10, 0, 0]),
        (16, [10, 17, 0, 0], &[16, 10, 17]),
        (25, [10, 229, 0, 128], &[25, 10, 229, 0, 128]),
        (32, [10, 198, 122, 47], &[32, 10, 198, 122, 47]),
    ];
    for (w, d, desc) in cases {
        let mut want = desc.to_vec();
        want.extend_from_slice(&router);
        assert_eq!(encode(&[r(w, d, router)]).unwrap(), want, "width {w}");
        assert_eq!(decode(&want).unwrap(), vec![r(w, d, router)], "width {w}");
    }
}

#[test]
fn round_trip_many_routes() {
    let routes = vec![
        r(0, [0; 4], [10, 0, 0, 1]),
        r(24, [192, 168, 5, 0], [0, 0, 0, 0]),
        r(32, [1, 2, 3, 4], [10, 0, 0, 2]),
    ];
    assert_eq!(decode(&encode(&routes).unwrap()).unwrap(), routes);
}

#[test]
fn bits_outside_the_mask_are_zeroed() {
    // RFC 3442 "DHCP Client Behavior": 129.210.177.132 with 255.255.255.128
    // installs 129.210.177.128.
    let data = [25, 129, 210, 177, 132, 9, 9, 9, 9];
    let got = decode(&data).unwrap();
    assert_eq!(got[0].destination, Ipv4Addr::new(129, 210, 177, 128));
    // Encode masks too.
    let enc = encode(&[r(25, [129, 210, 177, 132], [9; 4])]).unwrap();
    assert_eq!(enc, [25, 129, 210, 177, 128, 9, 9, 9, 9]);
}

#[test]
fn width_above_32_is_rejected() {
    // Width is "the number of one bits in the mask"; 33 has no encoding.
    assert_eq!(
        decode(&[33, 1, 2, 3, 4, 5, 1, 1, 1, 1]),
        Err(ClasslessError::BadWidth(33))
    );
    assert_eq!(
        decode(&[255, 0, 0, 0, 0]),
        Err(ClasslessError::BadWidth(255))
    );
    assert_eq!(
        encode(&[r(33, [0; 4], [0; 4])]),
        Err(ClasslessError::BadWidth(33))
    );
}

#[test]
fn empty_option_and_empty_list_are_rejected() {
    // RFC 3442: "its minimum length is 5 bytes".
    assert_eq!(decode(&[]), Err(ClasslessError::Empty));
    assert_eq!(encode(&[]), Err(ClasslessError::Empty));
}

#[test]
fn missing_router_and_truncated_descriptor_are_distinct() {
    assert_eq!(
        decode(&[24, 10, 0]),
        Err(ClasslessError::TruncatedDescriptor)
    );
    assert_eq!(
        decode(&[24, 10, 0, 0, 1, 2, 3]),
        Err(ClasslessError::MissingRouter)
    );
    assert_eq!(decode(&[0]), Err(ClasslessError::MissingRouter));
}

#[test]
fn every_prefix_of_a_valid_option_is_error_or_a_whole_route_prefix() {
    let routes = vec![
        r(0, [0; 4], [10, 0, 0, 1]),
        r(25, [10, 229, 0, 128], [10, 0, 0, 2]),
        r(16, [10, 17, 0, 0], [0; 4]),
        r(32, [10, 198, 122, 47], [10, 0, 0, 3]),
    ];
    let full = encode(&routes).unwrap();
    // Offsets at which a whole number of routes has been consumed.
    let mut boundaries = vec![0usize];
    for rt in &routes {
        boundaries.push(boundaries.last().unwrap() + 1 + usize::from(rt.width).div_ceil(8) + 4);
    }
    for cut in 0..=full.len() {
        let res = decode(&full[..cut]);
        if cut == 0 {
            assert_eq!(res, Err(ClasslessError::Empty));
        } else if boundaries.contains(&cut) {
            let n = boundaries.iter().position(|b| *b == cut).unwrap();
            assert_eq!(res.unwrap(), routes[..n].to_vec(), "cut {cut}");
        } else {
            assert!(res.is_err(), "cut {cut} must fail");
        }
    }
}

#[test]
fn get_reads_either_code_from_options() {
    let data = encode(&[r(8, [10, 0, 0, 0], [10, 0, 0, 1])]).unwrap();
    let mut o = Options::new();
    assert!(get(&o, 121).is_none());
    o.set(MS_CLASSLESS_STATIC_ROUTE, data);
    assert!(get(&o, 121).is_none());
    assert_eq!(get(&o, 249).unwrap().unwrap().len(), 1);
}

#[test]
fn server_omits_router_when_client_asked_for_the_option() {
    // RFC 3442 "DHCP Server Administrator Responsibilities": SHOULD NOT include
    // Router or Static Routes when sending CSR to a client that requested it.
    assert!(omit_router_options(&[121, 3, 33], 121, true));
    assert!(!omit_router_options(&[3, 33], 121, true));
    assert!(!omit_router_options(&[121, 3], 121, false));
    // Microsoft's code is its own request.
    assert!(!omit_router_options(&[121, 3], 249, true));
    assert!(omit_router_options(&[249, 3], 249, true));
}

#[test]
fn suppression_removes_router_and_static_routes_only_when_asked() {
    let mut o = Options::new();
    o.set(121, encode(&[r(0, [0; 4], [10, 0, 0, 1])]).unwrap());
    o.set(3, [10, 0, 0, 1]);
    o.set(33, [1, 1, 1, 1, 2, 2, 2, 2]);
    o.set(6, [8, 8, 8, 8]);

    let mut unasked = o.clone();
    assert!(!apply_router_suppression(&mut unasked, &[3, 6], 121));
    assert_eq!(unasked, o);

    assert!(apply_router_suppression(&mut o, &[121, 3, 6], 121));
    assert!(!o.contains(3) && !o.contains(33));
    assert!(o.contains(121) && o.contains(6));
}
