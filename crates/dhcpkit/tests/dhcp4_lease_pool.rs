//! Row `dhcp4.lease.pool`: an in-memory pool with a stated capacity, lease
//! time and offer hold, driven by `now` (RFC 2131 sections 2.2 and 4.3.1).

use std::net::Ipv4Addr;

use dhcpkit::v4::Leases;
use dhcpkit::v4::typed::Pool;

fn ip(n: u8) -> Ipv4Addr {
    Ipv4Addr::new(10, 0, 0, n)
}

fn pool(first: u8, last: u8) -> Pool {
    Pool::new(ip(first), ip(last), 1000, 30).unwrap()
}

#[test]
fn capacity_and_times_are_stated() {
    let p = pool(10, 13);
    assert_eq!(p.capacity(), 4);
    assert_eq!((p.lease_secs(), p.offer_hold_secs()), (1000, 30));
    let all = Pool::new(Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST, 1, 1).unwrap();
    assert_eq!(all.capacity(), 1 << 32);
}

#[test]
fn bad_configurations_are_errors() {
    assert!(Pool::new(ip(2), ip(1), 1, 1).is_err());
    assert!(Pool::new(ip(1), ip(2), 0, 1).is_err());
    assert!(Pool::new(ip(1), ip(2), 1, 0).is_err());
    assert!(Pool::new(ip(1), ip(1), 1, 1).is_ok());
}

#[test]
fn an_offer_is_held_for_the_hold_time_of_now() {
    let mut p = pool(10, 10);
    assert_eq!(p.offer(b"a", None, 100), Some(ip(10)));
    assert_eq!(p.offer(b"b", None, 129), None);
    assert_eq!(p.offer(b"b", None, 130), Some(ip(10)));
}

#[test]
fn a_committed_lease_lasts_the_lease_time() {
    let mut p = pool(10, 10);
    let a = p.offer(b"a", None, 0).unwrap();
    assert!(p.commit(a, b"a", 29));
    assert_eq!(p.find(b"a", 1028), Some(a));
    assert_eq!(p.offer(b"b", None, 1028), None);
    assert_eq!(p.offer(b"b", None, 1029), Some(a));
}

#[test]
fn commit_needs_a_live_hold_by_that_client() {
    let mut p = pool(10, 11);
    let a = p.offer(b"a", None, 0).unwrap();
    assert!(!p.commit(a, b"b", 1));
    assert!(!p.commit(ip(11), b"a", 1));
    assert!(!p.commit(a, b"a", 30), "the offer lapsed");
    assert_eq!(p.find(b"a", 30), None);
}

#[test]
fn exhaustion_yields_no_offer() {
    let mut p = pool(10, 12);
    for k in 0..3u8 {
        assert!(p.offer(&[k], None, 0).is_some());
    }
    assert_eq!(p.offer(b"late", None, 0), None);
    assert_eq!(p.offer(b"late", Some(ip(11)), 0), None);
    assert_eq!(p.offer(b"late", Some(ip(99)), 0), None);
}

#[test]
fn no_address_outside_the_pool_is_ever_offered() {
    let top = Ipv4Addr::BROADCAST;
    let ranges = [
        (ip(10), ip(13)),
        (Ipv4Addr::new(255, 255, 255, 253), top),
        (Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED),
    ];
    for (first, last) in ranges {
        let mut p = Pool::new(first, last, 7, 3).unwrap();
        let outside = [ip(9), ip(14), top, Ipv4Addr::UNSPECIFIED];
        for n in 0..400u32 {
            let key = [(n % 11) as u8];
            let wanted = outside[n as usize % outside.len()];
            let now = u64::from(n / 2);
            if let Some(a) = p.offer(&key, Some(wanted), now) {
                assert!(first <= a && a <= last, "{a} outside {first}-{last}");
                if n % 3 == 0 {
                    p.commit(a, &key, now);
                } else if n % 7 == 0 {
                    p.decline(a, &key, now, 2);
                } else if n % 5 == 0 {
                    p.release(&key);
                }
            }
        }
    }
}

#[test]
fn release_frees_and_decline_withholds() {
    let mut p = pool(10, 10);
    let a = p.offer(b"a", None, 0).unwrap();
    p.release(b"a");
    assert_eq!(p.offer(b"b", None, 0), Some(a));
    p.decline(a, b"b", 0, 50);
    assert_eq!(p.offer(b"c", None, 49), None);
    assert_eq!(p.offer(b"c", None, 50), Some(a));
}

#[test]
fn a_reversed_leases_range_is_empty_and_does_not_panic() {
    let mut l = Leases::new(12, 10);
    assert_eq!(l.allocate(b"a", None, 0, 60), None);
    assert_eq!(l.allocate(b"a", Some(11), 0, 60), None);
}
