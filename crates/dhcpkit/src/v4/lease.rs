//! A small bounded lease pool, in memory, with the clock passed in.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use crate::error::ConfigError;

#[derive(Debug, Clone)]
struct Lease {
    /// Owning client key; `None` marks an address quarantined by DECLINE.
    key: Option<Vec<u8>>,
    expires: u64,
    bound: bool,
}

/// Address pool `first..=last` (host-order `u32`s). Memory is bounded by the
/// pool size, which the configuration caps.
#[derive(Debug)]
pub struct Leases {
    first: u32,
    last: u32,
    by_ip: BTreeMap<u32, Lease>,
    by_key: BTreeMap<Vec<u8>, u32>,
    hint: u32,
}

impl Leases {
    /// A pool of the inclusive host-order range `first..=last`.
    #[must_use]
    pub fn new(first: u32, last: u32) -> Self {
        Self {
            first,
            last,
            by_ip: BTreeMap::new(),
            by_key: BTreeMap::new(),
            hint: first,
        }
    }

    /// Whether `ip` (host order) lies inside the pool range.
    #[must_use]
    pub fn in_pool(&self, ip: u32) -> bool {
        (self.first..=self.last).contains(&ip)
    }

    fn expire(&mut self, now: u64) {
        let dead: Vec<u32> = self
            .by_ip
            .iter()
            .filter(|(_, l)| l.expires <= now)
            .map(|(ip, _)| *ip)
            .collect();
        for ip in dead {
            if let Some(Lease { key: Some(k), .. }) = self.by_ip.remove(&ip) {
                self.by_key.remove(&k);
            }
        }
    }

    /// The address currently held (offered or bound) by `key`.
    pub fn find(&mut self, key: &[u8], now: u64) -> Option<u32> {
        self.expire(now);
        self.by_key.get(key).copied()
    }

    /// Choose an address for `key`: its existing one, else `requested` if
    /// free, else the next free one. The address is held for `hold` seconds.
    pub fn allocate(
        &mut self,
        key: &[u8],
        requested: Option<u32>,
        now: u64,
        hold: u64,
    ) -> Option<u32> {
        self.expire(now);
        if let Some(&ip) = self.by_key.get(key) {
            if let Some(l) = self.by_ip.get_mut(&ip) {
                if !l.bound {
                    l.expires = now.saturating_add(hold);
                }
            }
            return Some(ip);
        }
        let wanted = requested.filter(|ip| self.in_pool(*ip) && !self.by_ip.contains_key(ip));
        let ip = if let Some(ip) = wanted {
            ip
        } else {
            let ip = self.next_free()?;
            self.hint = if ip >= self.last { self.first } else { ip + 1 };
            ip
        };
        self.by_ip.insert(
            ip,
            Lease {
                key: Some(key.to_vec()),
                expires: now.saturating_add(hold),
                bound: false,
            },
        );
        self.by_key.insert(key.to_vec(), ip);
        Some(ip)
    }

    fn next_free(&self) -> Option<u32> {
        // A reversed range is an empty pool.
        let size = u64::from(self.last.checked_sub(self.first)?) + 1;
        let mut ip = self.hint;
        for _ in 0..size {
            if !self.by_ip.contains_key(&ip) {
                return Some(ip);
            }
            ip = if ip >= self.last { self.first } else { ip + 1 };
        }
        None
    }

    /// Commit `ip` to `key` for `secs` seconds. `ip` must already be held by
    /// `key` (as returned by [`find`](Self::find)).
    pub fn bind(&mut self, ip: u32, key: &[u8], now: u64, secs: u64) {
        if let Some(l) = self.by_ip.get_mut(&ip) {
            if l.key.as_deref() == Some(key) {
                l.bound = true;
                l.expires = now.saturating_add(secs);
            }
        }
    }

    /// Drop the lease or offer held by `key`.
    pub fn release(&mut self, key: &[u8]) {
        if let Some(ip) = self.by_key.remove(key) {
            self.by_ip.remove(&ip);
        }
    }

    /// Quarantine `ip` after a DECLINE from its holder.
    pub fn decline(&mut self, ip: u32, key: &[u8], now: u64, quarantine: u64) {
        if self.by_key.get(key) == Some(&ip) {
            self.by_key.remove(key);
            self.by_ip.insert(
                ip,
                Lease {
                    key: None,
                    expires: now.saturating_add(quarantine),
                    bound: false,
                },
            );
        }
    }
}

/// A lease table with its range, lease time and offer hold stated once. It
/// lives in memory only, and every operation that depends on time takes `now`
/// in seconds.
///
/// At most [`capacity`](Self::capacity) addresses are held at once. When none
/// is free, [`offer`](Self::offer) returns `None` and there is nothing to put
/// in a DHCPOFFER.
#[derive(Debug)]
pub struct Pool {
    leases: Leases,
    lease_secs: u32,
    offer_hold_secs: u32,
}

impl Pool {
    /// A pool of the inclusive range `first..=last`.
    ///
    /// # Errors
    /// [`ConfigError`] when `first` is above `last` or a time is zero.
    pub fn new(
        first: Ipv4Addr,
        last: Ipv4Addr,
        lease_secs: u32,
        offer_hold_secs: u32,
    ) -> Result<Self, ConfigError> {
        if first > last {
            return Err(ConfigError("pool range is reversed"));
        }
        if lease_secs == 0 || offer_hold_secs == 0 {
            return Err(ConfigError("lease time and offer hold must be non-zero"));
        }
        Ok(Self {
            leases: Leases::new(first.into(), last.into()),
            lease_secs,
            offer_hold_secs,
        })
    }

    /// Number of addresses in the range.
    #[must_use]
    pub fn capacity(&self) -> u64 {
        u64::from(self.leases.last - self.leases.first) + 1
    }

    /// Seconds a committed lease lasts.
    #[must_use]
    pub fn lease_secs(&self) -> u32 {
        self.lease_secs
    }

    /// Seconds an offered address stays reserved.
    #[must_use]
    pub fn offer_hold_secs(&self) -> u32 {
        self.offer_hold_secs
    }

    /// Reserve an address to offer to `key`, as [`Leases::allocate`] chooses
    /// it, for the offer hold. `None` when the pool is exhausted.
    pub fn offer(&mut self, key: &[u8], requested: Option<Ipv4Addr>, now: u64) -> Option<Ipv4Addr> {
        self.leases
            .allocate(
                key,
                requested.map(u32::from),
                now,
                u64::from(self.offer_hold_secs),
            )
            .map(Ipv4Addr::from)
    }

    /// Lease `ip` to `key` for the lease time. Returns `false`, changing
    /// nothing, unless `key` holds `ip` at `now`.
    pub fn commit(&mut self, ip: Ipv4Addr, key: &[u8], now: u64) -> bool {
        if self.find(key, now) != Some(ip) {
            return false;
        }
        self.leases
            .bind(ip.into(), key, now, u64::from(self.lease_secs));
        true
    }

    /// The address offered or leased to `key` at `now`.
    pub fn find(&mut self, key: &[u8], now: u64) -> Option<Ipv4Addr> {
        self.leases.find(key, now).map(Ipv4Addr::from)
    }

    /// Free what `key` holds.
    pub fn release(&mut self, key: &[u8]) {
        self.leases.release(key);
    }

    /// Keep `ip`, declined by its holder `key`, out of use for
    /// `quarantine_secs`.
    pub fn decline(&mut self, ip: Ipv4Addr, key: &[u8], now: u64, quarantine_secs: u32) {
        self.leases
            .decline(ip.into(), key, now, u64::from(quarantine_secs));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocates_sequentially_and_sticks() {
        let mut l = Leases::new(10, 12);
        assert_eq!(l.allocate(b"a", None, 0, 60), Some(10));
        assert_eq!(l.allocate(b"b", None, 0, 60), Some(11));
        assert_eq!(l.allocate(b"a", None, 1, 60), Some(10));
    }

    #[test]
    fn honours_free_requested_address_only_in_pool() {
        let mut l = Leases::new(10, 12);
        assert_eq!(l.allocate(b"a", Some(12), 0, 60), Some(12));
        assert_eq!(l.allocate(b"b", Some(12), 0, 60), Some(10));
        assert_eq!(l.allocate(b"c", Some(99), 0, 60), Some(11));
    }

    #[test]
    fn exhaustion_and_expiry_reuse() {
        let mut l = Leases::new(10, 11);
        l.allocate(b"a", None, 0, 60).unwrap();
        l.allocate(b"b", None, 0, 60).unwrap();
        assert_eq!(l.allocate(b"c", None, 30, 60), None);
        assert_eq!(l.allocate(b"c", None, 60, 60), Some(10));
        assert_eq!(l.find(b"a", 60), None);
    }

    #[test]
    fn bound_lease_outlives_offer_hold() {
        let mut l = Leases::new(10, 11);
        let ip = l.allocate(b"a", None, 0, 10).unwrap();
        l.bind(ip, b"a", 0, 1000);
        assert_eq!(l.find(b"a", 500), Some(ip));
        assert_eq!(l.find(b"a", 1000), None);
    }

    #[test]
    fn release_and_decline() {
        let mut l = Leases::new(10, 11);
        l.allocate(b"a", None, 0, 60).unwrap();
        l.release(b"a");
        assert_eq!(l.find(b"a", 0), None);
        assert_eq!(l.allocate(b"b", None, 0, 60), Some(11));
        let ip2 = l.allocate(b"c", None, 0, 60).unwrap();
        // Decline from a non-holder is ignored.
        l.decline(ip2, b"zzz", 0, 300);
        assert_eq!(l.find(b"c", 1), Some(ip2));
        l.decline(ip2, b"c", 0, 300);
        assert_eq!(l.allocate(b"d", None, 1, 60), None);
        assert!(l.allocate(b"d", None, 300, 60).is_some());
    }

    #[test]
    fn single_address_pool_wraps() {
        let mut l = Leases::new(5, 5);
        assert_eq!(l.allocate(b"a", None, 0, 1), Some(5));
        assert_eq!(l.allocate(b"b", None, 0, 1), None);
        assert_eq!(l.allocate(b"b", None, 1, 1), Some(5));
    }
}
