#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_binding_owner_boot_and_deadline_are_all_required() {
        let binding = "a".repeat(64);
        let receipt =
            Enrollment::issue_scoped(501, &binding, 9, 1000, &binding, 1, &binding, 1).unwrap();
        assert_eq!(Enrollment::decode(&receipt.encode()).unwrap(), receipt);
        assert!(receipt.matches(501, &binding, 9, 1000));
        assert!(!receipt.matches(501, &binding, 9, 31_000));
        assert!(!receipt.matches(501, &binding, 8, 1000));
        assert!(!receipt.matches(501, &binding, 9, 999));
        assert!(!receipt.matches(502, &binding, 9, 1000));
        assert!(!receipt.matches(501, &"b".repeat(64), 9, 1000));
        assert!(Enrollment::issue_scoped(0, &binding, 9, 1000, &binding, 1, &binding, 1).is_err());
        assert!(
            Enrollment::issue_scoped(501, "../lease", 9, 1000, &binding, 1, &binding, 1).is_err()
        );
        assert!(Enrollment::decode(&(receipt.encode() + "\n")).is_err());
    }
}

const SCHEMA: &str = "bez.native-watchdog-enrollment.v3";
const DURATION_MS: u64 = 30_000;

#[derive(Debug, PartialEq, Eq)]
pub struct Enrollment {
    uid: u32,
    binding: String,
    boot: u64,
    issued_ms: u64,
    route_scope: String,
    route_count: usize,
    dns_scope: String,
    dns_count: usize,
}
fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
impl Enrollment {
    pub fn issue_scoped(
        uid: u32,
        binding: &str,
        boot: u64,
        now_ms: u64,
        route_scope: &str,
        route_count: usize,
        dns_scope: &str,
        dns_count: usize,
    ) -> Result<Self, String> {
        if uid < 500
            || boot == 0
            || !valid_digest(binding)
            || !valid_digest(route_scope)
            || !(1..=4096).contains(&route_count)
            || !valid_digest(dns_scope)
            || !(1..=256).contains(&dns_count)
            || now_ms.checked_add(DURATION_MS + 100_000).is_none()
        {
            return Err("invalid native watchdog enrollment identity".into());
        }
        Ok(Self {
            uid,
            binding: binding.into(),
            boot,
            issued_ms: now_ms,
            route_scope: route_scope.into(),
            route_count,
            dns_scope: dns_scope.into(),
            dns_count,
        })
    }
    pub fn encode(&self) -> String {
        format!(
            "{SCHEMA}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
            self.uid,
            self.binding,
            self.boot,
            self.issued_ms,
            self.route_scope,
            self.route_count,
            self.dns_scope,
            self.dns_count
        )
    }
    pub fn decode(data: &str) -> Result<Self, String> {
        let parts: Vec<_> = data.lines().collect();
        if data.len() > 320 || parts.len() != 9 || parts[0] != SCHEMA {
            return Err("invalid native watchdog enrollment receipt".into());
        }
        let value = Self::issue_scoped(
            parts[1].parse().map_err(|_| "invalid enrolled owner")?,
            parts[2],
            parts[3].parse().map_err(|_| "invalid enrolled boot")?,
            parts[4].parse().map_err(|_| "invalid enrolled time")?,
            parts[5],
            parts[6]
                .parse()
                .map_err(|_| "invalid enrolled route count")?,
            parts[7],
            parts[8].parse().map_err(|_| "invalid enrolled DNS count")?,
        )?;
        if value.encode() != data {
            return Err("noncanonical native watchdog enrollment receipt".into());
        }
        Ok(value)
    }
    pub fn exact_scope(&self, hash: &str, count: usize) -> bool {
        self.route_scope == hash && self.route_count == count
    }
    pub fn exact_dns_scope(&self, hash: &str, count: usize) -> bool {
        self.dns_scope == hash && self.dns_count == count
    }
    pub fn expected_dns_digest(&self) -> &str {
        &self.dns_scope
    }
    pub fn expected_dns_count(&self) -> usize {
        self.dns_count
    }
    pub fn matches(&self, uid: u32, binding: &str, boot: u64, now_ms: u64) -> bool {
        self.uid == uid
            && self.boot == boot
            && self.binding == binding
            && now_ms
                .checked_sub(self.issued_ms)
                .is_some_and(|elapsed| elapsed < DURATION_MS)
    }
    pub fn allows_route_readback(
        &self,
        uid: u32,
        binding: &str,
        boot: u64,
        now_ms: u64,
        hash: &str,
        count: usize,
    ) -> bool {
        self.uid == uid
            && self.boot == boot
            && self.binding == binding
            && self.exact_scope(hash, count)
            && now_ms
                .checked_sub(self.issued_ms)
                .is_some_and(|elapsed| (DURATION_MS..=DURATION_MS + 100_000).contains(&elapsed))
    }
}

#[test]
fn readback_requires_exact_scope_same_boot_and_root_expiry_window() {
    let binding = "a".repeat(64);
    let scope = "b".repeat(64);
    let r = Enrollment::issue_scoped(501, &binding, 9, 1000, &scope, 3, &scope, 1).unwrap();
    assert_eq!(Enrollment::decode(&r.encode()).unwrap(), r);
    assert!(!r.allows_route_readback(501, &binding, 9, 30_999, &scope, 3));
    assert!(r.allows_route_readback(501, &binding, 9, 31_000, &scope, 3));
    assert!(!r.allows_route_readback(501, &binding, 9, 131_001, &scope, 3));
    assert!(!r.allows_route_readback(501, &binding, 8, 31_000, &scope, 3));
    assert!(!r.allows_route_readback(501, &binding, 9, 31_000, &scope, 4));
    assert!(!r.allows_route_readback(501, &binding, 9, 31_000, &binding, 3));
}

#[test]
fn dns_preimage_is_bound_to_same_opaque_transaction() {
    let a = "a".repeat(64);
    let b = "b".repeat(64);
    let r = Enrollment::issue_scoped(501, &a, 9, 1000, &a, 3, &b, 2).unwrap();
    assert_eq!(Enrollment::decode(&r.encode()).unwrap(), r);
    assert!(r.exact_dns_scope(&b, 2));
    assert!(!r.exact_dns_scope(&a, 2));
    assert!(!r.exact_dns_scope(&b, 3));
}
