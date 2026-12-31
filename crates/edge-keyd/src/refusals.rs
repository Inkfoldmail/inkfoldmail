//! The counts of refused connections that wait for the audit. Pure, and of a fixed size whatever the callers do.

use crate::callers::{Caller, Role};

/// How many UIDs without a role get a count of their own.
const UIDS: usize = 16;

#[derive(Debug, Default)]
pub struct Refusals {
    edge_smtpd: u64,
    edge_out: u64,
    edge_spool: u64,
    /// Filled from the front. A place is free while its count is zero.
    uids: [(u32, u64); UIDS],
    other_uid: u64,
}

impl Refusals {
    /// A count stops at its largest value.
    pub fn add(&mut self, caller: Caller, count: u64) {
        let total = match caller {
            Caller::Known(Role::EdgeSmtpd) => &mut self.edge_smtpd,
            Caller::Known(Role::EdgeOut) => &mut self.edge_out,
            Caller::Known(Role::EdgeSpool) => &mut self.edge_spool,
            Caller::Uid(uid) => {
                let mut places = self.uids.iter_mut();
                match places.find(|(taken, total)| *total == 0 || *taken == uid) {
                    Some((taken, total)) => {
                        *taken = uid;
                        total
                    }
                    None => &mut self.other_uid,
                }
            }
            Caller::OtherUid => &mut self.other_uid,
        };
        *total = total.saturating_add(count);
    }

    /// Every count that is not zero.
    pub fn counts(self) -> impl Iterator<Item = (Caller, u64)> {
        let roles = [
            (Caller::Known(Role::EdgeSmtpd), self.edge_smtpd),
            (Caller::Known(Role::EdgeOut), self.edge_out),
            (Caller::Known(Role::EdgeSpool), self.edge_spool),
        ];
        let uids = self.uids.map(|(uid, count)| (Caller::Uid(uid), count));
        roles
            .into_iter()
            .chain(uids)
            .chain([(Caller::OtherUid, self.other_uid)])
            .filter(|(_, count)| *count != 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counts(added: impl IntoIterator<Item = (Caller, u64)>) -> Vec<(Caller, u64)> {
        let mut refusals = Refusals::default();
        for (caller, count) in added {
            refusals.add(caller, count);
        }
        refusals.counts().collect()
    }

    #[test]
    fn each_role_and_each_uid_has_a_count_of_its_own() {
        let smtpd = Caller::Known(Role::EdgeSmtpd);
        let out = Caller::Known(Role::EdgeOut);
        let added = [
            (Caller::OtherUid, 1),
            (Caller::Uid(9), 1),
            (out, 2),
            (Caller::Uid(0), 4),
            (smtpd, 1),
            (Caller::Uid(9), 5),
            (out, 1),
        ];
        let expected = [
            (smtpd, 1),
            (out, 3),
            (Caller::Uid(9), 6),
            (Caller::Uid(0), 4),
            (Caller::OtherUid, 1),
        ];
        assert_eq!(counts(added), expected);
        assert_eq!(counts([]), []);
    }

    #[test]
    fn inv_5_refused_connections_of_the_link_and_of_edge_smtpd_are_counted_apart() {
        let smtpd = Caller::Known(Role::EdgeSmtpd);
        let spool = Caller::Known(Role::EdgeSpool);
        let added = [(spool, 2), (smtpd, 1), (spool, 1)];
        assert_eq!(counts(added), [(smtpd, 1), (spool, 3)]);
    }

    #[test]
    fn inv_5_the_17th_uid_goes_to_the_common_count() {
        let uids = |uids: std::ops::Range<u32>| uids.map(|uid| (Caller::Uid(uid), 1));
        assert_eq!(counts(uids(1..17)), uids(1..17).collect::<Vec<_>>());
        // The 17th and the 18th, a peer without a UID, and one that has its place already.
        let more = [(Caller::OtherUid, 1), (Caller::Uid(16), 1)];
        let mut expected: Vec<_> = uids(1..16).collect();
        expected.extend([(Caller::Uid(16), 2), (Caller::OtherUid, 3)]);
        assert_eq!(counts(uids(1..19).chain(more)), expected);
    }

    #[test]
    fn inv_5_a_count_stops_at_its_largest_value() {
        for caller in [Caller::Uid(9), Caller::OtherUid] {
            let added = [(caller, u64::MAX - 1), (caller, 1), (caller, 1)];
            assert_eq!(counts(added), [(caller, u64::MAX)]);
        }
    }
}
