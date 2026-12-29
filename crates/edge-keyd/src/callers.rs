//! Who may ask for what (B2.4, B5.4). The kernel says who the caller is, never the caller. Pure.

use std::fmt;

inkfold_obs::claim_carries_no_mail_data! {
    /// A process that may connect.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Role { EdgeSmtpd, EdgeOut }
}

inkfold_obs::claim_carries_no_mail_data! {
    /// What a request asks for.
    #[expect(clippy::enum_variant_names, reason = "the names of the frames")]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Operation { SignTls, SignSeal, SignDkim }
}

impl Role {
    /// The one table. What it does not name is refused.
    pub fn may(self, operation: Operation) -> bool {
        matches!(
            (self, operation),
            (Self::EdgeSmtpd, Operation::SignTls | Operation::SignSeal)
                | (Self::EdgeOut, Operation::SignDkim)
        )
    }
}

/// Whom an audit entry is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Caller {
    Known(Role),
    /// A UID without a role.
    Uid(u32),
    /// Other or no UID: callers without a place of their own in the counts, and peers without a UID.
    OtherUid,
}

/// The UID of each role.
#[derive(Debug)]
pub struct Callers {
    edge_smtpd: u32,
    edge_out: u32,
}

/// Two roles have one UID, or a role has UID 0. Each process of the edge has a UID of its own (B3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UidsRefused;

impl fmt::Display for UidsRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("each role needs a UID of its own that is not 0")
    }
}

impl std::error::Error for UidsRefused {}

impl Callers {
    pub fn new(edge_smtpd: u32, edge_out: u32) -> Result<Self, UidsRefused> {
        if edge_smtpd == edge_out || edge_smtpd == 0 || edge_out == 0 {
            return Err(UidsRefused);
        }
        Ok(Self {
            edge_smtpd,
            edge_out,
        })
    }

    pub fn role(&self, uid: u32) -> Option<Role> {
        if uid == self.edge_smtpd {
            Some(Role::EdgeSmtpd)
        } else if uid == self.edge_out {
            Some(Role::EdgeOut)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_two_uids_have_a_role() {
        let callers = Callers::new(71, 72).unwrap();
        for (uid, role) in [
            (71, Some(Role::EdgeSmtpd)),
            (72, Some(Role::EdgeOut)),
            (0, None),
            (70, None),
            (73, None),
            (u32::MAX, None),
        ] {
            assert_eq!(callers.role(uid), role, "{uid}");
        }
    }

    #[test]
    fn only_edge_smtpd_may_ask_for_a_tls_signature() {
        assert!(Role::EdgeSmtpd.may(Operation::SignTls));
        assert!(!Role::EdgeOut.may(Operation::SignTls));
    }

    #[test]
    fn only_edge_smtpd_may_ask_for_a_seal() {
        assert!(Role::EdgeSmtpd.may(Operation::SignSeal));
        assert!(!Role::EdgeOut.may(Operation::SignSeal));
    }

    #[test]
    fn only_edge_out_may_ask_for_dkim_signatures() {
        assert!(Role::EdgeOut.may(Operation::SignDkim));
        assert!(!Role::EdgeSmtpd.may(Operation::SignDkim));
    }

    #[test]
    fn a_shared_uid_and_uid_0_are_refused() {
        for (edge_smtpd, edge_out) in [(71, 71), (0, 72), (71, 0), (0, 0)] {
            let refused = Callers::new(edge_smtpd, edge_out).unwrap_err();
            assert_eq!(refused, UidsRefused, "{edge_smtpd} {edge_out}");
        }
        assert_eq!(
            UidsRefused.to_string(),
            "each role needs a UID of its own that is not 0"
        );
    }
}
