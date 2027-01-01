//! `EncryptedEmail/get` (SCR-061, sections 3 and 3.2).

use std::collections::{BTreeMap, BTreeSet};

use inkfold_store::Email;
use inkfold_wire::{
    Answer, Arguments, Between, BlobId, Bytes, EmailGet, EmailGetAnswer, EmailId, EmailObject,
    EmailProperty as Property, FixedBytes, Given, Keyword, MethodErrorType, True, UnsignedInt,
};

use super::{in_order, invalid, on_wire, unwritable, wanted};
use crate::{Ready, store_failed};

/// The most bytes of the answer to a call with more than one id, as written (SCR-061, 3.2). The store takes the
/// same number for `pkesk` and `envelope` alone: it says no early, so that the rest is not read.
const MOST: usize = 8_388_608;

/// Which members go into the answer, in the order of the table of SCR-061, 3. `id` is always there.
type Members = [bool; 11];

pub(crate) fn get(args: Arguments) -> Result<Ready, MethodErrorType> {
    let EmailGet {
        account_id,
        ids,
        properties,
    } = args.into_type().map_err(invalid)?;
    // Once for the call: each question looks through the whole list.
    let members: Members = [
        Property::BlobId,
        Property::Pkesk,
        Property::Envelope,
        Property::Routing,
        Property::EdgeSig,
        Property::SealEpoch,
        Property::MailboxIds,
        Property::Keywords,
        Property::ReceivedHour,
        Property::SizeBucket,
        Property::ThreadHint,
    ]
    .map(wanted(properties));
    let asked: BTreeSet<i64> = in_order(ids).into_iter().map(EmailId::get).collect();
    Ok(Box::new(move |handle| {
        let [_, pkesk, envelope, ..] = members;
        let most = u64::try_from(MOST).map_err(|_| MethodErrorType::ServerFail)?;
        let stored = handle
            .emails(&asked, pkesk, envelope, most)
            .map_err(store_failed)?;
        let mut not_found = asked.clone();
        for email in &stored.list {
            not_found.remove(&email.id);
        }
        let list = stored.list.into_iter().map(|m| object(m, members));
        let answer = Answer::of(&EmailGetAnswer {
            account_id,
            state: on_wire(stored.state)?,
            list: list.collect::<Result<_, _>>()?,
            not_found: not_found
                .into_iter()
                .map(on_wire)
                .collect::<Result<_, _>>()?,
        })
        .map_err(unwritable)?;
        if too_long(asked.len(), answer.written()) {
            return Err(MethodErrorType::RequestTooLarge);
        }
        Ok(answer)
    }))
}

/// The rule of SCR-061, 3.2. The different ids that were asked for count, found or not.
fn too_long(asked: usize, written: usize) -> bool {
    asked > 1 && written > MOST
}

/// A stored value is turned into its type only if its member goes into the answer. `pkesk` and `envelope` are
/// there only if the store was asked for them.
fn object(stored: Email, members: Members) -> Result<EmailObject, MethodErrorType> {
    let [
        blob_id,
        _,
        _,
        routing,
        edge_sig,
        seal_epoch,
        mailbox_ids,
        keywords,
        received_hour,
        size_bucket,
        thread_hint,
    ] = members;
    let mailbox_ids = mailbox_ids
        .then(|| {
            // A message is in at least one mailbox. One in none is our fault.
            if stored.mailboxes.is_empty() {
                return Err(MethodErrorType::ServerFail);
            }
            let ids = stored.mailboxes.iter();
            ids.map(|&mailbox| Ok((on_wire(mailbox)?, True::Yes)))
                .collect::<Result<BTreeMap<_, _>, _>>()
        })
        .transpose()?;
    let keywords = keywords
        .then(|| {
            let names = stored.keywords.iter();
            names
                .map(|name| Keyword::from_name(name).map(|k| (k, True::Yes)))
                .collect::<Option<BTreeMap<_, _>>>()
                .ok_or(MethodErrorType::ServerFail)
        })
        .transpose()?;
    let thread_hint = match stored.thread_hint {
        _ if !thread_hint => Given::Absent,
        None => Given::Null,
        Some(hint) => Given::Value(FixedBytes(hint)),
    };
    Ok(EmailObject {
        id: on_wire(stored.id)?,
        blob_id: blob_id.then_some(BlobId(stored.blob_id.0)),
        pkesk: stored.pkesk.map(Bytes),
        envelope: stored.envelope.map(Bytes),
        routing: routing
            .then(|| on_wire(stored.routing).map(FixedBytes))
            .transpose()?,
        edge_sig: edge_sig
            .then(|| on_wire(stored.edge_sig).map(FixedBytes))
            .transpose()?,
        seal_epoch: seal_epoch.then_some(stored.seal_epoch),
        mailbox_ids,
        keywords,
        received_hour: received_hour
            .then(|| on_wire::<UnsignedInt, _>(u64::from(stored.received_hour)))
            .transpose()?,
        size_bucket: size_bucket
            .then(|| on_wire::<Between<0, 7>, _>(i64::from(stored.size_bucket)))
            .transpose()?,
        thread_hint,
    })
}

#[cfg(test)]
mod tests {
    use inkfold_store::BlobId as Stored;

    use super::*;

    fn email() -> Email {
        Email {
            id: 1,
            blob_id: Stored([0; 16]),
            pkesk: None,
            envelope: None,
            routing: vec![0; 39],
            edge_sig: vec![0; 64],
            seal_epoch: 1,
            received_hour: 1,
            size_bucket: 7,
            thread_hint: None,
            mailboxes: vec![1],
            keywords: Vec::new(),
        }
    }

    #[test]
    fn a_call_with_one_id_always_passes() {
        assert!(!too_long(1, MOST + 1));
        assert!(too_long(2, MOST + 1));
        assert!(!too_long(2, MOST));
    }

    /// None of these can be stored without SQL, so the conversions are asked here.
    #[test]
    fn a_stored_message_without_a_form_is_our_fault() {
        const ALL: Members = [true; 11];
        assert!(object(email(), ALL).is_ok());
        let faults: [fn(&mut Email); 6] = [
            |m| m.id = 0,
            |m| m.mailboxes = Vec::new(),
            |m| m.mailboxes = vec![1, -1],
            |m| m.routing = vec![0; 38],
            |m| m.edge_sig = vec![0; 65],
            |m| m.size_bucket = 8,
        ];
        for (at, fault) in faults.iter().enumerate() {
            let mut stored = email();
            fault(&mut stored);
            let failed = object(stored, ALL).err();
            assert_eq!(failed, Some(MethodErrorType::ServerFail), "{at}");
        }
        // What nobody asked for is not judged.
        let mut stored = email();
        stored.mailboxes = Vec::new();
        stored.routing = Vec::new();
        assert!(object(stored, [false; 11]).is_ok());
    }
}
