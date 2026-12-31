//! `Mailbox/get` (SCR-061, section 2).

use inkfold_store::Mailbox;
use inkfold_wire::{
    Answer, Arguments, Bytes, EncName, Given, MailboxGet, MailboxGetAnswer, MailboxId,
    MailboxObject, MailboxProperty as Property, MailboxRole, MailboxSort, MethodErrorType, State,
};

use super::{in_order, invalid, on_wire, unwritable, wanted};
use crate::{Ready, store_failed};

pub(crate) fn get(args: Arguments) -> Result<Ready, MethodErrorType> {
    let MailboxGet {
        account_id,
        ids,
        properties,
    } = args.into_type().map_err(invalid)?;
    // Once for the call: each question looks through the whole list.
    let members = [
        Property::Role,
        Property::EncName,
        Property::ParentId,
        Property::Sort,
    ]
    .map(wanted(properties));
    Ok(Box::new(move |handle| {
        let mut stored = handle.mailboxes().map_err(store_failed)?;
        let state: State = on_wire(stored.state)?;
        let mut not_found = Vec::new();
        if let Some(ids) = ids {
            // The store gives them by id, so the ones that are found come out in that order too.
            let mut asked = in_order(ids);
            stored
                .list
                .retain(|m| MailboxId::try_from(m.id).is_ok_and(|id| asked.remove(&id)));
            not_found.extend(asked);
        }
        let list = stored.list.into_iter().map(|m| object(m, members));
        Answer::of(&MailboxGetAnswer {
            account_id,
            state,
            list: list.collect::<Result<_, _>>()?,
            not_found,
        })
        .map_err(unwritable)
    }))
}

/// A stored value is turned into its type only if its member goes into the answer.
fn object(
    stored: Mailbox,
    [with_role, with_name, with_parent, with_sort]: [bool; 4],
) -> Result<MailboxObject, MethodErrorType> {
    let role = match stored.role {
        _ if !with_role => Given::Absent,
        None => Given::Null,
        Some(text) => {
            Given::Value(MailboxRole::from_name(&text).ok_or(MethodErrorType::ServerFail)?)
        }
    };
    let parent_id = match stored.parent {
        _ if !with_parent => Given::Absent,
        None => Given::Null,
        Some(parent) => Given::Value(on_wire(parent)?),
    };
    let enc_name = with_name
        .then(|| on_wire::<EncName, _>(Bytes(stored.enc_name)))
        .transpose()?;
    let sort = with_sort
        .then(|| on_wire::<MailboxSort, _>(stored.sort))
        .transpose()?;
    Ok(MailboxObject {
        id: on_wire(stored.id)?,
        role,
        enc_name,
        parent_id,
        sort,
    })
}
