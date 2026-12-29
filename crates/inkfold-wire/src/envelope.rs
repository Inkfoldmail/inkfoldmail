//! The request and the response of the API (B5.6; SCR-060, decision 3; RFC 8620, 3.2 to 3.4).

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::objects::Objects;
use crate::{Error, FixedBytes, write};

/// The body of a request, read by [`read`](crate::read). It has no `createdIds` and no other member.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Request {
    pub using: Vec<String>,
    pub method_calls: Vec<Call>,
}

/// One call: the name of the method, its arguments, and the id that comes back with the answer. In JSON an
/// array of exactly three.
#[derive(Deserialize)]
pub struct Call(pub String, pub Arguments, pub String);

/// The arguments of one call: a JSON object whose type is not known yet. [`read`](crate::read) has checked
/// and charged all of it.
///
/// It is not written: the members would come back in the order of the alphabet.
#[derive(Deserialize)]
#[serde(transparent)]
pub struct Arguments(Map<String, Value>);

impl Arguments {
    /// The member `name`, if it is a string.
    #[must_use]
    pub fn text(&self, name: &str) -> Option<&str> {
        self.0.get(name)?.as_str()
    }

    /// How many elements or members the member `name` has: 0 if it is missing or neither a list nor an object.
    #[must_use]
    pub fn count(&self, name: &str) -> usize {
        match self.0.get(name) {
            Some(Value::Array(list)) => list.len(),
            Some(Value::Object(map)) => map.len(),
            _ => 0,
        }
    }

    /// The arguments as a type, by the rules of [`read`](crate::read). It takes no `Budget`: the call that
    /// read the request has paid for all of it.
    ///
    /// # Errors
    ///
    /// [`Error::WrongShape`].
    pub fn into_type<T: DeserializeOwned>(self) -> Result<T, Error> {
        T::deserialize(Objects(Value::Object(self.0))).map_err(|_| Error::WrongShape)
    }
}

/// The written bytes of one answer.
pub struct Answer(Vec<u8>);

impl Answer {
    /// # Errors
    ///
    /// [`Error::Unwritable`], also for a value that is no object in JSON.
    pub fn of<T: Serialize + ?Sized>(value: &T) -> Result<Self, Error> {
        let bytes = write(value)?;
        if !bytes.starts_with(b"{") {
            return Err(Error::Unwritable);
        }
        Ok(Self(bytes))
    }

    /// The bytes of the answer, without its name and call id.
    #[must_use]
    pub fn written(&self) -> usize {
        self.0.len()
    }
}

/// The body of a response, written call by call. It has no limit of its own: the caller looks at
/// [`written`](Self::written).
pub struct Response(Vec<u8>);

const START: &[u8] = br#"{"methodResponses":["#;

impl Default for Response {
    fn default() -> Self {
        Self(START.to_vec())
    }
}

impl Response {
    /// Adds an answer. `name` is that of the method, or `error` for a [`MethodError`](crate::MethodError).
    ///
    /// # Errors
    ///
    /// [`Error::Unwritable`]. Nothing is added then.
    pub fn push(&mut self, name: &str, answer: &Answer, call_id: &str) -> Result<(), Error> {
        let (name, call_id) = (write(name)?, write(call_id)?);
        let open: &[u8] = if self.written() == 0 { b"[" } else { b",[" };
        self.append(&[open, &name, b",", &answer.0, b",", &call_id, b"]"]);
        Ok(())
    }

    /// The bytes of the answers so far, with their names, call ids and the commas between them.
    #[must_use]
    pub fn written(&self) -> usize {
        self.0.len() - START.len()
    }

    /// The whole body. `session_state` is the `state` of the Session object.
    ///
    /// # Errors
    ///
    /// [`Error::Unwritable`].
    pub fn finish(mut self, session_state: &FixedBytes<32>) -> Result<Vec<u8>, Error> {
        self.append(&[br#"],"sessionState":"#, &write(session_state)?, b"}"]);
        Ok(self.0)
    }

    /// Takes room for exactly these bytes: a vector that doubles would hold up to twice what the answers have.
    fn append(&mut self, parts: &[&[u8]]) {
        self.0
            .reserve_exact(parts.iter().map(|part| part.len()).sum());
        for part in parts {
            self.0.extend_from_slice(part);
        }
    }
}
