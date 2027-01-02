//! The DKIM and SMTP byte checks of one cleartext message.

use super::{BodyHash, Budget, Header, SignDkim, SigningRequest, Unfit};
use crate::client::{self, CheckedMessage, MessageCheck};

pub(crate) mod signed_pieces;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Error {
    Dkim(Unfit),
    Smtp(client::Unfit),
    BodyWithoutSeparator,
}

pub(crate) struct Inspection {
    header: Header,
    body: BodyHash,
    smtp: MessageCheck,
}

pub(crate) struct InspectedMessage {
    signing: SigningRequest,
    pub smtp: CheckedMessage,
}

impl InspectedMessage {
    pub(crate) fn request(&self) -> SignDkim<'_> {
        SignDkim {
            domain: &self.signing.domain,
            body_hash: self.signing.body_hash,
            fields: &self.signing.fields,
        }
    }
}

impl Inspection {
    /// Reads the full outer header and any body tail supplied beside it.
    /// Without a separator the input must contain the entire header-only message.
    pub(crate) fn read(input: &[u8], budget: &mut Budget) -> Result<Self, Error> {
        let (header, tail) = Header::read(input, budget).map_err(Error::Dkim)?;
        let mut body = BodyHash::default();
        body.write(tail).map_err(Error::Dkim)?;
        let smtp = MessageCheck::default().write(input).map_err(Error::Smtp)?;
        Ok(Self { header, body, smtp })
    }

    /// Feeds body bytes to both checks. An error consumes the inspection.
    pub(crate) fn write(mut self, piece: &[u8]) -> Result<Self, Error> {
        if !self.header.separated && !piece.is_empty() {
            return Err(Error::BodyWithoutSeparator);
        }
        self.body.write(piece).map_err(Error::Dkim)?;
        self.smtp = self.smtp.write(piece).map_err(Error::Smtp)?;
        Ok(self)
    }

    /// Returns both results only after both byte checks finish successfully.
    pub(crate) fn finish(self) -> Result<InspectedMessage, Error> {
        let signing = self.header.finish(self.body).map_err(Error::Dkim)?;
        let smtp = self.smtp.finish().map_err(Error::Smtp)?;
        Ok(InspectedMessage { signing, smtp })
    }
}

#[cfg(test)]
mod tests;
