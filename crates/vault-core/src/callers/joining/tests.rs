//! The answers of the enrolment as bytes (card T37e2, test 6). The names are those of `inkfold_wire::problem`.

use inkfold_wire::{Between, Problem, ProblemKind, ProblemName, write};

use super::*;
use crate::http::answer::written as respond_of;

/// The status, the fields and the body of an answer as it is written.
fn written(answer: Answer) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let mut response = respond_of(answer);
    let fields = response.headers().iter();
    let mut fields: Vec<_> = fields
        .map(|(name, value)| (name.to_string(), value.to_str().unwrap().to_owned()))
        .collect();
    fields.sort();
    let status = response.status().as_u16();
    let mut body = std::pin::Pin::new(response.body_mut());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let frame = runtime.block_on(std::future::poll_fn(|cx| {
        hyper::body::Body::poll_frame(body.as_mut(), cx)
    }));
    let bytes = frame.map_or_else(Vec::new, |frame| {
        frame.unwrap().into_data().unwrap().to_vec()
    });
    (status, fields, bytes)
}

/// `None` for a `401`, which has no body.
fn problem(status: u16, name: Option<ProblemName>) -> Vec<u8> {
    name.map_or_else(Vec::new, |name| {
        write(&Problem {
            kind: ProblemKind::Only(name),
            status: Between::try_from(i64::from(status)).unwrap(),
        })
        .unwrap()
    })
}

#[test]
fn every_refusal_of_part_a_as_bytes() {
    use ProblemName as N;
    let rows = [
        (Refused::NotJson, 400, Some(N::NotJson), None),
        (Refused::NotRequest, 400, Some(N::NotRequest), None),
        (
            Refused::UnknownKey,
            401,
            None,
            Some((
                "www-authenticate",
                r#"DPoP error="invalid_dpop_proof", algs="EdDSA""#,
            )),
        ),
        (Refused::InviteUsed, 403, Some(N::InviteUsed), None),
        (Refused::DeviceExists, 403, Some(N::DeviceExists), None),
        (Refused::Forbidden, 403, Some(N::Forbidden), None),
        (
            Refused::AccountSuspended,
            403,
            Some(N::AccountSuspended),
            None,
        ),
        (
            Refused::EdgeUnreachable,
            503,
            Some(N::EdgeUnreachable),
            None,
        ),
        (
            Refused::Wait(17),
            429,
            Some(N::RateLimit),
            Some(("retry-after", "17")),
        ),
        (Refused::Unavailable, 503, Some(N::ServerUnavailable), None),
        (Refused::Failed, 500, Some(N::ServerFail), None),
    ];
    for (refused, status, name, extra) in rows {
        let (got, fields, body) = written(refusal(refused));
        assert_eq!(got, status, "{refused:?}");
        assert_eq!(body, problem(status, name), "{refused:?}");
        let mut expected = vec![
            ("cache-control", "no-store"),
            ("x-content-type-options", "nosniff"),
        ];
        if name.is_some() {
            expected.push(("content-type", "application/problem+json"));
        }
        expected.extend(extra);
        expected.sort_unstable();
        let fields: Vec<_> = fields
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_str()))
            .collect();
        assert_eq!(fields, expected, "{refused:?}");
    }
}

#[test]
fn the_successes_of_part_a_as_bytes() {
    let (status, _, body) = written(done(Ok(())));
    assert_eq!((status, body), (204, Vec::new()));
    let (status, _, body) = written(registration([7; 64]));
    let response = RegistrationStartAnswer {
        registration_response: FixedBytes([7; 64]),
    };
    assert_eq!((status, body), (200, write(&response).unwrap()));
}
