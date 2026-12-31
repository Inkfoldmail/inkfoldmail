#![forbid(unsafe_code)]
#![no_main]
//! B10.2: any arguments to an administration method are judged and read without a panic, and what refuses them
//! is strict JSON. There is no `system.db` here: the crate may not name what makes one (`xtask/layers.txt`), so
//! `handle` does not run. The proptest in the crate runs it; that an active owner stays is held by the `inv_11_` matrix.
//!
//! The first byte of an input chooses the role of the caller, the second the method; the rest is the arguments.

use inkfold_admin_api::{Refusal, judge};
use inkfold_tenancy::system::Role;
use inkfold_wire as wire;
use libfuzzer_sys::fuzz_target;
use wire::{
    Answer, Arguments, Budget, Call, FixedBytes, MethodError, MethodErrorType, Response, read,
};

const METHODS: [&str; 7] = [
    "Account/get",
    "Account/query",
    "Account/set",
    "AuditLog/query",
    "Domain/get",
    "Device/revoke",
    "Account/offboard",
];
const ROLES: [Role; 3] = [Role::Owner, Role::Admin, Role::Member];

fn budget() -> Budget {
    Budget {
        bytes: 1 << 16,
        items: 1 << 12,
        depth: 16,
    }
}

/// Whether the arguments are what the handler of the method takes.
fn taken(method: &str, arguments: Arguments) -> bool {
    match method {
        "Account/get" => arguments.into_type::<wire::AccountGet>().is_ok(),
        "Account/query" => arguments.into_type::<wire::AccountQuery>().is_ok(),
        "Account/set" => arguments.into_type::<wire::AccountSet>().is_ok(),
        "AuditLog/query" => arguments.into_type::<wire::AuditLogQuery>().is_ok(),
        "Device/revoke" => arguments.into_type::<wire::AdminDeviceRevoke>().is_ok(),
        "Account/offboard" => arguments.into_type::<wire::AccountOffboard>().is_ok(),
        _ => arguments.into_type::<wire::DomainGet>().is_ok(),
    }
}

fuzz_target!(|input: &[u8]| {
    let [who, how, arguments @ ..] = input else {
        return;
    };
    let method = METHODS[usize::from(*how) % METHODS.len()];
    let request = [
        format!(r#"["{method}","#).as_bytes(),
        arguments,
        br#","c"]"#,
    ]
    .concat();
    let Ok(Call(name, arguments, id)) = read(&request, &mut budget()) else {
        return;
    };

    let role = ROLES[usize::from(*who) % ROLES.len()];
    let objects = arguments.count("ids") + arguments.count("update");
    let kind = match judge(role, &name, objects) {
        Ok(_) if taken(&name, arguments) => return,
        Ok(_) => MethodErrorType::InvalidArguments,
        Err(Refusal::RoleTooLow) => MethodErrorType::Forbidden,
        Err(Refusal::TooManyObjects) => MethodErrorType::RequestTooLarge,
        Err(Refusal::UnknownMethod | Refusal::NoRow) => MethodErrorType::UnknownMethod,
    };
    let mut response = Response::default();
    response
        .push("error", &Answer::of(&MethodError { kind }).unwrap(), &id)
        .unwrap();
    let body = response.finish(&FixedBytes([0; 32])).unwrap();
    let mut ample = Budget {
        bytes: usize::MAX,
        items: usize::MAX,
        depth: 16,
    };
    read::<Arguments>(&body, &mut ample).unwrap();
});
