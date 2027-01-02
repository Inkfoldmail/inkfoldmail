#![forbid(unsafe_code)]

use inkfold_evp::{
    Budget, DeviceList, EdgeToVault, FrameError, Incoming, LARGEST_FRAME, VaultToEdge,
};
use std::time::Duration;

#[test]
fn device_list_endpoints_use_exact_bytes_in_the_vault_direction() {
    for (length, header) in [
        (247, [0, 0, 0, 250, 0x8c, 0xf7, 1]),
        (7846, [0, 0, 0x1e, 0xa9, 0x8c, 0xa6, 0x3d]),
    ] {
        let signed = vec![0x4b; length];
        let frame = VaultToEdge::DeviceList(DeviceList { signed: &signed });
        let mut bytes = Vec::new();
        frame.write(&mut bytes).unwrap();
        assert_eq!(bytes, [&header, signed.as_slice()].concat());
        assert!(
            VaultToEdge::read(&bytes, &mut Budget::new(bytes.len())).unwrap()
                == Some((frame, bytes.len()))
        );
        assert!(
            EdgeToVault::read(&bytes, &mut Budget::new(LARGEST_FRAME))
                == Err(FrameError::WrongDirection)
        );
        let mut budget = Budget::new(bytes.len() - 1);
        assert!(VaultToEdge::read(&bytes, &mut budget) == Err(FrameError::OverBudget));
        assert_eq!(budget.remaining(), bytes.len() - 1 - 5);
        let mut incoming = Incoming::new();
        for (index, byte) in bytes.iter().enumerate() {
            let actual = incoming
                .next(
                    &mut &[*byte][..],
                    Duration::ZERO,
                    &mut Budget::new(LARGEST_FRAME),
                )
                .unwrap();
            if index + 1 == bytes.len() {
                assert!(actual == Some(frame));
            } else {
                assert!(actual.is_none());
            }
        }
    }
}

#[test]
fn device_list_rejects_length_errors_and_trailing_bytes() {
    for len in [246, 7847] {
        let mut out = vec![9];
        assert_eq!(
            VaultToEdge::DeviceList(DeviceList {
                signed: &vec![3; len]
            })
            .write(&mut out),
            Err(FrameError::Length)
        );
        assert_eq!(out, [9]);
    }
    for bytes in [[0, 0, 0, 249, 0x8c], [0, 0, 0x1e, 0xaa, 0x8c]] {
        assert!(
            VaultToEdge::read(&bytes, &mut Budget::new(LARGEST_FRAME)) == Err(FrameError::Length)
        );
    }
    let mut bytes = vec![0, 0, 0, 251, 0x8c, 0xf7, 1];
    bytes.extend_from_slice(&[0; 248]);
    assert!(VaultToEdge::read(&bytes, &mut Budget::new(LARGEST_FRAME)) == Err(FrameError::Body));
}
