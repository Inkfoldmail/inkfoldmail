use super::*;

#[test]
fn device_revoke_push_cleanup_faults_keep_forgetting_and_try_later_ids() {
    for error in [StoreError::Busy, StoreError::NoSpace] {
        let ids = [DeviceId([1; 16]), DeviceId([2; 16])];
        let mut deleted = Vec::new();
        let mut forgotten = Vec::new();
        let result = clean_push(
            &ids,
            |id| {
                deleted.push(id.0);
                if id == ids[0] { Err(error) } else { Ok(()) }
            },
            |id| forgotten.push(id.0),
        );
        assert_eq!(result, Err(MethodErrorType::ServerFail));
        assert_eq!(deleted, ids.map(|id| id.0));
        assert_eq!(forgotten, deleted);
    }
}
