use saola_permission::{Operation, PermissionError, PermissionRequirement};

#[test]
fn scope_key_matches_php_sha256_oracle() {
    let users_read = PermissionRequirement::new("admin", ["users"], Operation::Read).unwrap();
    assert_eq!(
        users_read.key(),
        r#"{"context":"admin","module_path":["users"],"operation":"read"}"#
    );
    assert_eq!(
        users_read.scope_key(),
        "ae7ba172efe0aeb896e6a8daa98a45c3de828e9bfbd2340758c66b964483da91"
    );

    let admin_access =
        PermissionRequirement::new("admin", Vec::<String>::new(), Operation::Access).unwrap();
    assert_eq!(
        admin_access.key(),
        r#"{"context":"admin","module_path":[],"operation":"access"}"#
    );
    assert_eq!(
        admin_access.scope_key(),
        "dafe9af0dedc1ff2ddcc792f88e529dd8ef6c134d59a32da82d045ce8aab3689"
    );
}

#[test]
fn dotted_segment_does_not_collide_with_nested_segments() {
    let dotted = PermissionRequirement::new("admin", ["users.profile"], Operation::Read).unwrap();
    let nested =
        PermissionRequirement::new("admin", ["users", "profile"], Operation::Read).unwrap();
    assert_ne!(dotted.encoded_path(), nested.encoded_path());
    assert_ne!(dotted.scope_key(), nested.scope_key());
}

#[test]
fn php_slash_escaping_and_validation_rules_match() {
    let slash = PermissionRequirement::new("admin", ["a/b"], Operation::Read).unwrap();
    assert_eq!(slash.encoded_path(), r#"["a\/b"]"#);

    assert_eq!(
        PermissionRequirement::new(" ", ["users"], Operation::Read),
        Err(PermissionError::InvalidContext)
    );
    assert_eq!(
        PermissionRequirement::new("a".repeat(65), ["users"], Operation::Read),
        Err(PermissionError::InvalidContext)
    );
    assert_eq!(
        PermissionRequirement::new("admin", [" "], Operation::Read),
        Err(PermissionError::InvalidModuleSegment)
    );
    assert_eq!(
        PermissionRequirement::new("admin", ["a".repeat(511)], Operation::Read),
        Err(PermissionError::ModulePathTooLong)
    );
}
