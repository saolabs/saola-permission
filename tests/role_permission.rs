mod common;

use common::{OtherSubject, TestUser, create_sqlite, manager, migrate_all};
use laravel::model::create;
use saola_permission::{
    Operation, PermissionManager, PermissionRequirement, RoleRef, RoutePermissionRegistry,
};

async fn make_user(name: &str, email: &str) -> laravel::Result<TestUser> {
    create!(TestUser {
        name,
        email,
        password: "secret",
    })
    .await
}

#[tokio::test]
async fn role_union_revocation_and_cache_invalidation() -> laravel::Result<()> {
    let app = create_sqlite(RoutePermissionRegistry::new());
    migrate_all(&app).await?;
    let mgr = manager(&app).await;

    let req_read = PermissionRequirement::new("admin", ["users"], Operation::Read)?;
    let req_update = PermissionRequirement::new("admin", ["users"], Operation::Update)?;

    app.scope(async || {
        let user = make_user("Lan", "lan@example.com").await?;
        mgr.sync_catalog(&[req_read.clone(), req_update.clone()])
            .await?;

        let reader = mgr.create_role("reader", None).await?;
        let writer = mgr.create_role("writer", None).await?;
        mgr.grant_permissions(reader.id, "admin", &["users"], &[Operation::Read])
            .await?;
        mgr.grant_permissions(writer.id, "admin", &["users"], &[Operation::Update])
            .await?;

        // Duplicate RoleRef should ignore conflict cleanly
        mgr.assign_roles(
            &user,
            &[
                RoleRef::from(&reader),
                RoleRef::from("writer"),
                RoleRef::from(&reader),
            ],
        )
        .await?;
        assert_eq!(mgr.subject_roles(&user).await?.len(), 2);
        assert!(mgr.allows_all(Some(&user), &[req_read.clone(), req_update.clone()]).await?);

        // Immediate revocation invalidates role cache
        mgr.revoke_permissions(writer.id, "admin", &["users"], &[Operation::Update])
            .await?;
        assert!(!mgr.allows_all(Some(&user), &[req_read.clone(), req_update.clone()]).await?);

        // Remove role invalidates subject cache
        mgr.remove_roles(&user, &[RoleRef::from(&reader)]).await?;
        assert!(!mgr.allows(Some(&user), &req_read).await?);

        mgr.sync_roles(&user, &[RoleRef::from(&writer)]).await?;
        assert!(!mgr.has_role(&user, "reader").await?);
        assert!(mgr.has_role(&user, "writer").await?);

        mgr.sync_roles(&user, &[]).await?;
        assert!(!mgr.has_role(&user, "writer").await?);
        assert!(
            !mgr.allows_all(None::<&TestUser>, &[req_read.clone()])
                .await?
        );

        Ok::<_, laravel::Error>(())
    })
    .await
}

#[tokio::test]
async fn grants_are_exact_and_do_not_leak_across_scopes() -> laravel::Result<()> {
    let app = create_sqlite(RoutePermissionRegistry::new());
    migrate_all(&app).await?;
    let mgr = manager(&app).await;

    let read_admin_users = PermissionRequirement::new("admin", ["users"], Operation::Read)?;
    let read_api_users = PermissionRequirement::new("api", ["users"], Operation::Read)?;
    let read_admin_articles = PermissionRequirement::new("admin", ["articles"], Operation::Read)?;
    let read_admin_nested =
        PermissionRequirement::new("admin", ["users", "profile"], Operation::Read)?;
    let read_admin_root =
        PermissionRequirement::new("admin", Vec::<String>::new(), Operation::Read)?;
    let delete_admin_users = PermissionRequirement::new("admin", ["users"], Operation::Delete)?;

    app.scope(async || {
        let user = make_user("Mai", "mai@example.com").await?;
        mgr.sync_catalog(std::slice::from_ref(&read_admin_users))
            .await?;
        let role = mgr.create_role("reader", None).await?;
        mgr.grant_permissions(role.id, "admin", &["users"], &[Operation::Read])
            .await?;
        mgr.assign_roles(&user, &[RoleRef::from(&role)]).await?;

        assert!(mgr.allows(Some(&user), &read_admin_users).await?);
        assert!(!mgr.allows(Some(&user), &read_api_users).await?);
        assert!(!mgr.allows(Some(&user), &read_admin_articles).await?);
        assert!(!mgr.allows(Some(&user), &read_admin_nested).await?);
        assert!(!mgr.allows(Some(&user), &read_admin_root).await?);
        assert!(!mgr.allows(Some(&user), &delete_admin_users).await?);

        // Dotted module segment vs nested array
        let dotted = PermissionRequirement::new("admin", ["users.profile"], Operation::Read)?;
        mgr.sync_catalog(std::slice::from_ref(&dotted)).await?;
        mgr.grant_permissions(role.id, "admin", &["users.profile"], &[Operation::Read])
            .await?;
        assert!(mgr.allows(Some(&user), &dotted).await?);
        assert!(!mgr.allows(Some(&user), &read_admin_nested).await?);

        Ok::<_, laravel::Error>(())
    })
    .await
}

#[tokio::test]
async fn sync_is_atomic_per_scope_and_missing_targets_leave_state_clean() -> laravel::Result<()> {
    let app = create_sqlite(RoutePermissionRegistry::new());
    migrate_all(&app).await?;
    let mgr = manager(&app).await;

    let admin_users_read = PermissionRequirement::new("admin", ["users"], Operation::Read)?;
    let admin_users_update = PermissionRequirement::new("admin", ["users"], Operation::Update)?;
    let api_users_read = PermissionRequirement::new("api", ["users"], Operation::Read)?;
    let admin_articles_read = PermissionRequirement::new("admin", ["articles"], Operation::Read)?;

    app.scope(async || {
        let user = make_user("Hoa", "hoa@example.com").await?;
        let created_first = mgr
            .sync_catalog(&[
                admin_users_read.clone(),
                admin_users_update.clone(),
                api_users_read.clone(),
                admin_articles_read.clone(),
            ])
            .await?;
        assert_eq!(created_first, 4);
        assert_eq!(
            mgr.sync_catalog(&[admin_users_read.clone()]).await?,
            0,
            "sync_catalog must be idempotent"
        );

        let editor = mgr.create_role("editor", None).await?;
        mgr.grant_permissions(
            editor.id,
            "admin",
            &["users"],
            &[Operation::Read, Operation::Update],
        )
        .await?;
        mgr.grant_permissions(editor.id, "api", &["users"], &[Operation::Read])
            .await?;
        mgr.grant_permissions(editor.id, "admin", &["articles"], &[Operation::Read])
            .await?;
        mgr.assign_roles(&user, &[RoleRef::from(&editor)]).await?;

        // Sync ONLY admin/users -> Read; Update removed, api/users & admin/articles preserved
        mgr.sync_role_permissions(editor.id, "admin", &["users"], &[Operation::Read])
            .await?;
        assert!(!mgr.allows(Some(&user), &admin_users_update).await?);
        assert!(mgr.allows(Some(&user), &admin_users_read).await?);
        assert!(mgr.allows(Some(&user), &api_users_read).await?);
        assert!(mgr.allows(Some(&user), &admin_articles_read).await?);

        // Unregistered Delete must fail without removing existing Read
        assert!(
            mgr.sync_role_permissions(
                editor.id,
                "admin",
                &["users"],
                &[Operation::Update, Operation::Delete]
            )
            .await
            .is_err()
        );
        assert!(mgr.allows(Some(&user), &admin_users_read).await?);

        // Empty sync clears only that scope
        mgr.sync_role_permissions(editor.id, "admin", &["users"], &[])
            .await?;
        assert!(!mgr.allows(Some(&user), &admin_users_read).await?);
        assert!(mgr.allows(Some(&user), &api_users_read).await?);

        // Atomic grant_permissions failure: no partial grant
        let reader = mgr.create_role("reader", None).await?;
        assert!(
            mgr.grant_permissions(
                reader.id,
                "admin",
                &["users"],
                &[Operation::Read, Operation::Delete]
            )
            .await
            .is_err()
        );
        let pivot_count = laravel::db::table("permission_role")
            .filter(laravel::db::col("role_id").eq(reader.id))
            .count()
            .await?;
        assert_eq!(pivot_count, 0);

        // Atomic assign_roles failure: no partial assignment
        let user2 = make_user("Minh", "minh@example.com").await?;
        assert!(
            mgr.assign_roles(&user2, &[RoleRef::from("reader"), RoleRef::from("missing")])
                .await
                .is_err()
        );
        assert!(mgr.subject_roles(&user2).await?.is_empty());

        Ok::<_, laravel::Error>(())
    })
    .await
}

#[tokio::test]
async fn deleting_permissions_roles_and_polymorphic_subjects_work() -> laravel::Result<()> {
    let app = create_sqlite(RoutePermissionRegistry::new());
    migrate_all(&app).await?;
    let mgr: PermissionManager = manager(&app).await;

    let req = PermissionRequirement::new("admin", ["users"], Operation::Read)?;

    app.scope(async || {
        let person = make_user("An", "an@example.com").await?;
        let staff = OtherSubject(person.id);
        let (perm, _) = mgr.register_permission(&req, None).await?;
        let role = mgr.create_role("reader", None).await?;
        mgr.grant_permissions(role.id, "admin", &["users"], &[Operation::Read])
            .await?;

        mgr.assign_roles(&person, &[RoleRef::from(&role)]).await?;
        assert!(mgr.allows(Some(&person), &req).await?);
        assert!(!mgr.allows(Some(&staff), &req).await?, "different subject_type with same id must stay isolated");

        mgr.assign_roles(&staff, &[RoleRef::from(&role)]).await?;
        mgr.sync_roles(&person, &[]).await?;
        assert!(!mgr.has_role(&person, "reader").await?);
        assert!(mgr.has_role(&staff, "reader").await?);

        mgr.delete_permission(perm.id).await?;
        assert!(!mgr.allows(Some(&staff), &req).await?);
        assert_eq!(laravel::db::table("permission_role").count().await?, 0);

        mgr.delete_role(role.id).await?;
        assert!(!mgr.has_role(&staff, "reader").await?);
        assert_eq!(laravel::db::table("role_assignments").count().await?, 0);

        Ok::<_, laravel::Error>(())
    })
    .await
}

#[tokio::test]
async fn deleting_role_invalidates_subject_cache_even_when_role_id_is_reused() -> laravel::Result<()> {
    let app = create_sqlite(RoutePermissionRegistry::new());
    migrate_all(&app).await?;
    let mgr: PermissionManager = manager(&app).await;

    let req_read = PermissionRequirement::new("admin", ["users"], Operation::Read)?;
    let req_delete = PermissionRequirement::new("admin", ["users"], Operation::Delete)?;

    app.scope(async || {
        let user = make_user("Binh", "binh@example.com").await?;
        mgr.sync_catalog(&[req_read.clone(), req_delete.clone()])
            .await?;

        let temp_role = mgr.create_role("temp-reader", None).await?;
        mgr.grant_permissions(temp_role.id, "admin", &["users"], &[Operation::Read])
            .await?;
        mgr.assign_roles(&user, &[RoleRef::from(&temp_role)]).await?;

        // Warm subject & role caches
        assert!(mgr.allows(Some(&user), &req_read).await?);

        // Delete temp_role and re-insert a new role with the exact same id (e.g. sequence reset / import)
        let old_id = temp_role.id;
        mgr.delete_role(old_id).await?;
        assert!(!mgr.allows(Some(&user), &req_read).await?);

        laravel::db::table("roles")
            .insert(laravel::db::values! {
                id: old_id,
                name: "reused-destroyer",
            })
            .await?;
        mgr.grant_permissions(old_id, "admin", &["users"], &[Operation::Delete])
            .await?;

        // Previously assigned subject MUST NOT inherit the newly created role's permissions!
        assert!(
            !mgr.allows(Some(&user), &req_delete).await?,
            "stale subject cache must not inherit permissions from reused role_id"
        );

        Ok::<_, laravel::Error>(())
    })
    .await
}
