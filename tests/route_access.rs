mod common;

use common::{TestUser, create_sqlite, manager, migrate_all};
use laravel::model::create;
use saola_permission::{
    Operation, PermissionRequirement, RoleRef, RouteAccess, RoutePermissionRegistry,
};

fn admin_registry() -> RoutePermissionRegistry {
    let mut registry = RoutePermissionRegistry::new();
    registry.register_context("admin", &[Operation::Access], |ctx| {
        ctx.module("roles", &[], |m| {
            m.route("admin.roles.index", &["GET"], &[Operation::Read]);
            m.route("admin.roles.destroy", &["POST"], &[Operation::Delete]);
        });
    });
    registry
}

#[tokio::test]
async fn access_barrier_and_route_matrix_match_php_registry() -> laravel::Result<()> {
    let mut registry = RoutePermissionRegistry::new();
    registry.register_context("admin", &[Operation::Access], |ctx| {
        ctx.module("users", &[Operation::Read], |m| {
            m.route("admin.users.index", &["GET"], &[]);
            m.module("audit", &[], |sub| {
                sub.route("admin.users.audit.index", &["GET"], &[Operation::Extra]);
            });
        });
    });

    let sub_row = registry.for_route("admin.users.audit.index", "HEAD")?;
    let required: Vec<_> = sub_row
        .required_permissions
        .iter()
        .map(|r| (r.module_path.clone(), r.operation))
        .collect();

    // Parent module's READ does NOT expand into child module `audit`; only context ACCESS barrier crosses.
    assert_eq!(
        required,
        vec![
            (vec![], Operation::Access),
            (vec!["users".to_owned(), "audit".to_owned()], Operation::Extra),
        ]
    );
    assert!(registry.for_route("admin.users.audit.index", "POST").is_err());

    Ok(())
}

#[tokio::test]
async fn route_access_can_and_split_prefix_compression_match_php() -> laravel::Result<()> {
    let registry = admin_registry();
    let app = create_sqlite(registry.clone());
    migrate_all(&app).await?;
    let mgr = manager(&app).await;

    app.scope(async || {
        mgr.sync_catalog(&registry.catalog(None)).await?;
        let reader_role = mgr.create_role("reader", None).await?;
        mgr.grant_permissions(reader_role.id, "admin", &[], &[Operation::Access])
            .await?;
        mgr.grant_permissions(reader_role.id, "admin", &["roles"], &[Operation::Read])
            .await?;

        let reader = create!(TestUser {
            name: "Reader",
            email: "reader@example.com",
            password: "secret",
        })
        .await?;
        mgr.assign_roles(&reader, &[RoleRef::from(&reader_role)])
            .await?;

        let access = RouteAccess::new(registry.clone(), mgr.clone());

        assert!(access.can("admin.roles.index", Some(&reader), false, false).await?);
        assert!(!access.can("admin.roles.destroy", Some(&reader), false, false).await?);
        assert!(access.can("plain", Some(&reader), true, false).await?);
        assert!(!access.can("admin.roles.index", None::<&TestUser>, false, false).await?);

        // Unknown route: false when debug=false, error when debug=true
        assert!(!access.can("admin.roles.indx", Some(&reader), false, false).await?);
        assert!(access.can("admin.roles.indx", Some(&reader), false, true).await.is_err());

        // Reader only allowed on admin.roles.index; blocked route never leaves server
        let split_reader = access.split(Some(&reader)).await?;
        assert_eq!(split_reader.allowed, vec!["admin.roles.index"]);

        // Guest with web routes (no permissions) + admin routes -> ["web.*"], zero "admin" leak
        let mut reg_with_web = admin_registry();
        reg_with_web.register_context("web", &[], |ctx| {
            ctx.module("home", &[], |m| {
                m.route("web.home.index", &["GET"], &[]);
                m.route("web.home.about", &["GET"], &[]);
            });
        });
        let access_guest = RouteAccess::new(reg_with_web, mgr.clone());
        let guest_split = access_guest.split(None::<&TestUser>).await?;
        assert_eq!(guest_split.allowed, vec!["web.*"]);

        // Full role on admin.roles -> compresses to ["admin.*"]
        let full_role = mgr.create_role("full", None).await?;
        mgr.grant_permissions(full_role.id, "admin", &[], &[Operation::Access])
            .await?;
        mgr.grant_permissions(
            full_role.id,
            "admin",
            &["roles"],
            &[Operation::Read, Operation::Delete],
        )
        .await?;
        let full_user = create!(TestUser {
            name: "Full",
            email: "full@example.com",
            password: "secret",
        })
        .await?;
        mgr.assign_roles(&full_user, &[RoleRef::from(&full_role)])
            .await?;

        let access_full = RouteAccess::new(admin_registry(), mgr.clone());
        assert_eq!(access_full.split(Some(&full_user)).await?.allowed, vec!["admin.*"]);

        // Add another module without permission -> `admin.*` retreats to `admin.roles.*`
        let mut reg_with_mail = admin_registry();
        reg_with_mail.register_context("admin", &[Operation::Access], |ctx| {
            ctx.module("mail", &[], |m| {
                m.route("admin.mail.index", &["GET"], &[Operation::Read]);
            });
        });
        mgr.register_permission(
            &PermissionRequirement::new("admin", ["mail"], Operation::Read)?,
            None,
        )
        .await?;
        let access_retreat = RouteAccess::new(reg_with_mail, mgr);
        assert_eq!(
            access_retreat.split(Some(&full_user)).await?.allowed,
            vec!["admin.roles.*"]
        );

        Ok::<_, laravel::Error>(())
    })
    .await
}
