#![cfg(feature = "database-postgres")]

mod common;

use common::{TestUser, migrate_all};
use laravel::model::create;
use laravel::testing::prelude::*;
use saola_permission::{
    Operation, PermissionManager, PermissionRequirement, PermissionServiceProvider,
    RequirePermission, RoleRef, RouteAccess, RoutePermissionRegistry,
};

#[tokio::test]
#[ignore = "requires SAOLA_TEST_PG_URL pointing to a disposable PostgreSQL database with CREATEDB"]
async fn saola_permission_works_end_to_end_on_real_postgres() -> laravel::Result<()> {
    let pg_url = std::env::var("SAOLA_TEST_PG_URL")
        .expect("SAOLA_TEST_PG_URL must be set for Postgres compatibility test");

    let mut registry = RoutePermissionRegistry::new();
    registry.register_context("admin", &[Operation::Access], |ctx| {
        ctx.module("users", &[], |m| {
            m.route("admin.users.index", &["GET"], &[Operation::Read]);
            m.route("admin.users.destroy", &["DELETE"], &[Operation::Delete]);
        });
    });

    let app = laravel::Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([("DATABASE_URL", pg_url.as_str())])
        .refresh_database()
        .with_providers(move |providers| {
            providers.add(PermissionServiceProvider::new().with_registry(registry));
        })
        .with_auth(|auth, _| {
            auth.session::<laravel::model::Users<TestUser>>();
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route
                    .get("/pg-users", async || "ok")
                    .middleware(
                        RequirePermission::<TestUser>::of("admin", &["users"], &[Operation::Read])
                            .unwrap(),
                    );
            });
        })
        .create();

    migrate_all(&app).await?;

    let (user, access) = app
        .scope(async || {
            let mgr = laravel::resolve::<PermissionManager>().await?;
            let reg = laravel::resolve::<RoutePermissionRegistry>().await?;
            let route_access = RouteAccess::new((*reg).clone(), (*mgr).clone());

            mgr.sync_catalog(&reg.catalog(None)).await?;
            let role = mgr.create_role("pg-reader", Some("Postgres reader")).await?;
            mgr.grant_permissions(role.id, "admin", &[], &[Operation::Access])
                .await?;
            mgr.grant_permissions(role.id, "admin", &["users"], &[Operation::Read])
                .await?;

            let user = create!(TestUser {
                name: "PG User",
                email: "pg@example.com",
                password: "secret",
            })
            .await?;
            mgr.assign_roles(&user, &[RoleRef::from(&role)]).await?;

            let read_req = PermissionRequirement::new("admin", ["users"], Operation::Read)?;
            let del_req = PermissionRequirement::new("admin", ["users"], Operation::Delete)?;
            assert!(mgr.allows(Some(&user), &read_req).await?);
            assert!(!mgr.allows(Some(&user), &del_req).await?);

            Ok::<_, laravel::Error>((user, route_access))
        })
        .await?;

    app.scope(async || {
        assert_eq!(access.split(Some(&user)).await?.allowed, vec!["admin.users.index"]);
        Ok::<_, laravel::Error>(())
    })
    .await?;

    app.get("/pg-users").await.assert_unauthorized();
    app.get("/pg-users")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_see("ok");

    Ok(())
}
