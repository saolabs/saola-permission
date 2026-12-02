mod common;

use common::{TestUser, configure_sqlite, manager, migrate_all};
use laravel::auth::{Access, policy};
use laravel::model::create;
use laravel::prelude::*;
use laravel::testing::prelude::*;
use saola_permission::{
    Operation, PermissionManager, PermissionRequirement, RequirePermission, RoleRef,
    RoutePermissionRegistry,
};

struct UsersPolicy;

#[policy]
impl UsersPolicy {
    pub async fn update(user: &TestUser) -> laravel::Result<Access> {
        let mgr = laravel::resolve::<PermissionManager>().await?;
        mgr.access(Some(user), "admin", &["users"], Operation::Update)
            .await
    }
}

async fn list_users() -> &'static str {
    "users-list"
}

async fn update_user(Authenticated(user): Authenticated<TestUser>) -> laravel::Result<&'static str> {
    user.authorize(UsersPolicy::update, ()).await?;
    Ok("updated")
}

#[tokio::test]
async fn require_permission_middleware_and_policy_enforce_access() -> laravel::Result<()> {
    let app = configure_sqlite(RoutePermissionRegistry::new())
        .with_auth(|auth, _| {
            auth.session::<laravel::model::Users<TestUser>>();
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route
                    .get("/admin/users", list_users)
                    .middleware(
                        RequirePermission::<TestUser>::of("admin", &["users"], &[Operation::Read])
                            .unwrap(),
                    );
                route.post("/admin/users/update", update_user);
            });
        })
        .create();

    migrate_all(&app).await?;
    let mgr = manager(&app).await;

    let (reader, editor) = app
        .scope(async || {
            mgr.sync_catalog(&[
                PermissionRequirement::new("admin", ["users"], Operation::Read)?,
                PermissionRequirement::new("admin", ["users"], Operation::Update)?,
            ])
            .await?;

            let reader_role = mgr.create_role("reader", None).await?;
            mgr.grant_permissions(reader_role.id, "admin", &["users"], &[Operation::Read])
                .await?;

            let editor_role = mgr.create_role("editor", None).await?;
            mgr.grant_permissions(
                editor_role.id,
                "admin",
                &["users"],
                &[Operation::Read, Operation::Update],
            )
            .await?;

            let reader = create!(TestUser {
                name: "Reader",
                email: "r@example.com",
                password: "secret",
            })
            .await?;
            mgr.assign_roles(&reader, &[RoleRef::from(&reader_role)])
                .await?;

            let editor = create!(TestUser {
                name: "Editor",
                email: "e@example.com",
                password: "secret",
            })
            .await?;
            mgr.assign_roles(&editor, &[RoleRef::from(&editor_role)])
                .await?;

            Ok::<_, laravel::Error>((reader, editor))
        })
        .await?;

    // Guest -> 401
    app.get("/admin/users").await.assert_unauthorized();

    // Reader -> 200 on READ route, 403 on UPDATE policy
    app.get("/admin/users")
        .acting_as(&reader)
        .await
        .assert_ok()
        .assert_see("users-list");
    app.post("/admin/users/update")
        .acting_as(&reader)
        .await
        .assert_forbidden();

    // Editor -> 200 on both
    app.post("/admin/users/update")
        .acting_as(&editor)
        .await
        .assert_ok()
        .assert_see("updated");

    Ok(())
}
