mod common;

use common::{TestUser, configure_sqlite, manager, migrate_all};
use laravel::model::create;
use laravel::testing::prelude::*;
use saola_permission::http::{mount_routes, mount_subject_routes};
use saola_permission::{
    Operation, PermissionRequirement, RequirePermission, RoleRef, RoutePermissionRegistry,
    SubjectResolver,
};
use serde_json::json;

fn test_registry() -> RoutePermissionRegistry {
    let mut registry = RoutePermissionRegistry::new();
    registry.register_context("admin", &[Operation::Access], |ctx| {
        ctx.module("roles", &[], |m| {
            m.route("admin.roles.index", &["GET"], &[Operation::Read]);
            m.route("admin.roles.create", &["POST"], &[Operation::Create]);
            m.route("admin.roles.update", &["PUT"], &[Operation::Update]);
            m.route("admin.roles.delete", &["DELETE"], &[Operation::Delete]);
        });
        ctx.module("permissions", &[], |m| {
            m.route("admin.permissions.index", &["GET"], &[Operation::Read]);
            m.route("admin.permissions.create", &["POST"], &[Operation::Create]);
            m.route("admin.permissions.delete", &["DELETE"], &[Operation::Delete]);
        });
        ctx.module("posts", &[], |m| {
            m.route("admin.posts.index", &["GET"], &[Operation::Read]);
        });
    });
    registry
}

async fn setup_app() -> (laravel::Application, TestUser, TestUser, TestUser) {
    let app = configure_sqlite(test_registry())
        .with_auth(|auth, _| {
            auth.session::<laravel::model::Users<TestUser>>();
        })
        .with_services(|app| {
            app.instance(SubjectResolver::<TestUser>::new(|raw_id| async move {
                let Ok(id) = raw_id.parse::<i64>() else {
                    return Ok(None);
                };
                TestUser::find(id).await
            }));
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.prefix("/api/admin").group(|admin| {
                    mount_routes::<TestUser>(admin, "admin");
                    mount_subject_routes::<TestUser, TestUser>(admin, "admin");
                    admin
                        .get("/posts", async || "posts-ok")
                        .middleware(
                            RequirePermission::<TestUser>::of("admin", &["posts"], &[Operation::Read])
                                .unwrap(),
                        );
                });
            });
        })
        .create();

    migrate_all(&app).await.unwrap();
    let mgr = manager(&app).await;

    let (super_admin, reader, regular) = app
        .scope(async || {
            let reqs = [
                PermissionRequirement::new("admin", ["roles"], Operation::Read)?,
                PermissionRequirement::new("admin", ["roles"], Operation::Create)?,
                PermissionRequirement::new("admin", ["roles"], Operation::Update)?,
                PermissionRequirement::new("admin", ["roles"], Operation::Delete)?,
                PermissionRequirement::new("admin", ["permissions"], Operation::Read)?,
                PermissionRequirement::new("admin", ["permissions"], Operation::Create)?,
                PermissionRequirement::new("admin", ["permissions"], Operation::Delete)?,
            ];
            mgr.sync_catalog(&reqs).await?;

            let admin_role = mgr.create_role("super-admin", Some("Full access")).await?;
            mgr.grant_permissions(
                admin_role.id,
                "admin",
                &["roles"],
                &[Operation::Read, Operation::Create, Operation::Update, Operation::Delete],
            )
            .await?;
            mgr.grant_permissions(
                admin_role.id,
                "admin",
                &["permissions"],
                &[Operation::Read, Operation::Create, Operation::Delete],
            )
            .await?;

            let reader_role = mgr.create_role("perm-reader", None).await?;
            mgr.grant_permissions(reader_role.id, "admin", &["roles"], &[Operation::Read])
                .await?;
            mgr.grant_permissions(reader_role.id, "admin", &["permissions"], &[Operation::Read])
                .await?;

            let super_admin = create!(TestUser {
                name: "Super",
                email: "super@example.com",
                password: "secret",
            })
            .await?;
            mgr.assign_roles(&super_admin, &[RoleRef::from(&admin_role)])
                .await?;

            let reader = create!(TestUser {
                name: "Reader",
                email: "reader@example.com",
                password: "secret",
            })
            .await?;
            mgr.assign_roles(&reader, &[RoleRef::from(&reader_role)])
                .await?;

            let regular = create!(TestUser {
                name: "Regular",
                email: "regular@example.com",
                password: "secret",
            })
            .await?;

            Ok::<_, laravel::Error>((super_admin, reader, regular))
        })
        .await
        .unwrap();

    (app, super_admin, reader, regular)
}

#[tokio::test]
async fn permission_and_role_http_management_end_to_end() {
    let (app, super_admin, reader, regular) = setup_app().await;

    // Auth & RBAC enforcement
    app.get("/api/admin/roles").await.assert_unauthorized();
    app.get("/api/admin/roles")
        .acting_as(&regular)
        .await
        .assert_forbidden();

    app.get("/api/admin/roles")
        .acting_as(&reader)
        .await
        .assert_ok()
        .assert_header("cache-control", "private, no-store");
    app.get("/api/admin/permissions")
        .acting_as(&reader)
        .await
        .assert_ok();
    app.post("/api/admin/roles")
        .acting_as(&reader)
        .json(json!({ "name": "blocked" }))
        .await
        .assert_forbidden();
    app.post("/api/admin/permissions/sync")
        .acting_as(&reader)
        .await
        .assert_forbidden();

    // Sync catalog from RoutePermissionRegistry (posts:read & admin:access should be added)
    let sync_res = app
        .post("/api/admin/permissions/sync")
        .acting_as(&super_admin)
        .await;
    sync_res
        .assert_ok()
        .assert_header("cache-control", "private, no-store");
    assert_eq!(sync_res.json()["data"]["created"], 2);

    // Filter permissions by context
    let perms_res = app
        .get("/api/admin/permissions?context=admin")
        .acting_as(&super_admin)
        .await;
    perms_res.assert_ok();
    let perms = perms_res.json()["data"].as_array().unwrap().clone();
    assert_eq!(perms.len(), 9);
    let posts_read_id = perms
        .iter()
        .find(|p| p["module_path"] == json!(["posts"]) && p["operation"] == "read")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Register a custom permission (201 then idempotent 200), invalid -> 422
    app.post("/api/admin/permissions")
        .acting_as(&super_admin)
        .json(json!({ "context": "", "module_path": ["billing"], "operation": "read" }))
        .await
        .assert_status(422);

    let custom_created = app
        .post("/api/admin/permissions")
        .acting_as(&super_admin)
        .json(json!({
            "context": "api",
            "module_path": ["billing"],
            "operation": "extra",
            "description": "Export invoices"
        }))
        .await;
    custom_created.assert_created();
    assert_eq!(custom_created.json()["created"], true);
    let custom_id = custom_created.json()["data"]["id"].as_str().unwrap().to_owned();

    let custom_again = app
        .post("/api/admin/permissions")
        .acting_as(&super_admin)
        .json(json!({
            "context": "api",
            "module_path": ["billing"],
            "operation": "extra"
        }))
        .await;
    custom_again.assert_ok();
    assert_eq!(custom_again.json()["created"], false);
    assert_eq!(custom_again.json()["data"]["id"], custom_id);

    // Delete permission -> 200, then 404
    app.delete(&format!("/api/admin/permissions/{custom_id}"))
        .acting_as(&super_admin)
        .await
        .assert_ok();
    app.delete(&format!("/api/admin/permissions/{custom_id}"))
        .acting_as(&super_admin)
        .await
        .assert_not_found();

    // Atomic create_role failure when permission_ids has unknown ID (leaves no partial role)
    app.post("/api/admin/roles")
        .acting_as(&super_admin)
        .json(json!({
            "name": "partial-role",
            "permission_ids": [posts_read_id, 999999]
        }))
        .await
        .assert_status(422);

    let roles_after_fail = app.get("/api/admin/roles").acting_as(&super_admin).await;
    assert!(
        roles_after_fail.json()["data"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["name"] != "partial-role")
    );

    // Create role with permission_ids
    let created_role = app
        .post("/api/admin/roles")
        .acting_as(&super_admin)
        .json(json!({
            "name": "post-reader",
            "description": "Reads posts",
            "permission_ids": [posts_read_id]
        }))
        .await;
    created_role.assert_created();
    let role_id = created_role.json()["data"]["id"].as_str().unwrap().to_owned();
    assert_eq!(created_role.json()["data"]["permission_ids"], json!([posts_read_id]));

    // Duplicate or blank role name -> 422
    app.post("/api/admin/roles")
        .acting_as(&super_admin)
        .json(json!({ "name": "post-reader" }))
        .await
        .assert_status(422);
    app.post("/api/admin/roles")
        .acting_as(&super_admin)
        .json(json!({ "name": "   " }))
        .await
        .assert_status(422);

    // Show & Update role
    app.get(&format!("/api/admin/roles/{role_id}"))
        .acting_as(&super_admin)
        .await
        .assert_ok();
    app.get("/api/admin/roles/00000000-0000-0000-0000-000000000000")
        .acting_as(&super_admin)
        .await
        .assert_not_found();

    let updated_role = app
        .put(&format!("/api/admin/roles/{role_id}"))
        .acting_as(&super_admin)
        .json(json!({ "name": "editorial-reader", "description": "Updated desc" }))
        .await;
    updated_role.assert_ok();
    assert_eq!(updated_role.json()["data"]["name"], "editorial-reader");

    // Regular user cannot read /api/admin/posts yet
    app.get("/api/admin/posts")
        .acting_as(&regular)
        .await
        .assert_forbidden();

    // Assign role to regular user via HTTP -> immediately invalidates cache!
    app.get("/api/admin/subjects/999999/roles")
        .acting_as(&super_admin)
        .await
        .assert_not_found();

    let assign_res = app
        .put(&format!("/api/admin/subjects/{}/roles", regular.id))
        .acting_as(&super_admin)
        .json(json!({ "roles": ["editorial-reader"] }))
        .await;
    assign_res.assert_ok();
    assert_eq!(assign_res.json()["data"]["roles"].as_array().unwrap().len(), 1);

    app.get("/api/admin/posts")
        .acting_as(&regular)
        .await
        .assert_ok()
        .assert_see("posts-ok");

    // Unknown role on subject assignment -> 422
    app.put(&format!("/api/admin/subjects/{}/roles", regular.id))
        .acting_as(&super_admin)
        .json(json!({ "roles": ["missing-role"] }))
        .await
        .assert_status(422);

    // Sync role permissions via scoped mode (clear posts:read -> immediate 403)
    let sync_scope = app
        .put(&format!("/api/admin/roles/{role_id}/permissions"))
        .acting_as(&super_admin)
        .json(json!({
            "context": "admin",
            "module_path": ["posts"],
            "operations": []
        }))
        .await;
    sync_scope.assert_ok();
    assert_eq!(sync_scope.json()["data"]["permission_ids"], json!([]));

    app.get("/api/admin/posts")
        .acting_as(&regular)
        .await
        .assert_forbidden();

    // Re-attach by permission_ids -> immediate 200 again
    app.put(&format!("/api/admin/roles/{role_id}/permissions"))
        .acting_as(&super_admin)
        .json(json!({ "permission_ids": [posts_read_id] }))
        .await
        .assert_ok();

    app.get("/api/admin/posts")
        .acting_as(&regular)
        .await
        .assert_ok();

    // Delete role -> regular immediately forbidden again; second delete -> 404
    app.delete(&format!("/api/admin/roles/{role_id}"))
        .acting_as(&super_admin)
        .await
        .assert_ok();
    app.delete(&format!("/api/admin/roles/{role_id}"))
        .acting_as(&super_admin)
        .await
        .assert_not_found();

    app.get("/api/admin/posts")
        .acting_as(&regular)
        .await
        .assert_forbidden();
}
