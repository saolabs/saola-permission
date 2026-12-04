mod common;

use common::{TestUser, create_sqlite, manager, migrate_all};
use laravel::model::create;
use saola_permission::{CellCatalog, Operation as Op, RoutePermissionRegistry};

#[tokio::test]
async fn catalog_merges_declarations_syncs_and_needs_access_plus_module_cell() -> laravel::Result<()> {
    let mut cat = CellCatalog::new("admin").group_order(&["general", "ai"]);
    cat.declare("ai", &[("categories", &[Op::Update, Op::Read]), ("agents", &[Op::Read])]);
    cat.declare("ai", &[("categories", &[Op::Read, Op::Delete])]);
    cat.declare("general", &[("users", &[Op::Read])]);
    assert_eq!(cat.cells()["categories"], [Op::Read, Op::Update, Op::Delete]);
    // access + categories(3) + agents(1) + users(1)
    assert_eq!(cat.requirements().len(), 6);
    let m = cat.matrix();
    assert_eq!(m["groups"][0]["label"], "roles.groups.general");
    assert_eq!(m["groups"][0]["rows"][0]["cells"]["read"], "access");
    assert_eq!(m["groups"][1]["rows"][1]["cells"]["update"], "categories:update");

    let app = create_sqlite(RoutePermissionRegistry::new());
    migrate_all(&app).await?;
    let mgr = manager(&app).await;
    app.scope(async || {
        let staff = create!(TestUser { name: "S", email: "s@x.io", password: "pw" }).await?;
        assert_eq!(mgr.sync_catalog(&cat.requirements()).await?, 6);
        let role = mgr.create_role("staff", None).await?;
        mgr.assign_roles(&staff, &[(&role).into()]).await?;

        // module cell alone is not enough: the panel Access cell is required too
        mgr.grant_permissions(role.id, "admin", &["categories"], &[Op::Read]).await?;
        assert!(!cat.allows(&mgr, &staff, false, "categories", Op::Read).await?);
        mgr.grant_permissions(role.id, "admin", &[], &[Op::Access]).await?;
        assert!(cat.allows(&mgr, &staff, false, "categories", Op::Read).await?);
        assert!(!cat.allows(&mgr, &staff, false, "categories", Op::Update).await?);
        // undeclared module/op is denied even if granted; owner bypasses everything
        assert!(!cat.allows(&mgr, &staff, false, "ghost", Op::Read).await?);
        assert!(cat.allows(&mgr, &staff, true, "ghost", Op::Read).await?);
        Ok(())
    }).await
}
