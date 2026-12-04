use laravel::db::AnyTransaction;

use crate::config::{PermissionTables, SubjectKeyType};

/// Creates the four `saola/permission` tables (`roles`, `permissions`, `permission_role`,
/// `role_assignments`) matching `create_saola_permission_tables.php`.
pub async fn create_permission_tables(
    tx: &mut AnyTransaction<'_>,
    tables: &PermissionTables,
    key_type: SubjectKeyType,
) -> laravel::Result<()> {
    tx.schema()
        .create(&tables.roles, |table| {
            table.uuid("id").primary();
            table.string("name").unique();
            table.string("description").nullable();
            table.timestamps();
        })
        .await?;

    tx.schema()
        .create(&tables.permissions, |table| {
            table.uuid("id").primary();
            table.string("scope_key").length(64).unique();
            table.string("context").length(64);
            table.string("module_path").length(512);
            table.string("operation").length(32);
            table.string("description").nullable();
            table.timestamps();
        })
        .await?;

    tx.schema()
        .create(&tables.permission_role, |table| {
            table
                .foreign_uuid("permission_id")
                .references(&tables.permissions)
                .cascade_on_delete();
            table
                .foreign_uuid("role_id")
                .references(&tables.roles)
                .cascade_on_delete();
            table.primary(["permission_id", "role_id"]);
        })
        .await?;

    tx.schema()
        .create(&tables.role_assignments, |table| {
            table
                .foreign_uuid("role_id")
                .references(&tables.roles)
                .cascade_on_delete();
            table.string("subject_type");
            match key_type {
                SubjectKeyType::Int => {
                    table.big_integer("subject_id");
                }
                SubjectKeyType::Uuid => {
                    table.uuid("subject_id");
                }
                SubjectKeyType::Ulid => {
                    table.ulid("subject_id");
                }
                SubjectKeyType::String => {
                    table.string("subject_id").length(191);
                }
            }
            table.primary(["role_id", "subject_id", "subject_type"]);
            table.index(["subject_id", "subject_type"]);
            table.timestamps();
        })
        .await?;

    Ok(())
}

/// Drops the `saola/permission` tables in reverse dependency order.
pub async fn drop_permission_tables(
    tx: &mut AnyTransaction<'_>,
    tables: &PermissionTables,
) -> laravel::Result<()> {
    for table in [
        &tables.role_assignments,
        &tables.permission_role,
        &tables.permissions,
        &tables.roles,
    ] {
        tx.schema().drop_if_exists(table).await?;
    }
    Ok(())
}
