use laravel::Application;
use laravel::auth::{Authenticatable, RememberToken};
use laravel::config::database::ConnectionConfig;
use laravel::foundation::ApplicationBuilder;
use laravel::hash::PasswordHash;
use laravel::model::model;
use laravel::time::Timestamp;
use saola_permission::{
    PermissionManager, PermissionServiceProvider, PermissionSubject, PermissionTables,
    RoutePermissionRegistry, SubjectId, SubjectKeyType, create_permission_tables,
};

#[model(table = "users")]
#[derive(Authenticatable)]
pub struct TestUser {
    pub id: i64,
    pub name: String,
    pub email: String,
    #[serde(skip)]
    pub password: PasswordHash,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl PermissionSubject for TestUser {
    fn permission_subject_id(&self) -> SubjectId {
        SubjectId::Int(self.id)
    }

    fn permission_subject_type(&self) -> &'static str {
        "App\\Modules\\User\\Models\\User"
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct OtherSubject(pub i64);

impl PermissionSubject for OtherSubject {
    fn permission_subject_id(&self) -> SubjectId {
        SubjectId::Int(self.0)
    }

    fn permission_subject_type(&self) -> &'static str {
        "staff"
    }
}

pub fn configure_sqlite(registry: RoutePermissionRegistry) -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_config(|config, _| {
            let mut connection = ConnectionConfig::new("sqlite::memory:");
            connection.max_connections = 1;
            config.database.default = "app".into();
            config.database.add_connection("app", connection);
        })
        .with_providers(move |providers| {
            providers.add(PermissionServiceProvider::new().with_registry(registry));
        })
}

#[allow(dead_code)]
pub fn create_sqlite(registry: RoutePermissionRegistry) -> Application {
    configure_sqlite(registry).create()
}

pub async fn migrate_all(app: &Application) -> laravel::Result<()> {
    app.scope(async || {
        laravel::db::transaction(async |tx| {
            tx.schema()
                .create("users", |table| {
                    table.id();
                    table.string("name");
                    table.string("email").unique();
                    table.string("password");
                    table.remember_token();
                    table.timestamps();
                })
                .await?;
            create_permission_tables(tx, &PermissionTables::default(), SubjectKeyType::Int).await?;
            Ok(())
        })
        .await
    })
    .await
}

#[allow(dead_code)]
pub async fn manager(app: &Application) -> PermissionManager {
    app.scope(async || {
        laravel::resolve::<PermissionManager>()
            .await
            .map(|m| (*m).clone())
            .unwrap_or_default()
    })
    .await
}
