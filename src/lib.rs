pub mod cells;
pub mod config;
pub mod http;
pub mod manager;
pub mod middleware;
pub mod models;
pub mod operation;
pub mod registry;
pub mod requirement;
pub mod route_access;
pub mod schema;

use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;

pub use config::{PermissionConfig, PermissionTables, SubjectKeyType};
pub use http::SubjectResolver;
pub use manager::PermissionManager;
pub use middleware::RequirePermission;
pub use cells::{COLUMNS, CellCatalog};
pub use models::{PermissionRecord, PermissionSubject, Role, RoleRef, SubjectId};
pub use operation::Operation;
pub use registry::{
    RoutePermissionEntry, RoutePermissionRegistry, ScopeBuilder, ScopeFrame, resolve_scope,
};
pub use requirement::{PermissionError, PermissionRequirement};
pub use route_access::{AllowedRoutes, RouteAccess};
pub use schema::{create_permission_tables, drop_permission_tables};

/// Service provider integrating `saola-permission` into a `laravel-rust` application.
#[derive(Debug, Clone, Default)]
pub struct PermissionServiceProvider {
    tables: Option<PermissionTables>,
    subject_key_type: Option<SubjectKeyType>,
    cache_ttl: Option<u64>,
    registry: RoutePermissionRegistry,
}

impl PermissionServiceProvider {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_tables(mut self, tables: PermissionTables) -> Self {
        self.tables = Some(tables);
        self
    }

    pub fn with_subject_key_type(mut self, key_type: SubjectKeyType) -> Self {
        self.subject_key_type = Some(key_type);
        self
    }

    pub fn with_cache_ttl(mut self, ttl_seconds: u64) -> Self {
        self.cache_ttl = Some(ttl_seconds);
        self
    }

    pub fn with_registry(mut self, registry: RoutePermissionRegistry) -> Self {
        self.registry = registry;
        self
    }
}

impl ServiceProvider for PermissionServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        let cfg = app.config().section::<PermissionConfig>().clone();
        let mut manager = PermissionManager::from_config(&cfg);
        if let Some(tables) = &self.tables {
            manager = manager.with_tables(tables.clone());
        }
        if let Some(key_type) = self.subject_key_type {
            manager = manager.with_subject_key_type(key_type);
        }
        if let Some(ttl) = self.cache_ttl {
            manager = manager.with_cache_ttl(ttl);
        }

        let registry = self.registry.clone();
        let route_access = RouteAccess::new(registry.clone(), manager.clone());

        app.instance(manager);
        app.instance(registry);
        app.instance(route_access);
    }
}

pub mod prelude {
    pub use crate::{
        AllowedRoutes, Operation, PermissionConfig, PermissionError, PermissionManager,
        PermissionRecord, PermissionRequirement, PermissionServiceProvider, PermissionSubject,
        PermissionTables, RequirePermission, Role, RoleRef, RouteAccess, RoutePermissionEntry,
        RoutePermissionRegistry, ScopeBuilder, SubjectId, SubjectKeyType, SubjectResolver,
        create_permission_tables, drop_permission_tables,
    };
}
