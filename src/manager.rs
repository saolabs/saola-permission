use std::collections::{BTreeMap, BTreeSet};

use laravel::str::Uuid;
use laravel::auth::Access;
use laravel::cache::{self, Repository};
use laravel::db::{self, AnyTransaction, Builder, col, values};
use laravel::time::ToSpan;

use crate::config::{PermissionConfig, PermissionTables, SubjectKeyType};
use crate::models::{PermissionRecord, PermissionSubject, Role, RoleRef, SubjectId};
use crate::operation::Operation;
use crate::requirement::{PermissionError, PermissionRequirement};

/// Scoped role-based permission manager with two-level caching (subject -> roles, role -> scope_keys).
#[derive(Debug, Clone)]
pub struct PermissionManager {
    pub tables: PermissionTables,
    pub subject_key_type: SubjectKeyType,
    pub connection: Option<String>,
    pub cache_store: Option<String>,
    pub cache_ttl: u64,
}

impl Default for PermissionManager {
    fn default() -> Self {
        Self {
            tables: PermissionTables::default(),
            subject_key_type: SubjectKeyType::Int,
            connection: None,
            cache_store: None,
            cache_ttl: 300,
        }
    }
}

impl PermissionManager {
    pub fn from_config(config: &PermissionConfig) -> Self {
        Self {
            tables: config.tables(),
            subject_key_type: config.parsed_subject_key_type(),
            connection: (!config.connection.trim().is_empty()).then(|| config.connection.clone()),
            cache_store: (!config.cache_store.trim().is_empty())
                .then(|| config.cache_store.clone()),
            cache_ttl: config.cache_ttl,
        }
    }

    pub fn with_tables(mut self, tables: PermissionTables) -> Self {
        self.tables = tables;
        self
    }

    pub fn with_subject_key_type(mut self, key_type: SubjectKeyType) -> Self {
        self.subject_key_type = key_type;
        self
    }

    pub fn with_connection(mut self, connection: impl Into<String>) -> Self {
        let s = connection.into();
        self.connection = (!s.trim().is_empty()).then_some(s);
        self
    }

    pub fn with_cache_ttl(mut self, ttl_seconds: u64) -> Self {
        self.cache_ttl = ttl_seconds;
        self
    }

    fn table(&self, name: &str) -> Builder {
        let builder = db::table(name);
        match &self.connection {
            Some(conn) => builder.connection(conn),
            None => builder,
        }
    }

    async fn run_tx<T, F>(&self, callback: F) -> laravel::Result<T>
    where
        F: AsyncFnOnce(&mut AnyTransaction<'_>) -> laravel::Result<T>,
    {
        match &self.connection {
            Some(conn) => db::connection(conn)?.transaction(callback).await,
            None => db::transaction(callback).await,
        }
    }

    fn cache_repo(&self) -> laravel::Result<Option<Repository>> {
        if self.cache_ttl == 0 {
            return Ok(None);
        }
        let repo = match &self.cache_store {
            Some(store) => cache::store(store)?.memo(),
            None => cache::memo()?,
        };
        Ok(Some(repo))
    }

    // -------------------------------------------------------------------------
    // Permissions
    // -------------------------------------------------------------------------

    pub async fn register_permission(
        &self,
        req: &PermissionRequirement,
        description: Option<&str>,
    ) -> laravel::Result<(PermissionRecord, bool)> {
        let scope_key = req.scope_key();
        if let Some(existing) = self
            .table(&self.tables.permissions)
            .filter(col("scope_key").eq(&scope_key))
            .first::<PermissionRecord>()
            .await?
        {
            return Ok((existing, false));
        }

        let now = laravel::now();
        let encoded_path = req.encoded_path();
        let op_str = req.operation.as_str();
        let id = laravel::str::uuid7();
self
            .table(&self.tables.permissions)
            .insert(
                values! {
                    id: id,
                    scope_key: &scope_key,
                    context: &req.context,
                    module_path: &encoded_path,
                    operation: op_str,
                    description: description,
                    created_at: &now,
                    updated_at: &now,
                },
            )
            .await?;

        let record = self
            .table(&self.tables.permissions)
            .filter(col("id").eq(id))
            .first::<PermissionRecord>()
            .await?
            .ok_or_else(|| laravel::Error::msg("Inserted permission record could not be loaded"))?;

        Ok((record, true))
    }

    pub async fn sync_catalog(&self, requirements: &[PermissionRequirement]) -> laravel::Result<usize> {
        let manager = self.clone();
        let reqs = requirements.to_vec();
        self.run_tx(async move |_tx| {
            let mut created = 0usize;
            for req in &reqs {
                let (_, is_new) = manager.register_permission(req, None).await?;
                if is_new {
                    created += 1;
                }
            }
            Ok(created)
        })
        .await
    }

    pub async fn delete_permission(&self, permission_id: Uuid) -> laravel::Result<()> {
        let role_ids: Vec<Uuid> = self
            .table(&self.tables.permission_role)
            .filter(col("permission_id").eq(permission_id))
            .pluck::<Uuid>("role_id")
            .await?;

        let manager = self.clone();
        self.run_tx(async move |_tx| {
            manager
                .table(&manager.tables.permission_role)
                .filter(col("permission_id").eq(permission_id))
                .delete()
                .await?;
            manager
                .table(&manager.tables.permissions)
                .filter(col("id").eq(permission_id))
                .delete()
                .await?;
            Ok(())
        })
        .await?;

        self.forget_roles(&role_ids).await?;
        Ok(())
    }

    pub async fn list_permissions(
        &self,
        context: Option<&str>,
    ) -> laravel::Result<Vec<PermissionRecord>> {
        let mut query = self.table(&self.tables.permissions);
        if let Some(ctx) = context.map(str::trim).filter(|s| !s.is_empty()) {
            query = query.filter(col("context").eq(ctx));
        }
        query
            .order_by(col("context").asc())
            .order_by(col("module_path").asc())
            .order_by(col("operation").asc())
            .order_by(col("id").asc())
            .get::<PermissionRecord>()
            .await
    }

    pub async fn find_permission(&self, permission_id: Uuid) -> laravel::Result<Option<PermissionRecord>> {
        self.table(&self.tables.permissions)
            .filter(col("id").eq(permission_id))
            .first::<PermissionRecord>()
            .await
    }

    // -------------------------------------------------------------------------
    // Roles
    // -------------------------------------------------------------------------

    pub async fn list_roles(&self) -> laravel::Result<Vec<Role>> {
        self.table(&self.tables.roles)
            .order_by(col("id").asc())
            .get::<Role>()
            .await
    }

    pub async fn find_role(&self, role_id: Uuid) -> laravel::Result<Option<Role>> {
        self.table(&self.tables.roles)
            .filter(col("id").eq(role_id))
            .first::<Role>()
            .await
    }

    pub async fn create_role(
        &self,
        name: &str,
        description: Option<&str>,
    ) -> laravel::Result<Role> {
        let name = normalize_role_name(name)?;
        if self.find_role_by_name(name).await?.is_some() {
            return Err(PermissionError::RoleAlreadyExists(name.to_owned()).into());
        }

        let now = laravel::now();
        let id = laravel::str::uuid7();
self
            .table(&self.tables.roles)
            .insert(
                values! {
                    id: id,
                    name: name,
                    description: description,
                    created_at: &now,
                    updated_at: &now,
                },
            )
            .await?;

        self.find_role(id)
            .await?
            .ok_or_else(|| laravel::Error::msg("Inserted role record could not be loaded"))
    }

    pub async fn create_role_with_permissions(
        &self,
        name: &str,
        description: Option<&str>,
        permission_ids: &[Uuid],
    ) -> laravel::Result<Role> {
        let name = normalize_role_name(name)?.to_owned();
        if self.find_role_by_name(&name).await?.is_some() {
            return Err(PermissionError::RoleAlreadyExists(name).into());
        }

        let unique_perm_ids = self.verify_permission_ids(permission_ids).await?;
        let description = description.map(str::to_owned);
        let manager = self.clone();

        let role_id = self
            .run_tx(async move |_tx| {
                let now = laravel::now();
                let id = laravel::str::uuid7();
manager
                    .table(&manager.tables.roles)
                    .insert(
                        values! {
                            id: id,
                            name: name.as_str(),
                            description: description.as_deref(),
                            created_at: &now,
                            updated_at: &now,
                        },
                    )
                    .await?;

                if !unique_perm_ids.is_empty() {
                    let rows: Vec<_> = unique_perm_ids
                        .iter()
                        .map(|&pid| values! { permission_id: pid, role_id: id })
                        .collect();
                    manager
                        .table(&manager.tables.permission_role)
                        .insert_or_ignore(rows)
                        .await?;
                }

                Ok(id)
            })
            .await?;

        self.find_role(role_id)
            .await?
            .ok_or_else(|| laravel::Error::msg("Inserted role record could not be loaded"))
    }

    pub async fn update_role(
        &self,
        role_id: Uuid,
        name: &str,
        description: Option<&str>,
    ) -> laravel::Result<Role> {
        let name = normalize_role_name(name)?;
        if self.find_role(role_id).await?.is_none() {
            return Err(PermissionError::RoleNotFound(role_id.to_string()).into());
        }
        if let Some(existing) = self.find_role_by_name(name).await?
            && existing.id != role_id
        {
            return Err(PermissionError::RoleAlreadyExists(name.to_owned()).into());
        }

        let now = laravel::now();
        self.table(&self.tables.roles)
            .filter(col("id").eq(role_id))
            .update(values! {
                name: name,
                description: description,
                updated_at: &now,
            })
            .await?;

        self.find_role(role_id)
            .await?
            .ok_or_else(|| laravel::Error::msg("Updated role record could not be loaded"))
    }

    pub async fn first_or_create_role(
        &self,
        name: &str,
        description: Option<&str>,
    ) -> laravel::Result<Role> {
        let normalized = normalize_role_name(name)?;
        if let Some(role) = self.find_role_by_name(normalized).await? {
            return Ok(role);
        }
        self.create_role(normalized, description).await
    }

    pub async fn find_role_by_name(&self, name: &str) -> laravel::Result<Option<Role>> {
        self.table(&self.tables.roles)
            .filter(col("name").eq(name))
            .first::<Role>()
            .await
    }

    pub async fn role_permissions(&self, role_id: Uuid) -> laravel::Result<Vec<PermissionRecord>> {
        let perm_id_col = format!("{}.id", self.tables.permissions);
        let pivot_perm_col = format!("{}.permission_id", self.tables.permission_role);
        let pivot_role_col = format!("{}.role_id", self.tables.permission_role);
        let ctx_col = format!("{}.context", self.tables.permissions);
        let path_col = format!("{}.module_path", self.tables.permissions);
        let op_col = format!("{}.operation", self.tables.permissions);

        self.table(&self.tables.permissions)
            .join(
                self.tables.permission_role.clone(),
                col(&perm_id_col).eq(col(&pivot_perm_col)),
            )
            .filter(col(&pivot_role_col).eq(role_id))
            .order_by(col(&ctx_col).asc())
            .order_by(col(&path_col).asc())
            .order_by(col(&op_col).asc())
            .order_by(col(&perm_id_col).asc())
            .get::<PermissionRecord>()
            .await
    }

    pub async fn role_permission_ids(&self, role_id: Uuid) -> laravel::Result<Vec<Uuid>> {
        let mut ids: Vec<Uuid> = self
            .table(&self.tables.permission_role)
            .filter(col("role_id").eq(role_id))
            .pluck::<Uuid>("permission_id")
            .await?;
        ids.sort_unstable();
        Ok(ids)
    }

    pub async fn roles_permission_ids(
        &self,
        role_ids: &[Uuid],
    ) -> laravel::Result<BTreeMap<Uuid, Vec<Uuid>>> {
        let mut grouped: BTreeMap<Uuid, Vec<Uuid>> = BTreeMap::new();
        if role_ids.is_empty() {
            return Ok(grouped);
        }

        let pairs = self
            .table(&self.tables.permission_role)
            .select(("role_id", "permission_id"))
            .filter(col("role_id").is_in(role_ids.to_vec()))
            .get::<(Uuid, Uuid)>()
            .await?;

        for (role_id, permission_id) in pairs {
            grouped.entry(role_id).or_default().push(permission_id);
        }
        for ids in grouped.values_mut() {
            ids.sort_unstable();
        }
        Ok(grouped)
    }

    pub async fn sync_role_permission_ids(
        &self,
        role_id: Uuid,
        permission_ids: &[Uuid],
    ) -> laravel::Result<Vec<PermissionRecord>> {
        if self.find_role(role_id).await?.is_none() {
            return Err(PermissionError::RoleNotFound(role_id.to_string()).into());
        }

        let unique_ids = self.verify_permission_ids(permission_ids).await?;
        let manager = self.clone();

        self.run_tx(async move |_tx| {
            manager
                .table(&manager.tables.permission_role)
                .filter(col("role_id").eq(role_id))
                .delete()
                .await?;

            if !unique_ids.is_empty() {
                let rows: Vec<_> = unique_ids
                    .iter()
                    .map(|&pid| values! { permission_id: pid, role_id: role_id })
                    .collect();
                manager
                    .table(&manager.tables.permission_role)
                    .insert_or_ignore(rows)
                    .await?;
            }

            Ok(())
        })
        .await?;

        self.forget_roles(&[role_id]).await?;
        self.role_permissions(role_id).await
    }

    pub async fn delete_role(&self, role_id: Uuid) -> laravel::Result<()> {
        let affected_subjects = self.load_role_subject_keys(role_id).await?;
        let manager = self.clone();
        self.run_tx(async move |_tx| {
            manager
                .table(&manager.tables.permission_role)
                .filter(col("role_id").eq(role_id))
                .delete()
                .await?;
            manager
                .table(&manager.tables.role_assignments)
                .filter(col("role_id").eq(role_id))
                .delete()
                .await?;
            manager
                .table(&manager.tables.roles)
                .filter(col("id").eq(role_id))
                .delete()
                .await?;
            Ok(())
        })
        .await?;

        self.forget_roles(&[role_id]).await?;
        if let Some(repo) = self.cache_repo()? {
            for subject_cache_key in &affected_subjects {
                repo.forget(subject_cache_key).await?;
            }
        }
        Ok(())
    }

    async fn load_role_subject_keys(&self, role_id: Uuid) -> laravel::Result<Vec<String>> {
        let query = self
            .table(&self.tables.role_assignments)
            .select(("subject_type", "subject_id"))
            .filter(col("role_id").eq(role_id));

        let pairs: Vec<(String, String)> = match self.subject_key_type {
            SubjectKeyType::Int => query
                .get::<(String, i64)>()
                .await?
                .into_iter()
                .map(|(subject_type, id)| (subject_type, id.to_string()))
                .collect(),
            SubjectKeyType::Uuid => query
                .get::<(String, laravel::str::Uuid)>()
                .await?
                .into_iter()
                .map(|(subject_type, id)| (subject_type, id.to_string()))
                .collect(),
            SubjectKeyType::Ulid => query
                .get::<(String, laravel::str::Ulid)>()
                .await?
                .into_iter()
                .map(|(subject_type, id)| (subject_type, id.to_string()))
                .collect(),
            SubjectKeyType::String => query.get::<(String, String)>().await?,
        };

        Ok(pairs
            .into_iter()
            .map(|(subject_type, subject_id)| {
                format!("saola.permission.subject.{subject_type}.{subject_id}")
            })
            .collect())
    }

    pub async fn grant_permissions(
        &self,
        role_id: Uuid,
        context: &str,
        module_path: &[&str],
        ops: &[Operation],
    ) -> laravel::Result<()> {
        if self.find_role(role_id).await?.is_none() {
            return Err(PermissionError::RoleNotFound(role_id.to_string()).into());
        }
        let perm_ids = self.resolve_permission_ids(context, module_path, ops).await?;
        if !perm_ids.is_empty() {
            let rows: Vec<_> = perm_ids
                .iter()
                .map(|&pid| values! { permission_id: pid, role_id: role_id })
                .collect();
            self.table(&self.tables.permission_role)
                .insert_or_ignore(rows)
                .await?;
        }
        self.forget_roles(&[role_id]).await?;
        Ok(())
    }

    pub async fn revoke_permissions(
        &self,
        role_id: Uuid,
        context: &str,
        module_path: &[&str],
        ops: &[Operation],
    ) -> laravel::Result<()> {
        if self.find_role(role_id).await?.is_none() {
            return Err(PermissionError::RoleNotFound(role_id.to_string()).into());
        }
        let perm_ids = self.resolve_permission_ids(context, module_path, ops).await?;
        if !perm_ids.is_empty() {
            self.table(&self.tables.permission_role)
                .filter(col("role_id").eq(role_id) & col("permission_id").is_in(perm_ids))
                .delete()
                .await?;
        }
        self.forget_roles(&[role_id]).await?;
        Ok(())
    }

    /// Replaces grants on `role_id` for ONE exact `(context, module_path)` scope, preserving all
    /// other modules and contexts. Fails atomically if any requested operation is unregistered.
    pub async fn sync_role_permissions(
        &self,
        role_id: Uuid,
        context: &str,
        module_path: &[&str],
        ops: &[Operation],
    ) -> laravel::Result<()> {
        if self.find_role(role_id).await?.is_none() {
            return Err(PermissionError::RoleNotFound(role_id.to_string()).into());
        }
        let scope = PermissionRequirement::new(context, module_path.iter().copied(), Operation::Access)?;
        let target_ids = self.resolve_permission_ids(context, module_path, ops).await?;

        let manager = self.clone();
        let target_set: BTreeSet<Uuid> = target_ids.iter().copied().collect();
        let scope_context = scope.context.clone();
        let scope_path = scope.encoded_path();

        self.run_tx(async move |_tx| {
            let perm_id_col = format!("{}.id", manager.tables.permissions);
            let pivot_perm_col = format!("{}.permission_id", manager.tables.permission_role);
            let pivot_role_col = format!("{}.role_id", manager.tables.permission_role);
            let ctx_col = format!("{}.context", manager.tables.permissions);
            let path_col = format!("{}.module_path", manager.tables.permissions);

            let existing: Vec<Uuid> = manager
                .table(&manager.tables.permission_role)
                .join(
                    manager.tables.permissions.clone(),
                    col(&perm_id_col).eq(col(&pivot_perm_col)),
                )
                .filter(
                    col(&pivot_role_col).eq(role_id)
                        & col(&ctx_col).eq(&scope_context)
                        & col(&path_col).eq(&scope_path),
                )
                .pluck::<Uuid>(&pivot_perm_col)
                .await?;

            let to_detach: Vec<Uuid> = existing
                .into_iter()
                .filter(|id| !target_set.contains(id))
                .collect();
            if !to_detach.is_empty() {
                manager
                    .table(&manager.tables.permission_role)
                    .filter(col("role_id").eq(role_id) & col("permission_id").is_in(to_detach))
                    .delete()
                    .await?;
            }

            if !target_ids.is_empty() {
                let rows: Vec<_> = target_ids
                    .iter()
                    .map(|&pid| values! { permission_id: pid, role_id: role_id })
                    .collect();
                manager
                    .table(&manager.tables.permission_role)
                    .insert_or_ignore(rows)
                    .await?;
            }

            Ok(())
        })
        .await?;

        self.forget_roles(&[role_id]).await?;
        Ok(())
    }

    async fn resolve_permission_ids(
        &self,
        context: &str,
        module_path: &[&str],
        ops: &[Operation],
    ) -> laravel::Result<Vec<Uuid>> {
        let mut ids = Vec::with_capacity(ops.len());
        for &op in ops {
            let req = PermissionRequirement::new(context, module_path.iter().copied(), op)?;
            let scope_key = req.scope_key();
            let id: Option<Uuid> = self
                .table(&self.tables.permissions)
                .filter(col("scope_key").eq(&scope_key))
                .value("id")
                .await?;
            let id = id.ok_or_else(|| PermissionError::PermissionNotFound(req.key()))?;
            ids.push(id);
        }
        Ok(ids)
    }

    async fn verify_permission_ids(&self, permission_ids: &[Uuid]) -> laravel::Result<Vec<Uuid>> {
        let mut seen = BTreeSet::new();
        let mut ordered = Vec::with_capacity(permission_ids.len());
        for &pid in permission_ids {
            if seen.insert(pid) {
                if self.find_permission(pid).await?.is_none() {
                    return Err(PermissionError::PermissionNotFound(pid.to_string()).into());
                }
                ordered.push(pid);
            }
        }
        Ok(ordered)
    }

    // -------------------------------------------------------------------------
    // Subjects
    // -------------------------------------------------------------------------

    pub async fn assign_roles<'a, S: PermissionSubject>(
        &self,
        subject: &S,
        roles: &[RoleRef<'a>],
    ) -> laravel::Result<()> {
        let role_ids = self.resolve_role_ids(roles).await?;
        if !role_ids.is_empty() {
            let now = laravel::now();
            let subject_id = subject.permission_subject_id();
            let subject_type = subject.permission_subject_type();
            let rows: Vec<_> = role_ids
                .iter()
                .map(|&role_id| match &subject_id {
                    SubjectId::Int(id) => values! {
                        role_id: role_id,
                        subject_type: subject_type,
                        subject_id: *id,
                        created_at: &now,
                        updated_at: &now,
                    },
                    SubjectId::Text(id) if self.subject_uuid(id).is_some() => values! {
                        role_id: role_id,
                        subject_type: subject_type,
                        subject_id: self.subject_uuid(id).unwrap(),
                        created_at: &now,
                        updated_at: &now,
                    },
                    SubjectId::Text(id) => values! {
                        role_id: role_id,
                        subject_type: subject_type,
                        subject_id: id.as_str(),
                        created_at: &now,
                        updated_at: &now,
                    },
                })
                .collect();
            self.table(&self.tables.role_assignments)
                .insert_or_ignore(rows)
                .await?;
        }
        self.forget_subject(subject).await?;
        Ok(())
    }

    pub async fn remove_roles<'a, S: PermissionSubject>(
        &self,
        subject: &S,
        roles: &[RoleRef<'a>],
    ) -> laravel::Result<()> {
        let role_ids = self.resolve_role_ids(roles).await?;
        if !role_ids.is_empty() {
            let cond = self.subject_filter(subject) & col("role_id").is_in(role_ids);
            self.table(&self.tables.role_assignments)
                .filter(cond)
                .delete()
                .await?;
        }
        self.forget_subject(subject).await?;
        Ok(())
    }

    pub async fn sync_roles<'a, S: PermissionSubject>(
        &self,
        subject: &S,
        roles: &[RoleRef<'a>],
    ) -> laravel::Result<()> {
        let role_ids = self.resolve_role_ids(roles).await?;
        let subject_id = subject.permission_subject_id();
        let subject_type = subject.permission_subject_type();
        let filter = self.subject_filter(subject);
        let manager = self.clone();

        self.run_tx(async move |_tx| {
            manager
                .table(&manager.tables.role_assignments)
                .filter(filter)
                .delete()
                .await?;

            if !role_ids.is_empty() {
                let now = laravel::now();
                let rows: Vec<_> = role_ids
                    .iter()
                    .map(|&role_id| match &subject_id {
                        SubjectId::Int(id) => values! {
                            role_id: role_id,
                            subject_type: subject_type,
                            subject_id: *id,
                            created_at: &now,
                            updated_at: &now,
                        },
                        SubjectId::Text(id) if self.subject_uuid(id).is_some() => values! {
                        role_id: role_id,
                        subject_type: subject_type,
                        subject_id: self.subject_uuid(id).unwrap(),
                        created_at: &now,
                        updated_at: &now,
                    },
                    SubjectId::Text(id) => values! {
                            role_id: role_id,
                            subject_type: subject_type,
                            subject_id: id.as_str(),
                            created_at: &now,
                            updated_at: &now,
                        },
                    })
                    .collect();
                manager
                    .table(&manager.tables.role_assignments)
                    .insert_or_ignore(rows)
                    .await?;
            }
            Ok(())
        })
        .await?;

        self.forget_subject(subject).await?;
        Ok(())
    }

    pub async fn detach_all_roles<S: PermissionSubject>(&self, subject: &S) -> laravel::Result<()> {
        self.table(&self.tables.role_assignments)
            .filter(self.subject_filter(subject))
            .delete()
            .await?;
        self.forget_subject(subject).await?;
        Ok(())
    }

    pub async fn subject_roles<S: PermissionSubject>(&self, subject: &S) -> laravel::Result<Vec<Role>> {
        let role_id_col = format!("{}.id", self.tables.roles);
        let assign_role_col = format!("{}.role_id", self.tables.role_assignments);
        let assign_type_col = format!("{}.subject_type", self.tables.role_assignments);
        let assign_id_col = format!("{}.subject_id", self.tables.role_assignments);
        let filter = self.subject_cond(subject, &assign_type_col, &assign_id_col);

        self.table(&self.tables.roles)
            .join(
                self.tables.role_assignments.clone(),
                col(&role_id_col).eq(col(&assign_role_col)),
            )
            .filter(filter)
            .order_by(col(&role_id_col).asc())
            .get::<Role>()
            .await
    }

    pub async fn has_role<S: PermissionSubject>(
        &self,
        subject: &S,
        role_name: &str,
    ) -> laravel::Result<bool> {
        let role_id_col = format!("{}.id", self.tables.roles);
        let role_name_col = format!("{}.name", self.tables.roles);
        let assign_role_col = format!("{}.role_id", self.tables.role_assignments);
        let assign_type_col = format!("{}.subject_type", self.tables.role_assignments);
        let assign_id_col = format!("{}.subject_id", self.tables.role_assignments);
        let subject_filter = self.subject_cond(subject, &assign_type_col, &assign_id_col);

        self.table(&self.tables.roles)
            .join(
                self.tables.role_assignments.clone(),
                col(&role_id_col).eq(col(&assign_role_col)),
            )
            .filter(subject_filter & col(&role_name_col).eq(role_name))
            .exists()
            .await
    }

    async fn resolve_role_ids<'a>(&self, roles: &[RoleRef<'a>]) -> laravel::Result<Vec<Uuid>> {
        let mut ids = Vec::with_capacity(roles.len());
        for role in roles {
            match *role {
                RoleRef::Id(id) => {
                    let exists = self
                        .table(&self.tables.roles)
                        .filter(col("id").eq(id))
                        .exists()
                        .await?;
                    if !exists {
                        return Err(PermissionError::RoleNotFound(id.to_string()).into());
                    }
                    ids.push(id);
                }
                RoleRef::Name(name) => {
                    let id: Option<Uuid> = self
                        .table(&self.tables.roles)
                        .filter(col("name").eq(name))
                        .value("id")
                        .await?;
                    let id = id.ok_or_else(|| PermissionError::RoleNotFound(name.to_owned()))?;
                    ids.push(id);
                }
            }
        }
        Ok(ids)
    }

    fn subject_filter<S: PermissionSubject>(&self, subject: &S) -> db::Condition {
        self.subject_cond(subject, "subject_type", "subject_id")
    }

    /// Uuid-keyed tables compare against a uuid column: bind text ids as Uuid (Postgres rejects uuid = text).
    fn subject_uuid(&self, id: &str) -> Option<laravel::str::Uuid> {
        (self.subject_key_type == SubjectKeyType::Uuid).then(|| id.parse().ok()).flatten()
    }

    fn subject_cond<S: PermissionSubject>(&self, subject: &S, type_col: &str, id_col: &str) -> db::Condition {
        let ty = col(type_col).eq(subject.permission_subject_type());
        match subject.permission_subject_id() {
            SubjectId::Int(id) => ty & col(id_col).eq(id),
            SubjectId::Text(id) => match self.subject_uuid(&id) {
                Some(u) => ty & col(id_col).eq(u),
                None => ty & col(id_col).eq(id),
            },
        }
    }

    // -------------------------------------------------------------------------
    // Authorization & Caching
    // -------------------------------------------------------------------------

    pub async fn granted_scopes<S: PermissionSubject>(
        &self,
        subject: &S,
    ) -> laravel::Result<BTreeSet<String>> {
        let subject_key = Self::subject_cache_key(subject);
        let role_ids = match self.cache_repo()? {
            Some(repo) => {
                let manager = self.clone();
                let filter = self.subject_filter(subject);
                repo.remember(&subject_key, (self.cache_ttl as i64).seconds(), async move || {
                    manager
                        .table(&manager.tables.role_assignments)
                        .filter(filter)
                        .pluck::<Uuid>("role_id")
                        .await
                })
                .await?
            }
            None => {
                self.table(&self.tables.role_assignments)
                    .filter(self.subject_filter(subject))
                    .pluck::<Uuid>("role_id")
                    .await?
            }
        };

        let mut granted = BTreeSet::new();
        for role_id in role_ids {
            let role_key = Self::role_cache_key(role_id);
            let scopes = match self.cache_repo()? {
                Some(repo) => {
                    let manager = self.clone();
                    repo.remember(&role_key, (self.cache_ttl as i64).seconds(), async move || {
                        manager.load_role_scopes(role_id).await
                    })
                    .await?
                }
                None => self.load_role_scopes(role_id).await?,
            };
            for scope in scopes {
                granted.insert(scope);
            }
        }

        Ok(granted)
    }

    async fn load_role_scopes(&self, role_id: Uuid) -> laravel::Result<Vec<String>> {
        let perm_id_col = format!("{}.id", self.tables.permissions);
        let pivot_perm_col = format!("{}.permission_id", self.tables.permission_role);
        let pivot_role_col = format!("{}.role_id", self.tables.permission_role);
        let scope_col = format!("{}.scope_key", self.tables.permissions);

        self.table(&self.tables.permission_role)
            .join(
                self.tables.permissions.clone(),
                col(&perm_id_col).eq(col(&pivot_perm_col)),
            )
            .filter(col(&pivot_role_col).eq(role_id))
            .pluck::<String>(&scope_col)
            .await
    }

    pub async fn allows<S: PermissionSubject>(
        &self,
        subject: Option<&S>,
        req: &PermissionRequirement,
    ) -> laravel::Result<bool> {
        self.allows_all(subject, std::slice::from_ref(req)).await
    }

    pub async fn allows_all<S: PermissionSubject>(
        &self,
        subject: Option<&S>,
        reqs: &[PermissionRequirement],
    ) -> laravel::Result<bool> {
        let Some(subject) = subject else {
            return Ok(false);
        };
        if reqs.is_empty() {
            return Ok(true);
        }
        let granted = self.granted_scopes(subject).await?;
        Ok(reqs.iter().all(|req| granted.contains(&req.scope_key())))
    }

    pub async fn access<S: PermissionSubject>(
        &self,
        subject: Option<&S>,
        context: &str,
        module_path: &[&str],
        op: Operation,
    ) -> laravel::Result<Access> {
        let req = PermissionRequirement::new(context, module_path.iter().copied(), op)?;
        if self.allows(subject, &req).await? {
            Ok(Access::allow())
        } else {
            Ok(Access::deny("This action is unauthorized."))
        }
    }

    pub async fn forget_subject<S: PermissionSubject>(&self, subject: &S) -> laravel::Result<()> {
        if let Some(repo) = self.cache_repo()? {
            repo.forget(&Self::subject_cache_key(subject)).await?;
        }
        Ok(())
    }

    pub async fn forget_roles(&self, role_ids: &[Uuid]) -> laravel::Result<()> {
        if let Some(repo) = self.cache_repo()? {
            for &role_id in role_ids {
                repo.forget(&Self::role_cache_key(role_id)).await?;
            }
        }
        Ok(())
    }

    fn subject_cache_key<S: PermissionSubject>(subject: &S) -> String {
        format!(
            "saola.permission.subject.{}.{}",
            subject.permission_subject_type(),
            subject.permission_subject_id()
        )
    }

    fn role_cache_key(role_id: Uuid) -> String {
        format!("saola.permission.role.{role_id}")
    }
}

fn normalize_role_name(name: &str) -> Result<&str, PermissionError> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 255 {
        return Err(PermissionError::InvalidRoleName);
    }
    Ok(trimmed)
}
