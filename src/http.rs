use laravel::str::Uuid;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use laravel::auth::Authenticatable;
use laravel::http::middleware::LimitBody;
use laravel::http::{IntoResponse, Json, Query, Request, Response, StatusCode};
use laravel::routing::{Params, Router};
use laravel::time::Timestamp;
use laravel::validation::InvalidInput;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::json;

/// Maximum JSON request payload size accepted by permission management endpoints (64 KiB).
pub const MAX_BODY_BYTES: usize = 65_536;

use crate::manager::PermissionManager;
use crate::middleware::RequirePermission;
use crate::models::{PermissionRecord, PermissionSubject, Role, RoleRef};
use crate::operation::Operation;
use crate::registry::RoutePermissionRegistry;
use crate::requirement::{PermissionError, PermissionRequirement};

type SubjectFinderFn<S> = Arc<
    dyn Fn(String) -> Pin<Box<dyn Future<Output = laravel::Result<Option<S>>> + Send>> + Send + Sync,
>;

/// Container-registered callback for resolving a [`PermissionSubject`] from its URL `{subject_id}`.
pub struct SubjectResolver<S: PermissionSubject + 'static> {
    finder: SubjectFinderFn<S>,
}

impl<S: PermissionSubject + 'static> Clone for SubjectResolver<S> {
    fn clone(&self) -> Self {
        Self {
            finder: Arc::clone(&self.finder),
        }
    }
}

impl<S: PermissionSubject + 'static> std::fmt::Debug for SubjectResolver<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SubjectResolver").finish_non_exhaustive()
    }
}

impl<S: PermissionSubject + 'static> SubjectResolver<S> {
    pub fn new<F, Fut>(finder: F) -> Self
    where
        F: Fn(String) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = laravel::Result<Option<S>>> + Send + 'static,
    {
        Self {
            finder: Arc::new(move |raw_id| Box::pin(finder(raw_id))),
        }
    }

    pub async fn find(&self, raw_id: String) -> laravel::Result<Option<S>> {
        (self.finder)(raw_id).await
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PermissionDto {
    pub id: Uuid,
    pub scope_key: String,
    pub context: String,
    pub module_path: Vec<String>,
    pub operation: String,
    pub description: Option<String>,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

impl TryFrom<PermissionRecord> for PermissionDto {
    type Error = PermissionError;

    fn try_from(record: PermissionRecord) -> Result<Self, Self::Error> {
        let module_path = record.module_path_vec()?;
        Ok(Self {
            id: record.id,
            scope_key: record.scope_key,
            context: record.context,
            module_path,
            operation: record.operation,
            description: record.description,
            created_at: record.created_at,
            updated_at: record.updated_at,
        })
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct RoleSummaryDto {
    pub id: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub permission_ids: Vec<Uuid>,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RoleDetailDto {
    pub id: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub permission_ids: Vec<Uuid>,
    pub permissions: Vec<PermissionDto>,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SubjectRolesDto {
    pub subject_id: String,
    pub subject_type: String,
    pub roles: Vec<Role>,
    pub granted_scopes: Vec<String>,
}

#[laravel::query]
pub struct ListPermissionsQuery {
    pub context: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterPermissionBody {
    pub context: String,
    #[serde(default)]
    pub module_path: Vec<String>,
    pub operation: Operation,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SyncCatalogBody {
    pub context: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateRoleBody {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub permission_ids: Option<Vec<Uuid>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateRoleBody {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncByIdsBody {
    pub permission_ids: Vec<Uuid>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncByScopeBody {
    pub context: String,
    #[serde(default)]
    pub module_path: Vec<String>,
    pub operations: Vec<Operation>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum SyncRolePermissionsBody {
    ByIds(SyncByIdsBody),
    ByScope(SyncByScopeBody),
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum RoleRefInput {
    Id(Uuid),
    Name(String),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncSubjectRolesBody {
    pub roles: Vec<RoleRefInput>,
}

/// Lists registered permissions, optionally filtered by `context`.
pub async fn list_permissions(Query(query): Query<ListPermissionsQuery>) -> laravel::Result<Response> {
    let mgr = resolve_manager().await?;
    let records = mgr.list_permissions(query.context.as_deref()).await?;
    let dtos: Vec<PermissionDto> = records
        .into_iter()
        .map(PermissionDto::try_from)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(private_json(StatusCode::OK, json!({ "data": dtos })))
}

/// Registers a single permission requirement (`201 Created` when new, `200 OK` if already present).
pub async fn register_permission(request: Request) -> laravel::Result<Response> {
    let body: RegisterPermissionBody = parse_json_body(&request)?;
    let req = PermissionRequirement::new(body.context, body.module_path, body.operation)
        .map_err(|err| map_permission_error("permission", err))?;

    let mgr = resolve_manager().await?;
    let (record, created) = mgr
        .register_permission(&req, body.description.as_deref())
        .await
        .map_err(|err| map_laravel_error("permission", err))?;

    let dto = PermissionDto::try_from(record)?;
    let status = if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };

    Ok(private_json(status, json!({ "data": dto, "created": created })))
}

/// Syncs the declared [`RoutePermissionRegistry`] catalog into the `permissions` table.
pub async fn sync_catalog(request: Request) -> laravel::Result<Response> {
    let body: SyncCatalogBody = parse_optional_json_body(&request)?;
    let registry = laravel::resolve::<RoutePermissionRegistry>().await?;
    let mgr = resolve_manager().await?;

    let context_filter = body
        .context
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let catalog = registry.catalog(context_filter);
    let total = catalog.len();
    let created = mgr.sync_catalog(&catalog).await?;

    Ok(private_json(
        StatusCode::OK,
        json!({ "data": { "created": created, "total": total } }),
    ))
}

/// Deletes a registered permission and invalidates affected role caches.
pub async fn delete_permission(Params(id): Params<Uuid>) -> laravel::Result<Response> {
    let mgr = resolve_manager().await?;
    if mgr.find_permission(id).await?.is_none() {
        return Err(laravel::abort(404));
    }
    mgr.delete_permission(id).await?;
    Ok(private_json(StatusCode::OK, json!({ "data": true })))
}

/// Lists all roles with their granted permission IDs.
pub async fn list_roles() -> laravel::Result<Response> {
    let mgr = resolve_manager().await?;
    let roles = mgr.list_roles().await?;
    let role_ids: Vec<Uuid> = roles.iter().map(|role| role.id).collect();
    let mut perms_by_role = mgr.roles_permission_ids(&role_ids).await?;

    let mut out = Vec::with_capacity(roles.len());
    for role in roles {
        let permission_ids = perms_by_role.remove(&role.id).unwrap_or_default();
        out.push(RoleSummaryDto {
            id: role.id,
            name: role.name,
            description: role.description,
            permission_ids,
            created_at: role.created_at,
            updated_at: role.updated_at,
        });
    }
    Ok(private_json(StatusCode::OK, json!({ "data": out })))
}

/// Creates a role, optionally attaching `permission_ids` atomically in a transaction.
pub async fn create_role(request: Request) -> laravel::Result<Response> {
    let body: CreateRoleBody = parse_json_body(&request)?;
    let mgr = resolve_manager().await?;

    let role = match body.permission_ids.as_deref() {
        Some(permission_ids) => {
            mgr.create_role_with_permissions(
                &body.name,
                body.description.as_deref(),
                permission_ids,
            )
            .await
        }
        None => mgr.create_role(&body.name, body.description.as_deref()).await,
    }
    .map_err(|err| map_laravel_error("name", err))?;

    let detail = load_role_detail(&mgr, role).await?;
    Ok(private_json(StatusCode::CREATED, json!({ "data": detail })))
}

/// Shows one role with its expanded permission DTOs.
pub async fn show_role(Params(id): Params<Uuid>) -> laravel::Result<Response> {
    let mgr = resolve_manager().await?;
    let role = mgr.find_role(id).await?.ok_or_else(|| laravel::abort(404))?;
    let detail = load_role_detail(&mgr, role).await?;
    Ok(private_json(StatusCode::OK, json!({ "data": detail })))
}

/// Updates a role's name and description.
pub async fn update_role(Params(id): Params<Uuid>, request: Request) -> laravel::Result<Response> {
    let body: UpdateRoleBody = parse_json_body(&request)?;
    let mgr = resolve_manager().await?;
    let role = mgr
        .update_role(id, &body.name, body.description.as_deref())
        .await
        .map_err(|err| map_laravel_error("name", err))?;
    let detail = load_role_detail(&mgr, role).await?;
    Ok(private_json(StatusCode::OK, json!({ "data": detail })))
}

/// Deletes a role and invalidates its permission cache.
pub async fn delete_role(Params(id): Params<Uuid>) -> laravel::Result<Response> {
    let mgr = resolve_manager().await?;
    if mgr.find_role(id).await?.is_none() {
        return Err(laravel::abort(404));
    }
    mgr.delete_role(id).await?;
    Ok(private_json(StatusCode::OK, json!({ "data": true })))
}

/// Replaces permissions on a role either by full `permission_ids` list or by one `(context, module_path, operations)` scope.
pub async fn sync_role_permissions(
    Params(id): Params<Uuid>,
    request: Request,
) -> laravel::Result<Response> {
    let body: SyncRolePermissionsBody = parse_json_body(&request)?;
    let mgr = resolve_manager().await?;
    let role = mgr.find_role(id).await?.ok_or_else(|| laravel::abort(404))?;

    match body {
        SyncRolePermissionsBody::ByIds(payload) => {
            mgr.sync_role_permission_ids(role.id, &payload.permission_ids)
                .await
                .map_err(|err| map_laravel_error("permission_ids", err))?;
        }
        SyncRolePermissionsBody::ByScope(payload) => {
            let module_refs: Vec<&str> = payload.module_path.iter().map(String::as_str).collect();
            mgr.sync_role_permissions(role.id, &payload.context, &module_refs, &payload.operations)
                .await
                .map_err(|err| map_laravel_error("operations", err))?;
        }
    }

    let detail = load_role_detail(&mgr, role).await?;
    Ok(private_json(StatusCode::OK, json!({ "data": detail })))
}

/// Lists the roles and effective granted scope keys for a subject resolved via [`SubjectResolver<S>`].
pub async fn subject_roles<S: PermissionSubject + 'static>(
    Params(subject_id): Params<String>,
) -> laravel::Result<Response> {
    let resolver = laravel::resolve::<SubjectResolver<S>>().await?;
    let subject = resolver
        .find(subject_id)
        .await?
        .ok_or_else(|| laravel::abort(404))?;

    let mgr = resolve_manager().await?;
    let dto = load_subject_roles(&mgr, &subject).await?;
    Ok(private_json(StatusCode::OK, json!({ "data": dto })))
}

/// Replaces all role assignments on a subject and immediately invalidates its role cache.
pub async fn sync_subject_roles<S: PermissionSubject + 'static>(
    Params(subject_id): Params<String>,
    request: Request,
) -> laravel::Result<Response> {
    let body: SyncSubjectRolesBody = parse_json_body(&request)?;
    let resolver = laravel::resolve::<SubjectResolver<S>>().await?;
    let subject = resolver
        .find(subject_id)
        .await?
        .ok_or_else(|| laravel::abort(404))?;

    let mgr = resolve_manager().await?;
    let role_refs: Vec<RoleRef<'_>> = body
        .roles
        .iter()
        .map(|item| match item {
            RoleRefInput::Id(id) => RoleRef::Id(*id),
            RoleRefInput::Name(name) => RoleRef::Name(name.as_str()),
        })
        .collect();

    mgr.sync_roles(&subject, &role_refs)
        .await
        .map_err(|err| map_laravel_error("roles", err))?;

    let dto = load_subject_roles(&mgr, &subject).await?;
    Ok(private_json(StatusCode::OK, json!({ "data": dto })))
}

/// Mounts `/permissions*` and `/roles*` management routes onto `router`, protected by `RequirePermission::<U>`.
pub fn mount_routes<U: Authenticatable + PermissionSubject>(router: &mut Router, context: &str) {
    let perm_read = RequirePermission::<U>::of(context, &["permissions"], &[Operation::Read])
        .expect("valid permission read requirement");
    let perm_create = RequirePermission::<U>::of(context, &["permissions"], &[Operation::Create])
        .expect("valid permission create requirement");
    let perm_delete = RequirePermission::<U>::of(context, &["permissions"], &[Operation::Delete])
        .expect("valid permission delete requirement");

    router
        .get("/permissions", list_permissions)
        .middleware(perm_read);
    router
        .post("/permissions/sync", sync_catalog)
        .middleware(LimitBody::bytes(MAX_BODY_BYTES))
        .middleware(perm_create.clone());
    router
        .post("/permissions", register_permission)
        .middleware(LimitBody::bytes(MAX_BODY_BYTES))
        .middleware(perm_create);
    router
        .delete("/permissions/{id}", delete_permission)
        .middleware(perm_delete);

    let role_read = RequirePermission::<U>::of(context, &["roles"], &[Operation::Read])
        .expect("valid role read requirement");
    let role_create = RequirePermission::<U>::of(context, &["roles"], &[Operation::Create])
        .expect("valid role create requirement");
    let role_update = RequirePermission::<U>::of(context, &["roles"], &[Operation::Update])
        .expect("valid role update requirement");
    let role_delete = RequirePermission::<U>::of(context, &["roles"], &[Operation::Delete])
        .expect("valid role delete requirement");

    router.get("/roles", list_roles).middleware(role_read.clone());
    router
        .post("/roles", create_role)
        .middleware(LimitBody::bytes(MAX_BODY_BYTES))
        .middleware(role_create);
    router.get("/roles/{id}", show_role).middleware(role_read);
    router
        .put("/roles/{id}", update_role)
        .middleware(LimitBody::bytes(MAX_BODY_BYTES))
        .middleware(role_update.clone());
    router
        .put("/roles/{id}/permissions", sync_role_permissions)
        .middleware(LimitBody::bytes(MAX_BODY_BYTES))
        .middleware(role_update);
    router.delete("/roles/{id}", delete_role).middleware(role_delete);
}

/// Mounts `GET|PUT /subjects/{subject_id}/roles` onto `router`, protected by `roles` Read/Update permissions.
pub fn mount_subject_routes<
    U: Authenticatable + PermissionSubject,
    S: PermissionSubject + 'static,
>(
    router: &mut Router,
    context: &str,
) {
    let role_read = RequirePermission::<U>::of(context, &["roles"], &[Operation::Read])
        .expect("valid role read requirement");
    let role_update = RequirePermission::<U>::of(context, &["roles"], &[Operation::Update])
        .expect("valid role update requirement");

    router
        .get("/subjects/{subject_id}/roles", subject_roles::<S>)
        .middleware(role_read);
    router
        .put("/subjects/{subject_id}/roles", sync_subject_roles::<S>)
        .middleware(LimitBody::bytes(MAX_BODY_BYTES))
        .middleware(role_update);
}

async fn resolve_manager() -> laravel::Result<PermissionManager> {
    Ok((*laravel::resolve::<PermissionManager>().await?).clone())
}

async fn load_role_detail(
    mgr: &PermissionManager,
    role: Role,
) -> laravel::Result<RoleDetailDto> {
    let records = mgr.role_permissions(role.id).await?;
    let mut permission_ids = Vec::with_capacity(records.len());
    let mut permissions = Vec::with_capacity(records.len());
    for record in records {
        permission_ids.push(record.id);
        permissions.push(PermissionDto::try_from(record)?);
    }
    Ok(RoleDetailDto {
        id: role.id,
        name: role.name,
        description: role.description,
        permission_ids,
        permissions,
        created_at: role.created_at,
        updated_at: role.updated_at,
    })
}

async fn load_subject_roles<S: PermissionSubject>(
    mgr: &PermissionManager,
    subject: &S,
) -> laravel::Result<SubjectRolesDto> {
    let roles = mgr.subject_roles(subject).await?;
    let granted_scopes: Vec<String> = mgr.granted_scopes(subject).await?.into_iter().collect();
    Ok(SubjectRolesDto {
        subject_id: subject.permission_subject_id().to_string(),
        subject_type: subject.permission_subject_type().to_owned(),
        roles,
        granted_scopes,
    })
}

fn parse_json_body<T: DeserializeOwned>(request: &Request) -> laravel::Result<T> {
    let bytes = request
        .content()
        .ok_or_else(|| InvalidInput::new().with("body", "JSON request body is required."))?;
    if bytes.len() > MAX_BODY_BYTES {
        return Err(laravel::abort_with(
            StatusCode::PAYLOAD_TOO_LARGE,
            "Permission payload exceeds 64 KiB.",
        ));
    }
    serde_json::from_slice(bytes)
        .map_err(|err| InvalidInput::new().with("body", format!("Invalid request payload: {err}")).into())
}

fn parse_optional_json_body<T: DeserializeOwned + Default>(request: &Request) -> laravel::Result<T> {
    let Some(bytes) = request.content() else {
        return Ok(T::default());
    };
    if bytes.len() > MAX_BODY_BYTES {
        return Err(laravel::abort_with(
            StatusCode::PAYLOAD_TOO_LARGE,
            "Permission payload exceeds 64 KiB.",
        ));
    }
    if bytes.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(T::default());
    }
    serde_json::from_slice(bytes)
        .map_err(|err| InvalidInput::new().with("body", format!("Invalid request payload: {err}")).into())
}

fn private_json<T: Serialize>(status: StatusCode, payload: T) -> Response {
    Json(payload)
        .with_status(status)
        .with_header("cache-control", "private, no-store")
}

fn map_permission_error(field: &str, err: PermissionError) -> laravel::Error {
    match err {
        PermissionError::RoleNotFound(_) => laravel::abort(404),
        PermissionError::InvalidContext
        | PermissionError::InvalidModuleSegment
        | PermissionError::ModulePathTooLong
        | PermissionError::InvalidOperation(_)
        | PermissionError::PermissionNotFound(_)
        | PermissionError::InvalidRoleName
        | PermissionError::RoleAlreadyExists(_) => InvalidInput::new().with(field, err.to_string()).into(),
        PermissionError::UnknownRoute(_) | PermissionError::AmbiguousRoute(_) => {
            laravel::Error::msg(err.to_string())
        }
    }
}

fn map_laravel_error(field: &str, err: laravel::Error) -> laravel::Error {
    if let Some(perm_err) = err.downcast_ref::<PermissionError>() {
        return match perm_err {
            PermissionError::RoleNotFound(_) if field != "roles" => laravel::abort(404),
            PermissionError::RoleNotFound(_) => InvalidInput::new().with(field, perm_err.to_string()).into(),
            PermissionError::InvalidContext
            | PermissionError::InvalidModuleSegment
            | PermissionError::ModulePathTooLong
            | PermissionError::InvalidOperation(_)
            | PermissionError::PermissionNotFound(_)
            | PermissionError::InvalidRoleName
            | PermissionError::RoleAlreadyExists(_) => {
                InvalidInput::new().with(field, perm_err.to_string()).into()
            }
            PermissionError::UnknownRoute(_) | PermissionError::AmbiguousRoute(_) => err,
        };
    }
    err
}
