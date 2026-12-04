use std::fmt;

use laravel::str::Uuid;
use laravel::db::FromRow;
use laravel::time::Timestamp;
use serde::Serialize;

use crate::operation::Operation;
use crate::requirement::{PermissionError, PermissionRequirement};

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct Role {
    pub id: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

#[derive(Debug, Clone, FromRow, Serialize)]
pub struct PermissionRecord {
    pub id: Uuid,
    pub scope_key: String,
    pub context: String,
    pub module_path: String,
    pub operation: String,
    pub description: Option<String>,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

impl PermissionRecord {
    pub fn module_path_vec(&self) -> Result<Vec<String>, PermissionError> {
        serde_json::from_str::<Vec<String>>(&self.module_path)
            .map_err(|_| PermissionError::InvalidModuleSegment)
    }

    pub fn requirement(&self) -> Result<PermissionRequirement, PermissionError> {
        let op: Operation = self.operation.parse()?;
        let path = self.module_path_vec()?;
        PermissionRequirement::new(&self.context, path, op)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SubjectId {
    Int(i64),
    Text(String),
}

impl fmt::Display for SubjectId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Int(n) => write!(f, "{n}"),
            Self::Text(s) => f.write_str(s),
        }
    }
}

/// Implemented by any model or identity that can be assigned roles in `role_assignments`.
pub trait PermissionSubject: Send + Sync {
    fn permission_subject_id(&self) -> SubjectId;

    fn permission_subject_type(&self) -> &'static str;
}

#[derive(Debug, Clone, Copy)]
pub enum RoleRef<'a> {
    Id(Uuid),
    Name(&'a str),
}

impl<'a> From<Uuid> for RoleRef<'a> {
    fn from(id: Uuid) -> Self {
        Self::Id(id)
    }
}

impl<'a> From<&'a str> for RoleRef<'a> {
    fn from(name: &'a str) -> Self {
        Self::Name(name)
    }
}

impl<'a> From<&'a Role> for RoleRef<'a> {
    fn from(role: &'a Role) -> Self {
        Self::Id(role.id)
    }
}
