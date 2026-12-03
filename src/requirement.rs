use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::operation::Operation;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PermissionError {
    #[error("Permission context must contain 1 to 64 bytes.")]
    InvalidContext,
    #[error("Module path segments must be non-empty strings.")]
    InvalidModuleSegment,
    #[error("Encoded module path exceeds 512 bytes.")]
    ModulePathTooLong,
    #[error("Invalid permission operation: {0}")]
    InvalidOperation(String),
    #[error("Permission not registered: {0}")]
    PermissionNotFound(String),
    #[error("Role name must contain 1 to 255 bytes.")]
    InvalidRoleName,
    #[error("Role already exists: {0}")]
    RoleAlreadyExists(String),
    #[error("Role not found: {0}")]
    RoleNotFound(String),
    #[error("can_route(): unknown route [{0}].")]
    UnknownRoute(String),
    #[error("Route permission middleware requires a unique, named action: {0}")]
    AmbiguousRoute(String),
}

/// Scoped permission requirement: `(context, module_path, operation)` matching
/// `Saola\Permission\Data\PermissionRequirement`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PermissionRequirement {
    pub context: String,
    pub module_path: Vec<String>,
    pub operation: Operation,
}

impl PermissionRequirement {
    pub fn new<I, S>(
        context: impl Into<String>,
        module_path: I,
        operation: Operation,
    ) -> Result<Self, PermissionError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let context = context.into();
        if context.trim().is_empty() || context.len() > 64 {
            return Err(PermissionError::InvalidContext);
        }

        let mut normalized_path = Vec::new();
        for seg in module_path {
            let s = seg.into();
            if s.trim().is_empty() {
                return Err(PermissionError::InvalidModuleSegment);
            }
            normalized_path.push(s);
        }

        let req = Self {
            context,
            module_path: normalized_path,
            operation,
        };
        if req.encoded_path().len() > 512 {
            return Err(PermissionError::ModulePathTooLong);
        }
        Ok(req)
    }

    pub fn encoded_path(&self) -> String {
        encode_php_json_string_array(&self.module_path)
    }

    pub fn key(&self) -> String {
        format!(
            "{{\"context\":{},\"module_path\":{},\"operation\":{}}}",
            encode_php_json_string(&self.context),
            self.encoded_path(),
            encode_php_json_string(self.operation.as_str()),
        )
    }

    pub fn scope_key(&self) -> String {
        hex::encode(Sha256::digest(self.key().as_bytes()))
    }
}

fn encode_php_json_string(s: &str) -> String {
    let raw = serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_owned());
    raw.replace('/', "\\/")
}

fn encode_php_json_string_array(items: &[String]) -> String {
    let inner: Vec<String> = items.iter().map(|s| encode_php_json_string(s)).collect();
    format!("[{}]", inner.join(","))
}
