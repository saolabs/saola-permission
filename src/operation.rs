use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::requirement::PermissionError;

/// Shared operation vocabulary matching `Saola\Core\Routing\Permission`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    Access,
    Read,
    Create,
    Update,
    Delete,
    Restore,
    ForceDelete,
    Extra,
}

impl Operation {
    pub const ALL: [Self; 8] = [
        Self::Access,
        Self::Read,
        Self::Create,
        Self::Update,
        Self::Delete,
        Self::Restore,
        Self::ForceDelete,
        Self::Extra,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Access => "access",
            Self::Read => "read",
            Self::Create => "create",
            Self::Update => "update",
            Self::Delete => "delete",
            Self::Restore => "restore",
            Self::ForceDelete => "force_delete",
            Self::Extra => "extra",
        }
    }
}

impl fmt::Display for Operation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Operation {
    type Err = PermissionError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "access" => Ok(Self::Access),
            "read" => Ok(Self::Read),
            "create" => Ok(Self::Create),
            "update" => Ok(Self::Update),
            "delete" => Ok(Self::Delete),
            "restore" => Ok(Self::Restore),
            "force_delete" => Ok(Self::ForceDelete),
            "extra" => Ok(Self::Extra),
            other => Err(PermissionError::InvalidOperation(other.to_owned())),
        }
    }
}
