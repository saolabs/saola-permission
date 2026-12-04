use laravel::config::Section;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SubjectKeyType {
    Int,
    #[default]
    Uuid,
    Ulid,
    String,
}

impl SubjectKeyType {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "int" | "integer" => Self::Int,
            "ulid" => Self::Ulid,
            "string" => Self::String,
            _ => Self::Uuid,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionTables {
    pub roles: String,
    pub permissions: String,
    pub permission_role: String,
    pub role_assignments: String,
}

impl Default for PermissionTables {
    fn default() -> Self {
        Self {
            roles: "roles".to_owned(),
            permissions: "permissions".to_owned(),
            permission_role: "permission_role".to_owned(),
            role_assignments: "role_assignments".to_owned(),
        }
    }
}

#[derive(Debug, Clone, Section)]
pub struct PermissionConfig {
    #[env("SAOLA_PERMISSION_CONNECTION", default = "")]
    pub connection: String,
    #[env("SAOLA_PERMISSION_CACHE_STORE", default = "")]
    pub cache_store: String,
    #[env("SAOLA_PERMISSION_CACHE_TTL", default = 300)]
    pub cache_ttl: u64,
    #[env("SAOLA_PERMISSION_ROLES_TABLE", default = "roles")]
    pub roles_table: String,
    #[env("SAOLA_PERMISSION_PERMISSIONS_TABLE", default = "permissions")]
    pub permissions_table: String,
    #[env("SAOLA_PERMISSION_ROLE_TABLE", default = "permission_role")]
    pub permission_role_table: String,
    #[env("SAOLA_PERMISSION_ASSIGNMENTS_TABLE", default = "role_assignments")]
    pub role_assignments_table: String,
    #[env("SAOLA_PERMISSION_SUBJECT_KEY_TYPE", default = "int")]
    pub subject_key_type: String,
}

impl PermissionConfig {
    pub fn tables(&self) -> PermissionTables {
        PermissionTables {
            roles: self.roles_table.clone(),
            permissions: self.permissions_table.clone(),
            permission_role: self.permission_role_table.clone(),
            role_assignments: self.role_assignments_table.clone(),
        }
    }

    pub fn parsed_subject_key_type(&self) -> SubjectKeyType {
        SubjectKeyType::parse(&self.subject_key_type)
    }
}
