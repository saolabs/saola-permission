use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::manager::PermissionManager;
use crate::models::PermissionSubject;
use crate::registry::{RoutePermissionEntry, RoutePermissionRegistry};
use crate::requirement::PermissionError;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AllowedRoutes {
    pub allowed: Vec<String>,
}

/// Evaluates UI route visibility (`can_route` / `App.shared('permission')`) using the exact
/// same rules and prefix-compression algorithm as `Saola\Permission\Services\RouteAccess`.
#[derive(Debug, Clone)]
pub struct RouteAccess {
    registry: RoutePermissionRegistry,
    manager: PermissionManager,
}

impl RouteAccess {
    pub fn new(registry: RoutePermissionRegistry, manager: PermissionManager) -> Self {
        Self { registry, manager }
    }

    pub async fn can<S: PermissionSubject>(
        &self,
        route_name: &str,
        subject: Option<&S>,
        known_plain_route: bool,
        debug: bool,
    ) -> laravel::Result<bool> {
        let matrix = self.registry.matrix(None);
        let rows: Vec<&RoutePermissionEntry> = matrix
            .iter()
            .filter(|row| row.route_name.as_deref() == Some(route_name))
            .collect();

        if rows.is_empty() {
            if known_plain_route {
                return Ok(true);
            }
            if debug {
                return Err(PermissionError::UnknownRoute(route_name.to_owned()).into());
            }
            return Ok(false);
        }

        for row in rows {
            if !self.allows_row(subject, row).await? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub async fn split<S: PermissionSubject>(
        &self,
        subject: Option<&S>,
    ) -> laravel::Result<AllowedRoutes> {
        let mut verdict: BTreeMap<String, bool> = BTreeMap::new();
        for row in self.registry.matrix(None) {
            let Some(name) = row.route_name.as_ref().filter(|s| !s.is_empty()) else {
                continue;
            };
            let ok = self.allows_row(subject, &row).await?;
            verdict
                .entry(name.clone())
                .and_modify(|prev| *prev = *prev && ok)
                .or_insert(ok);
        }

        let mut mixed = BTreeSet::new();
        for (name, ok) in &verdict {
            if !*ok {
                let mut prefix = name.as_str();
                while let Some(dot) = prefix.rfind('.') {
                    prefix = &prefix[..dot];
                    mixed.insert(prefix.to_owned());
                }
            }
        }

        let mut allowed = Vec::new();
        let mut seen = BTreeSet::new();
        for (name, ok) in &verdict {
            if !*ok {
                continue;
            }
            let mut pattern = name.clone();
            for (idx, ch) in name.char_indices() {
                if ch == '.' {
                    let prefix = &name[..idx];
                    if !mixed.contains(prefix) {
                        pattern = format!("{prefix}.*");
                        break;
                    }
                }
            }
            if seen.insert(pattern.clone()) {
                allowed.push(pattern);
            }
        }

        Ok(AllowedRoutes { allowed })
    }

    async fn allows_row<S: PermissionSubject>(
        &self,
        subject: Option<&S>,
        row: &RoutePermissionEntry,
    ) -> laravel::Result<bool> {
        if row.required_permissions.is_empty() {
            return Ok(true);
        }
        self.manager
            .allows_all(subject, &row.required_permissions)
            .await
    }
}
