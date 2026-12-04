//! Grantable cells (group -> module -> operations) declared once by modules, as PHP `Access::declare`.
//! One context; the panel `Access` cell (empty module path) gates everything, then the module cell.
use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::{Operation, PermissionManager, PermissionRequirement, PermissionSubject};

/// Matrix columns in fixed order; a module only fills the operations it supports.
pub const COLUMNS: [Operation; 6] = [
    Operation::Read, Operation::Create, Operation::Update, Operation::Delete, Operation::Restore, Operation::Extra,
];

#[derive(Debug, Clone)]
pub struct CellCatalog {
    context: String,
    group_order: Vec<String>,
    declared: BTreeMap<String, BTreeMap<String, Vec<Operation>>>,
}

impl CellCatalog {
    pub fn new(context: &str) -> Self {
        Self { context: context.into(), group_order: Vec::new(), declared: BTreeMap::new() }
    }

    /// Groups listed here come first in the role form; the rest follow alphabetically.
    pub fn group_order(mut self, groups: &[&str]) -> Self {
        self.group_order = groups.iter().map(|g| (*g).to_owned()).collect();
        self
    }

    /// Merge `cells` (module -> operations) into `group`; operations stay unique and in canonical order.
    pub fn declare(&mut self, group: &str, cells: &[(&str, &[Operation])]) -> &mut Self {
        for (module, ops) in cells {
            let cur = self.declared.entry(group.into()).or_default().entry((*module).into()).or_default();
            cur.extend_from_slice(ops);
            cur.sort();
            cur.dedup();
        }
        self
    }

    fn ordered(&self) -> Vec<(&String, &BTreeMap<String, Vec<Operation>>)> {
        let mut out: Vec<_> = self.group_order.iter().filter_map(|g| self.declared.get_key_value(g)).collect();
        out.extend(self.declared.iter().filter(|(g, _)| !self.group_order.contains(g)));
        out
    }

    /// module -> operations, all groups merged.
    pub fn cells(&self) -> BTreeMap<&str, &[Operation]> {
        self.declared.values().flatten().map(|(m, o)| (m.as_str(), o.as_slice())).collect()
    }

    /// Every grantable requirement, including the panel `Access` cell; feed to `PermissionManager::sync_catalog`.
    pub fn requirements(&self) -> Vec<PermissionRequirement> {
        let mut out = vec![self.req(&[], Operation::Access)];
        for (module, ops) in self.cells() {
            out.extend(ops.iter().map(|op| self.req(&[module], *op)));
        }
        out
    }

    fn req(&self, path: &[&str], op: Operation) -> PermissionRequirement {
        PermissionRequirement::new(&self.context, path.iter().copied(), op).expect("declared cell is a valid requirement")
    }

    /// Owner passes; staff need the panel `Access` cell and the module cell (a module not declared is denied).
    pub async fn allows<S: PermissionSubject>(
        &self, mgr: &PermissionManager, subject: &S, owner: bool, module: &str, op: Operation,
    ) -> laravel::Result<bool> {
        if owner { return Ok(true); }
        if !self.cells().get(module).is_some_and(|ops| ops.contains(&op)) { return Ok(false); }
        mgr.allows_all(Some(subject), &[self.req(&[], Operation::Access), self.req(&[module], op)]).await
    }

    /// Spec for a role-form matrix input: fixed columns, group rows, cells `module:op` (plus `access`).
    pub fn matrix(&self) -> Value {
        let columns: Vec<_> = COLUMNS.iter().map(|op| json!({"key": op.as_str(), "label": format!("roles.ops.{}", op.as_str())})).collect();
        let groups: Vec<_> = self.ordered().into_iter().enumerate().map(|(i, (group, modules))| {
            let mut rows = Vec::new();
            if i == 0 { rows.push(json!({"label": "roles.access", "cells": {"read": "access"}})); }
            for (module, ops) in modules {
                let cells: BTreeMap<_, _> = ops.iter().map(|op| (op.as_str(), format!("{module}:{}", op.as_str()))).collect();
                rows.push(json!({"label": format!("roles.modules.{}", module.replace('.', "/")), "cells": cells}));
            }
            json!({"label": format!("roles.groups.{group}"), "rows": rows})
        }).collect();
        json!({"columns": columns, "groups": groups})
    }
}
