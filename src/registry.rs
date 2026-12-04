use std::collections::{BTreeMap, BTreeSet};

use crate::operation::Operation;
use crate::requirement::{PermissionError, PermissionRequirement};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutePermissionEntry {
    pub context: String,
    pub module_path: Vec<String>,
    pub route_name: Option<String>,
    pub methods: Vec<String>,
    pub declared_permissions: Vec<Operation>,
    pub inherited_permissions: Vec<PermissionRequirement>,
    pub required_permissions: Vec<PermissionRequirement>,
}

#[derive(Debug, Clone)]
enum ScopeChild {
    Module {
        slug: String,
        permissions: Vec<Operation>,
        children: Vec<ScopeChild>,
    },
    Group {
        permissions: Vec<Operation>,
        children: Vec<ScopeChild>,
    },
    Route {
        name: Option<String>,
        methods: Vec<String>,
        permissions: Vec<Operation>,
    },
}

/// Builder for declaring permission trees inside a context or module.
#[derive(Debug, Clone)]
pub struct ScopeBuilder {
    children: Vec<ScopeChild>,
}

impl ScopeBuilder {
    fn new() -> Self {
        Self {
            children: Vec::new(),
        }
    }

    pub fn module(
        &mut self,
        slug: impl Into<String>,
        permissions: &[Operation],
        configure: impl FnOnce(&mut ScopeBuilder),
    ) -> &mut Self {
        let mut inner = ScopeBuilder::new();
        configure(&mut inner);
        self.children.push(ScopeChild::Module {
            slug: slug.into(),
            permissions: permissions.to_vec(),
            children: inner.children,
        });
        self
    }

    pub fn group(
        &mut self,
        permissions: &[Operation],
        configure: impl FnOnce(&mut ScopeBuilder),
    ) -> &mut Self {
        let mut inner = ScopeBuilder::new();
        configure(&mut inner);
        self.children.push(ScopeChild::Group {
            permissions: permissions.to_vec(),
            children: inner.children,
        });
        self
    }

    pub fn route(
        &mut self,
        name: impl Into<String>,
        methods: &[&str],
        permissions: &[Operation],
    ) -> &mut Self {
        self.children.push(ScopeChild::Route {
            name: Some(name.into()),
            methods: methods.iter().map(|m| (*m).to_owned()).collect(),
            permissions: permissions.to_vec(),
        });
        self
    }

    pub fn unnamed_route(&mut self, methods: &[&str], permissions: &[Operation]) -> &mut Self {
        self.children.push(ScopeChild::Route {
            name: None,
            methods: methods.iter().map(|m| (*m).to_owned()).collect(),
            permissions: permissions.to_vec(),
        });
        self
    }
}

#[derive(Debug, Clone)]
struct ContextDecl {
    slug: String,
    permissions: Vec<Operation>,
    children: Vec<ScopeChild>,
}

/// One level of the scope a route is declared in, outermost first (context-wide groups, modules).
/// Router integrations (`saola-kit`) keep a stack of these while routes are being registered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopeFrame {
    Module { slug: String, permissions: Vec<Operation> },
    Group { permissions: Vec<Operation> },
}

/// Resolves `(module_path, inherited, required)` for a route declared under `frames`, with the same
/// rules as [`RoutePermissionRegistry::matrix`]: grants never reach descendant modules, only
/// `Access` crosses a module boundary.
pub fn resolve_scope(
    context: &str,
    frames: &[ScopeFrame],
    declared: &[Operation],
) -> (Vec<String>, Vec<PermissionRequirement>, Vec<PermissionRequirement>) {
    let mut modules: Vec<String> = Vec::new();
    let mut inherited: Vec<PermissionRequirement> = Vec::new();
    for frame in frames {
        match frame {
            ScopeFrame::Module { slug, permissions } => {
                modules.push(slug.clone());
                let barrier: Vec<_> = inherited
                    .iter()
                    .filter(|r| r.operation == Operation::Access)
                    .cloned()
                    .collect();
                inherited = build_required(context, &modules, &barrier, permissions);
            }
            ScopeFrame::Group { permissions } => {
                inherited = build_required(context, &modules, &inherited, permissions);
            }
        }
    }
    let required = build_required(context, &modules, &inherited, declared);
    (modules, inherited, required)
}

/// Declarative route permission matrix matching `Saola\Permission\Services\PermissionRegistry`.
#[derive(Debug, Clone, Default)]
pub struct RoutePermissionRegistry {
    contexts: Vec<ContextDecl>,
    declared: Vec<RoutePermissionEntry>,
}

impl RoutePermissionRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_context(
        &mut self,
        slug: impl Into<String>,
        permissions: &[Operation],
        configure: impl FnOnce(&mut ScopeBuilder),
    ) -> &mut Self {
        let mut inner = ScopeBuilder::new();
        configure(&mut inner);
        self.contexts.push(ContextDecl {
            slug: slug.into(),
            permissions: permissions.to_vec(),
            children: inner.children,
        });
        self
    }

    /// Records a route declared under `frames` as it is registered (the router-integrated path),
    /// instead of describing the whole tree up front with [`Self::register_context`].
    /// Routes with no requirement at all are not recorded.
    pub fn declare_route(
        &mut self,
        context: &str,
        frames: &[ScopeFrame],
        route_name: Option<&str>,
        methods: &[&str],
        permissions: &[Operation],
    ) {
        let (module_path, inherited, required) = resolve_scope(context, frames, permissions);
        if required.is_empty() {
            return;
        }
        let methods: Vec<String> = methods.iter().map(|m| (*m).to_owned()).collect();
        self.declared.push(RoutePermissionEntry {
            context: context.to_owned(),
            module_path,
            route_name: route_name.map(str::to_owned),
            methods: normalize_methods(&methods),
            declared_permissions: permissions.to_vec(),
            inherited_permissions: inherited,
            required_permissions: required,
        });
    }

    pub fn matrix(&self, context_filter: Option<&str>) -> Vec<RoutePermissionEntry> {
        let mut rows = Vec::new();
        for ctx in &self.contexts {
            if context_filter.is_some_and(|filter| filter != ctx.slug) {
                continue;
            }
            let declared = ctx.permissions.clone();
            let required = build_required(&ctx.slug, &[], &[], &declared);
            for child in &ctx.children {
                walk_child(child, &ctx.slug, &[], &required, &mut rows);
            }
        }
        rows.extend(
            self.declared
                .iter()
                .filter(|row| context_filter.is_none_or(|filter| filter == row.context))
                .cloned(),
        );
        rows
    }

    pub fn catalog(&self, context_filter: Option<&str>) -> Vec<PermissionRequirement> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for row in self.matrix(context_filter) {
            for req in row.required_permissions {
                let key = req.scope_key();
                if seen.insert(key) {
                    out.push(req);
                }
            }
        }
        out
    }

    pub fn for_route(
        &self,
        route_name: &str,
        method: &str,
    ) -> Result<RoutePermissionEntry, PermissionError> {
        let upper = method.to_ascii_uppercase();
        let mut by_name: BTreeMap<String, Vec<RoutePermissionEntry>> = BTreeMap::new();
        for row in self.matrix(None) {
            if let Some(name) = &row.route_name
                && !name.is_empty()
            {
                by_name.entry(name.clone()).or_default().push(row);
            }
        }

        let matches: Vec<RoutePermissionEntry> = by_name
            .remove(route_name)
            .unwrap_or_default()
            .into_iter()
            .filter(|row| row.methods.iter().any(|m| m == &upper))
            .collect();

        if matches.len() == 1 {
            Ok(matches.into_iter().next().expect("length checked"))
        } else {
            Err(PermissionError::AmbiguousRoute(route_name.to_owned()))
        }
    }
}

fn walk_child(
    node: &ScopeChild,
    context: &str,
    modules: &[String],
    inherited: &[PermissionRequirement],
    rows: &mut Vec<RoutePermissionEntry>,
) {
    match node {
        ScopeChild::Module {
            slug,
            permissions,
            children,
        } => {
            let mut next_modules = modules.to_vec();
            next_modules.push(slug.clone());
            // Grant scope never expands to descendants; only ACCESS barriers cross module boundaries.
            let barrier: Vec<PermissionRequirement> = inherited
                .iter()
                .filter(|r| r.operation == Operation::Access)
                .cloned()
                .collect();
            let required = build_required(context, &next_modules, &barrier, permissions);
            for child in children {
                walk_child(child, context, &next_modules, &required, rows);
            }
        }
        ScopeChild::Group {
            permissions,
            children,
        } => {
            let required = build_required(context, modules, inherited, permissions);
            for child in children {
                walk_child(child, context, modules, &required, rows);
            }
        }
        ScopeChild::Route {
            name,
            methods,
            permissions,
        } => {
            let required = build_required(context, modules, inherited, permissions);
            let normalized_methods = normalize_methods(methods);
            rows.push(RoutePermissionEntry {
                context: context.to_owned(),
                module_path: modules.to_vec(),
                route_name: name.clone(),
                methods: normalized_methods,
                declared_permissions: permissions.clone(),
                inherited_permissions: inherited.to_vec(),
                required_permissions: required,
            });
        }
    }
}

fn build_required(
    context: &str,
    module_path: &[String],
    inherited: &[PermissionRequirement],
    declared: &[Operation],
) -> Vec<PermissionRequirement> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for req in inherited {
        if seen.insert(req.key()) {
            out.push(req.clone());
        }
    }
    for &op in declared {
        if let Ok(req) = PermissionRequirement::new(context, module_path.iter().cloned(), op)
            && seen.insert(req.key())
        {
            out.push(req);
        }
    }
    out
}

fn normalize_methods(methods: &[String]) -> Vec<String> {
    let mut set = Vec::new();
    let mut upper: Vec<String> = methods.iter().map(|m| m.to_ascii_uppercase()).collect();
    if upper.iter().any(|m| m == "ANY") {
        upper = vec![
            "GET".to_owned(),
            "HEAD".to_owned(),
            "POST".to_owned(),
            "PUT".to_owned(),
            "PATCH".to_owned(),
            "DELETE".to_owned(),
            "OPTIONS".to_owned(),
        ];
    } else if upper.iter().any(|m| m == "GET") && !upper.iter().any(|m| m == "HEAD") {
        upper.push("HEAD".to_owned());
    }
    for m in upper {
        if !set.contains(&m) {
            set.push(m);
        }
    }
    set
}
