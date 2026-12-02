# saola-permission

Scoped role-based access control for **Laravel for Rust** (`laravel-rust`), compatible with the PHP `saola/permission` database schema, `scope_key` SHA-256 hash format, `Operation` vocabulary, and `RouteAccess` prefix compression.

## Features

- **4-table schema parity**: `roles`, `permissions`, `permission_role`, `role_assignments` via `create_permission_tables` (supports `Int`, `Uuid`, `Ulid`, `String` subject keys).
- **Exact `scope_key` hash**: `SHA-256` over canonical `{"context":...,"module_path":[...],"operation":...}` matching PHP `saola/permission`.
- **Atomic role & subject operations**: `register_permission`, `sync_catalog`, `grant_permissions`, `revoke_permissions`, `sync_role_permissions`, `assign_roles`, `remove_roles`, `sync_roles`.
- **Two-level caching**: caches subject role IDs and per-role `scope_key` sets via `laravel::cache` with automatic invalidation.
- **Route matrix & UI visibility**: `RoutePermissionRegistry` (`Operation::Access` module-boundary barrier) and `RouteAccess::split()` prefix compression (`web.*`, `admin.roles.*`).
- **HTTP middleware**: `RequirePermission<U>` returning `401` for guests and `403` when missing required scoped permissions.
