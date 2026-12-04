# Changelog

## 0.1.2
- Fix: on Postgres, a uuid-keyed subject (`SubjectKeyType::Uuid`) with a text `SubjectId` is now bound as a uuid (was `operator does not exist: uuid = text`) in assign/sync/filter queries.

## 0.1.1
- Added `ScopeFrame`, `resolve_scope` and `RoutePermissionRegistry::declare_route` (per-route declaration, same matrix as tree registration).
- Added `CellCatalog` (grantable cells, matrix spec, Access + module cell check, owner bypass).
- `laravel-rust` requirement widened to `>=0.1, <0.3`.
