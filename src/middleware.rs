use std::marker::PhantomData;

use laravel::auth::Authenticatable;
use laravel::http::{Middleware, Next, Request, Response};

use crate::manager::PermissionManager;
use crate::models::PermissionSubject;
use crate::operation::Operation;
use crate::requirement::{PermissionError, PermissionRequirement};

/// HTTP route middleware requiring the authenticated user to hold all listed scoped permissions.
pub struct RequirePermission<U: Authenticatable + PermissionSubject> {
    requirements: Vec<PermissionRequirement>,
    _user: PhantomData<fn() -> U>,
}

impl<U: Authenticatable + PermissionSubject> Clone for RequirePermission<U> {
    fn clone(&self) -> Self {
        Self {
            requirements: self.requirements.clone(),
            _user: PhantomData,
        }
    }
}

impl<U: Authenticatable + PermissionSubject> std::fmt::Debug for RequirePermission<U> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequirePermission")
            .field("requirements", &self.requirements)
            .finish()
    }
}

impl<U: Authenticatable + PermissionSubject> RequirePermission<U> {
    pub fn new(requirements: Vec<PermissionRequirement>) -> Self {
        Self {
            requirements,
            _user: PhantomData,
        }
    }

    pub fn of(
        context: &str,
        module_path: &[&str],
        ops: &[Operation],
    ) -> Result<Self, PermissionError> {
        let mut requirements = Vec::with_capacity(ops.len());
        for &op in ops {
            requirements.push(PermissionRequirement::new(
                context,
                module_path.iter().copied(),
                op,
            )?);
        }
        Ok(Self::new(requirements))
    }
}

impl<U: Authenticatable + PermissionSubject> Middleware for RequirePermission<U> {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let Some(user) = request.user::<U>().await? else {
            return Err(laravel::abort_with(401, "Unauthenticated."));
        };

        let manager = laravel::resolve::<PermissionManager>()
            .await
            .map(|arc| (*arc).clone())
            .unwrap_or_default();

        if !manager
            .allows_all(Some(&user), &self.requirements)
            .await?
        {
            return Err(laravel::abort_with(403, "This action is unauthorized."));
        }

        Ok(next.run(request).await)
    }
}
