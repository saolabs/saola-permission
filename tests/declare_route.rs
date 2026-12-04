use saola_permission::{Operation, RoutePermissionRegistry, ScopeFrame};

/// Khai báo theo từng route (kiểu router) phải cho đúng ma trận như khai báo cả cây một lượt.
#[test]
fn declare_route_matches_tree_matrix() {
    let mut tree = RoutePermissionRegistry::new();
    tree.register_context("admin", &[Operation::Access], |ctx| {
        ctx.module("posts", &[], |m| {
            m.route("admin.posts.index", &["GET"], &[Operation::Read]);
            m.group(&[Operation::Update], |g| {
                g.route("admin.posts.update", &["PUT"], &[Operation::Delete]);
            });
        });
    });

    let mut flat = RoutePermissionRegistry::new();
    let root = ScopeFrame::Group { permissions: vec![Operation::Access] };
    let posts = ScopeFrame::Module { slug: "posts".into(), permissions: vec![] };
    flat.declare_route("admin", &[root.clone(), posts.clone()], Some("admin.posts.index"), &["GET"], &[Operation::Read]);
    let group = ScopeFrame::Group { permissions: vec![Operation::Update] };
    flat.declare_route("admin", &[root, posts, group], Some("admin.posts.update"), &["PUT"], &[Operation::Delete]);

    assert_eq!(tree.matrix(None), flat.matrix(None));
}

#[test]
fn access_crosses_module_boundary_but_grants_do_not() {
    let frames = [
        ScopeFrame::Group { permissions: vec![Operation::Access] },
        ScopeFrame::Module { slug: "a".into(), permissions: vec![Operation::Read] },
        ScopeFrame::Module { slug: "b".into(), permissions: vec![] },
    ];
    let (path, _, required) = saola_permission::resolve_scope("admin", &frames, &[Operation::Update]);
    assert_eq!(path, ["a", "b"]);
    let ops: Vec<_> = required.iter().map(|r| (r.module_path.join("."), r.operation)).collect();
    // Access của context đi xuyên module; Read của "a" không xuống "a.b".
    assert_eq!(ops, [(String::new(), Operation::Access), ("a.b".into(), Operation::Update)]);
}
