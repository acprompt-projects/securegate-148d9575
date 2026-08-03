const assert = require('assert');
const { rbacMiddleware, resolvePermissions, hasPermission, checkPolicy, HIERARCHY } = require('./rbac');

function mockRes() {
  const r = { statusCode: 0, body: null };
  r.status = c => { r.statusCode = c; return r; };
  r.json = d => { r.body = d; return r; };
  return r;
}

(function testResolvePermissions() {
  assert.deepStrictEqual(resolvePermissions('viewer'), ['read:status', 'read:incidents', 'read:metrics']);
  const editorPerms = resolvePermissions('editor');
  assert.ok(editorPerms.includes('read:status'), 'editor inherits viewer perms');
  assert.ok(editorPerms.includes('write:incidents'), 'editor has own perms');
  const superPerms = resolvePermissions('super_admin');
  assert.ok(superPerms.includes('manage:roles'), 'super_admin has own perms');
  assert.ok(superPerms.includes('read:status'), 'super_admin inherits viewer');
  assert.deepStrictEqual(resolvePermissions('unknown'), []);
  console.log('PASS: resolvePermissions');
})();

(function testHasPermission() {
  assert.strictEqual(hasPermission(['read:status', 'write:incidents'], ['read:status']), true);
  assert.strictEqual(hasPermission(['read:status'], ['read:status', 'write:incidents']), false);
  console.log('PASS: hasPermission');
})();

(function testCheckPolicy() {
  assert.strictEqual(checkPolicy(ctx => ctx.role === 'admin', { role: 'admin' }), true);
  assert.strictEqual(checkPolicy(ctx => ctx.role === 'admin', { role: 'viewer' }), false);
  assert.strictEqual(checkPolicy(null, {}), true);
  console.log('PASS: checkPolicy');
})();

(function testMiddlewareNoUser() {
  const mw = rbacMiddleware({ requiredPermissions: ['read:status'] });
  const req = {};
  const res = mockRes();
  let called = false;
  mw(req, res, () => { called = true; });
  assert.strictEqual(res.statusCode, 401);
  assert.strictEqual(called, false);
  console.log('PASS: middleware no user → 401');
})();

(function testMiddlewareRoleCheck() {
  const mw = rbacMiddleware({ requiredRole: 'admin' });
  const req = { user: { role: 'editor', id: '1' } };
  const res = mockRes();
  mw(req, res, () => {});
  assert.strictEqual(res.statusCode, 403);
  console.log('PASS: middleware role check → 403');
})();

(function testMiddlewarePermCheck() {
  const mw = rbacMiddleware({ requiredPermissions: ['write:users'] });
  const req = { user: { role: 'editor' } };
  const res = mockRes();
  mw(req, res, () => {});
  assert.strictEqual(res.statusCode, 403);
  assert.deepStrictEqual(res.body.required, ['write:users']);
  console.log('PASS: middleware perm check → 403');
})();

(function testMiddlewareSuccess() {
  const mw = rbacMiddleware({ requiredPermissions: ['read:status', 'write:incidents'] });
  const req = { user: { role: 'editor' } };
  const res = mockRes();
  let called = false;
  mw(req, res, () => { called = true; });
  assert.strictEqual(called, true);
  assert.strictEqual(req.rbac.role, 'editor');
  assert.ok(req.rbac.permissions.includes('write:incidents'));
  console.log('PASS: middleware success → next()');
})();

(function testMiddlewarePolicy() {
  const mw = rbacMiddleware({ policy: ctx => ctx.user.id === 'owner' });
  const req = { user: { role: 'admin', id: 'guest' } };
  const res = mockRes();
  mw(req, res, () => {});
  assert.strictEqual(res.statusCode, 403);
  const req2 = { user: { role: 'admin', id: 'owner' } };
  const res2 = mockRes();
  let called = false;
  mw(req2, res2, () => { called = true; });
  assert.strictEqual(called, true);
  console.log('PASS: middleware policy check');
})();

(function testMiddlewareCustomPerms() {
  const mw = rbacMiddleware({ requiredPermissions: ['custom:action'] });
  const req = { user: { role: 'viewer', permissions: ['custom:action', 'read:status'] } };
  const res = mockRes();
  let called = false;
  mw(req, res, () => { called = true; });
  assert.strictEqual(called, true);
  console.log('PASS: middleware custom permissions on user');
})();

console.log('\nAll RBAC tests passed.');