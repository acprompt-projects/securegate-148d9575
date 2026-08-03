const HIERARCHY = ['viewer', 'editor', 'admin', 'super_admin'];

const ROLE_PERMISSIONS = {
  viewer:    ['read:status', 'read:incidents', 'read:metrics'],
  editor:    ['write:incidents', 'write:metrics'],
  admin:     ['write:users', 'delete:incidents', 'manage:apikeys', 'read:audit'],
  super_admin: ['delete:users', 'manage:roles', 'write:config', 'manage:services'],
};

function resolvePermissions(role) {
  const idx = HIERARCHY.indexOf(role);
  if (idx === -1) return [];
  const perms = new Set();
  for (let i = 0; i <= idx; i++) {
    (ROLE_PERMISSIONS[HIERARCHY[i]] || []).forEach(p => perms.add(p));
  }
  return [...perms];
}

function hasPermission(userPerms, required) {
  return required.every(p => userPerms.includes(p));
}

function checkPolicy(policy, context) {
  if (typeof policy === 'function') return policy(context);
  return true;
}

function rbacMiddleware(options = {}) {
  const { requiredPermissions = [], requiredRole, policy, resourceKey } = options;

  return (req, res, next) => {
    const user = req.user || null;
    if (!user) {
      return res.status(401).json({ error: 'Unauthorized: no user on request' });
    }
    const role = user.role || 'viewer';
    const userPerms = user.permissions
      ? [...user.permissions]
      : resolvePermissions(role);

    if (requiredRole) {
      const userIdx = HIERARCHY.indexOf(role);
      const reqIdx = HIERARCHY.indexOf(requiredRole);
      if (userIdx === -1 || userIdx < reqIdx) {
        return res.status(403).json({
          error: 'Forbidden: insufficient role',
          required: requiredRole,
          actual: role,
        });
      }
    }

    if (requiredPermissions.length > 0 && !hasPermission(userPerms, requiredPermissions)) {
      return res.status(403).json({
        error: 'Forbidden: missing permissions',
        required: requiredPermissions,
        actual: userPerms,
      });
    }

    if (policy) {
      const context = { user, role, permissions: userPerms, resource: resourceKey ? req[resourceKey] : req.params };
      if (!checkPolicy(policy, context)) {
        return res.status(403).json({ error: 'Forbidden: policy denied' });
      }
    }

    req.rbac = { role, permissions: userPerms };
    next();
  };
}

module.exports = { rbacMiddleware, resolvePermissions, hasPermission, checkPolicy, HIERARCHY, ROLE_PERMISSIONS };