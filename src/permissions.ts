export type Role = 'user' | 'support' | 'license_manager' | 'admin' | 'owner';

export type Perm =
  | 'stats.read'
  | 'users.read' | 'users.grant' | 'users.suspend'
  | 'licenses.read' | 'licenses.create' | 'licenses.ban' | 'licenses.revoke' | 'licenses.delete'
  | 'audit.read'
  | 'promos.manage'
  | 'roles.manage';

const ADMIN_PERMS: Perm[] = [
  'stats.read', 'users.read', 'users.grant', 'users.suspend',
  'licenses.read', 'licenses.create', 'licenses.ban', 'licenses.revoke', 'licenses.delete', 'audit.read', 'promos.manage',
];

const MATRIX: Record<Role, Perm[]> = {
  user: [],
  support: ['users.read', 'licenses.read'],
  license_manager: ['licenses.read', 'licenses.create', 'licenses.ban', 'licenses.revoke', 'licenses.delete', 'stats.read', 'promos.manage'],
  admin: ADMIN_PERMS,
  owner: [...ADMIN_PERMS, 'roles.manage'],
};

export function can(role: Role, perm: Perm): boolean {
  return MATRIX[role]?.includes(perm) ?? false;
}

export function isStaff(role: Role): boolean {
  return role !== 'user';
}
