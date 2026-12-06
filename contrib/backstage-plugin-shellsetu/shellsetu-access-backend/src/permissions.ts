import { createPermission } from '@backstage/plugin-permission-common';

/**
 * Reading everyone's sessions recorded by the access service. Without it a signed-in user sees only their own
 * sessions. Without the permission framework (permission.enabled not true) nobody has it: there is no policy that
 * could name an administrator, so the default is the restrictive one.
 *
 * @public
 */
export const accessSessionsReadPermission = createPermission({
  name: 'shellsetu.access.sessions.read',
  attributes: { action: 'read' },
});

/** @public */
export const accessPermissions = [accessSessionsReadPermission];
