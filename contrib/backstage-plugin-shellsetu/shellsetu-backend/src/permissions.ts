import { createPermission } from '@backstage/plugin-permission-common';

/**
 * Reading everyone's ShellSetu sessions and certificates. Without it a signed-in user sees only their own (matched
 * on the e-mail address of their catalog User). Without the permission framework (permission.enabled not true)
 * nobody has it: the default is the restrictive one.
 *
 * @public
 */
export const sessionsReadPermission = createPermission({
  name: 'shellsetu.sessions.read',
  attributes: { action: 'read' },
});

/** @public */
export const shellsetuPermissions = [sessionsReadPermission];
