import { createPermission } from '@backstage/plugin-permission-common';

/**
 * The permissions the two backends check, by name (the backends define the same ones): reading everyone's sessions
 * rather than only one's own.
 */
export const sessionsReadPermission = createPermission({ name: 'shellsetu.sessions.read', attributes: { action: 'read' } });
export const accessSessionsReadPermission = createPermission({ name: 'shellsetu.access.sessions.read', attributes: { action: 'read' } });
