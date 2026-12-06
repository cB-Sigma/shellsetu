import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { accessSessionsReadPermission, sessionsReadPermission } from './permissions';

/**
 * The frontend names the permissions the two backends define. Until they share a -common package, this pins the names
 * (and the action) to be identical in all three packages.
 */
describe('permission names', () => {
  const source = (pkg: string) => readFileSync(resolve(__dirname, `../../${pkg}/src/permissions.ts`), 'utf8');
  const named = (text: string) => [...text.matchAll(/name: '([a-z.]+)',\s*attributes: \{ action: 'read' \}/g)].map(match => match[1]);

  it('match the sessions backend', () => {
    expect(named(source('shellsetu-backend'))).toEqual([sessionsReadPermission.name]);
  });
  it('match the access backend', () => {
    expect(named(source('shellsetu-access-backend'))).toEqual([accessSessionsReadPermission.name]);
  });
  it('are the documented ones', () => {
    expect([sessionsReadPermission.name, accessSessionsReadPermission.name]).toEqual(['shellsetu.sessions.read', 'shellsetu.access.sessions.read']);
  });
});
