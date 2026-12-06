import { Config } from '@backstage/config';
import { LoggerService } from '@backstage/backend-plugin-api';
import { parseEntityRef, stringifyEntityRef } from '@backstage/catalog-model';

/**
 * shellsetu.readAll.users, as canonical lower-case user references ("ada" is user:default/ada). An entry that is not
 * a user reference is logged and left out. readAll.groups is not supported (see the README) and is logged if set.
 */
export function readAllUsers(config: Config, logger: Pick<LoggerService, 'warn'>): string[] {
  if (config.getOptional('shellsetu.readAll.groups') !== undefined) {
    logger.warn(
      'shellsetu.readAll.groups is not supported and is ignored: list users in shellsetu.readAll.users (a group would rely on the sign-in token, which includes groups a user claims for itself)',
    );
  }
  const users: string[] = [];
  for (const entry of config.getOptionalStringArray('shellsetu.readAll.users') ?? []) {
    try {
      const ref = parseEntityRef(entry.trim(), { defaultKind: 'user', defaultNamespace: 'default' });
      if (ref.kind.toLocaleLowerCase('en-US') !== 'user') throw new Error('not a user');
      users.push(stringifyEntityRef(ref).toLocaleLowerCase('en-US'));
    } catch {
      logger.warn(`shellsetu.readAll.users has "${entry}", which is not a user entity reference: ignored`);
    }
  }
  return users;
}
