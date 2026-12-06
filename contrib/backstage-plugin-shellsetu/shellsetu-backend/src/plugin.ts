import { BackstageCredentials, BackstageUserPrincipal, coreServices, createBackendPlugin, resolvePackagePath } from '@backstage/backend-plugin-api';
import { catalogServiceRef } from '@backstage/plugin-catalog-node';
import { shellsetuPermissions } from './permissions';
import { createRouter, MIN_SECRET_LENGTH } from './router';
import { readAllUsers } from './settings';
import { EventStore, MIGRATIONS_TABLE } from './store';

/**
 * Receives ShellSetu's signed session events (POST /api/shellsetu/events) and serves them to the frontend.
 *
 * @public
 */
export const shellsetuPlugin = createBackendPlugin({
  pluginId: 'shellsetu',
  register(env) {
    env.registerInit({
      deps: {
        auth: coreServices.auth,
        catalog: catalogServiceRef,
        config: coreServices.rootConfig,
        database: coreServices.database,
        httpAuth: coreServices.httpAuth,
        httpRouter: coreServices.httpRouter,
        logger: coreServices.logger,
        permissions: coreServices.permissions,
        permissionsRegistry: coreServices.permissionsRegistry,
      },
      async init({ auth, catalog, config, database, httpAuth, httpRouter, logger, permissions, permissionsRegistry }) {
        const secret = config.getOptionalString('shellsetu.webhookSecret')?.trim();
        if (!secret || secret.length < MIN_SECRET_LENGTH) {
          logger.error(`shellsetu.webhookSecret is not set or is shorter than ${MIN_SECRET_LENGTH} characters: every event is answered 503`);
        }
        const db = await database.getClient();
        if (!database.migrations?.skip) {
          await db.migrate.latest({ directory: resolvePackagePath('backstage-plugin-shellsetu-backend', 'migrations'), tableName: MIGRATIONS_TABLE });
        }
        permissionsRegistry.addPermissions(shellsetuPermissions);
        const emailOf = async (credentials: BackstageCredentials<BackstageUserPrincipal>) => {
          const user = await catalog.getEntityByRef(credentials.principal.userEntityRef, { credentials: await auth.getOwnServiceCredentials() });
          const email = (user?.spec as { profile?: { email?: unknown } } | undefined)?.profile?.email;
          return typeof email === 'string' && email.length > 0 ? email : undefined;
        };
        httpRouter.use(
          await createRouter({
            store: new EventStore(db),
            secret: secret && secret.length >= MIN_SECRET_LENGTH ? secret : undefined,
            httpAuth,
            permissions,
            permissionsEnabled: config.getOptionalBoolean('permission.enabled') === true,
            readAllUsers: readAllUsers(config, logger),
            emailOf,
            logger,
          }),
        );
        // The relay is not a Backstage user: it proves itself with the signature instead.
        httpRouter.addAuthPolicy({ path: '/events', allow: 'unauthenticated' });
      },
    });
  },
});
