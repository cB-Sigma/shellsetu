import { coreServices, createBackendPlugin, resolvePackagePath } from '@backstage/backend-plugin-api';
import { catalogServiceRef } from '@backstage/plugin-catalog-node';
import { CatalogDirectory } from './directory';
import { systemResolver } from './hosts';
import { accessPermissions } from './permissions';
import { createRouter, RELAY_PATH } from './router';
import { readSettings } from './settings';
import { MIGRATIONS_TABLE, SessionStore } from './store';

/**
 * ShellSetu's access service (API 1.6.0), answered from the Backstage catalog. The relay calls it at
 * /api/shellsetu-access/api/v1/web-ssh/... with its static token (ACCESS_API_TOKEN).
 *
 * @public
 */
export const shellsetuAccessPlugin = createBackendPlugin({
  pluginId: 'shellsetu-access',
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
        const settings = readSettings(config);
        for (const problem of settings.problems) {
          logger.error(`ShellSetu access service refuses every relay request (503): ${problem}`);
        }
        for (const warning of settings.warnings) logger.warn(warning);
        const db = await database.getClient();
        if (!database.migrations?.skip) {
          await db.migrate.latest({
            directory: resolvePackagePath('backstage-plugin-shellsetu-access-backend', 'migrations'),
            tableName: MIGRATIONS_TABLE,
          });
        }
        permissionsRegistry.addPermissions(accessPermissions);
        httpRouter.use(
          await createRouter({
            catalog: new CatalogDirectory(catalog, auth, settings),
            store: new SessionStore(db),
            settings,
            resolve: systemResolver,
            httpAuth,
            permissions,
            permissionsEnabled: config.getOptionalBoolean('permission.enabled') === true,
            logger,
          }),
        );
        // The relay is not a Backstage user or service: it proves itself with the static token instead.
        httpRouter.addAuthPolicy({ path: RELAY_PATH, allow: 'unauthenticated' });
      },
    });
  },
});
