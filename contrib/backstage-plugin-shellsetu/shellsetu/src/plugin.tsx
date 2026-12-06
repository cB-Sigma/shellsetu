import { createFrontendPlugin, PageBlueprint } from '@backstage/frontend-plugin-api';
import { EntityContentBlueprint } from '@backstage/plugin-catalog-react/alpha';
// Named here so that the declarations generated for the extensions below can refer to it by package name.
import type {} from '@backstage/filter-predicates';
import { rootRouteRef } from './routes';

/** A terminal prompt, as the page's icon. */
const icon = (
  <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
    <rect x="3" y="4" width="18" height="16" rx="2" />
    <path d="M7 9l3 3-3 3M12 15h5" />
  </svg>
);

export const sessionsPage = PageBlueprint.make({
  params: {
    path: '/shellsetu',
    title: 'ShellSetu sessions',
    icon,
    routeRef: rootRouteRef,
    loader: () => import('./components/SessionsPage').then(m => <m.SessionsPage />),
  },
});

/** The "SSH access" tab of a server (a Resource of type ssh-server), from the ShellSetu access service. */
export const serverAccessTab = EntityContentBlueprint.make({
  name: 'ssh-access',
  params: {
    path: '/ssh-access',
    title: 'SSH access',
    filter: entity => entity.kind.toLowerCase() === 'resource' && (entity.spec as { type?: unknown } | undefined)?.type === 'ssh-server',
    loader: () => import('./components/AccessTabs').then(m => <m.ServerAccessContent />),
  },
});

/** The "SSH sessions" tab of a User. */
export const userSessionsTab = EntityContentBlueprint.make({
  name: 'ssh-sessions',
  params: {
    path: '/ssh-sessions',
    title: 'SSH sessions',
    filter: entity => entity.kind.toLowerCase() === 'user',
    loader: () => import('./components/AccessTabs').then(m => <m.UserSessionsContent />),
  },
});

/**
 * ShellSetu sessions: who opened which server through the ShellSetu relay, when, for how long, and with which
 * certificate, from the relay's signed webhook events.
 *
 * @public
 */
export const shellsetuPlugin = createFrontendPlugin({
  pluginId: 'shellsetu',
  info: { packageJson: () => import('../package.json') },
  extensions: [sessionsPage, serverAccessTab, userSessionsTab],
  routes: { root: rootRouteRef },
});
