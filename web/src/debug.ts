/**
 * A window into the running app for the end-to-end suite (scripts/e2e) and for debugging in the console: the open
 * sessions with their terminals and flow-control counters, and the transfers; never the identity. A Session can type
 * into its shell, so the hook is installed only when the page's URL has `?debug` AND the build is a development
 * build or the page was opened on localhost, 127.0.0.1 or [::1] (see debugAllowed). On a deployed host the query
 * parameter does nothing.
 */
import { debugAllowed } from "./lib/debugGate";
import { transfersStore } from "./sftp/transfers";
import { activeSession, sessionsStore } from "./ssh/sessions";

declare global {
	var shellSetuDebug: ReturnType<typeof create> | undefined;
}

function create() {
	return {
		sessions: () => sessionsStore.get().sessions,
		active: activeSession,
		transfers: () => transfersStore.get(),
	};
}

export function installDebugHook(): void {
	if (debugAllowed(location.search, location.hostname, import.meta.env.DEV)) globalThis.shellSetuDebug = create();
}
