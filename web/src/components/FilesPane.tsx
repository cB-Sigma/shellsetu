import { lazy, Suspense } from "react";
import { orStale } from "../lib/staleBuild";
import { useStore } from "../lib/store";
import type { FilesSession } from "../ssh/filesSession";
import { AuthPromptDialog } from "./AuthPromptDialog";
import { ConnectOverlay } from "./ConnectOverlay";
import { HostKeyDialog } from "./HostKeyDialog";
import { SessionBanner } from "./SessionBanner";
import { NotLoaded } from "./StaleBuildNotice";

// The file browser (and its viewer) load with the first Files tab. After a deploy the old build's file may be gone:
// the panel then says so instead of breaking (lib/staleBuild.ts).
const FilesPanel = lazy(orStale(() => import("./files/FilesPanel"), NotLoaded));

/**
 * A Files tab's content: the host's files across the whole pane. Until the first connection is up there is only the
 * connect card; after that the browser stays, under a banner while the connection is away.
 */
export function FilesPane({ session, active }: Readonly<{ session: FilesSession; active: boolean }>) {
	const state = useStore(session.store);
	const showOverlay = state.status === "connecting" || (state.status === "ended" && !state.everConnected);
	const showBanner = state.status === "reconnecting" || (state.status === "ended" && state.everConnected);

	return (
		<div className="pane" id={`pane-${session.id}`} role="tabpanel" aria-labelledby={`tab-${session.id}`} hidden={!active}>
			<div className="files-area">
				{showBanner && <SessionBanner session={session} state={state} />}
				{state.everConnected && (
					<Suspense fallback={<output className="files-loading" aria-label="Loading files" />}>
						<FilesPanel session={session} active={active} />
					</Suspense>
				)}
				{showOverlay && <ConnectOverlay session={session} state={state} />}
			</div>
			{active && state.hostKey && <HostKeyDialog key={state.hostKey.info.fingerprint} session={session} prompt={state.hostKey} />}
			{active && !state.hostKey && state.authPrompt && <AuthPromptDialog session={session} prompt={state.authPrompt} user={state.user} />}
		</div>
	);
}
