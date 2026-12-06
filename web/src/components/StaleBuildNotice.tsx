import { RefreshCw } from "lucide-react";
import { config } from "../config";
import { useStore } from "../lib/store";
import { staleBuildStore } from "../lib/staleBuild";

/**
 * Shown once a part of the page could not be loaded because the server now has a newer build (lib/staleBuild.ts).
 * Reloading is the person's choice: open terminals would end with it, and the browser asks before that happens.
 */
export function StaleBuildNotice() {
	const stale = useStore(staleBuildStore);
	if (!stale) return null;
	return (
		<div className="stale-notice" role="status" aria-live="polite">
			<RefreshCw size={15} aria-hidden="true" />
			<span>{config.appName} was updated — reload to continue.</span>
			<button className="btn small primary" onClick={() => location.reload()}>
				Reload
			</button>
		</div>
	);
}

/** What a part that could not be loaded shows in its place: the notice above says what to do. */
export function NotLoaded() {
	return <output className="files-loading">This part of {config.appName} could not be loaded. Reload the page to continue.</output>;
}

/** The same, for a part that has no place of its own on the screen (a dialog, the palette). */
export function NothingLoaded() {
	return null;
}
