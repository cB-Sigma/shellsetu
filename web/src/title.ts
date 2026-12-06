/**
 * The browser tab's title: the active host, with a marker in front when a session in the background wants attention,
 * so it can be seen from another browser tab.
 */
import type { SessionStatus } from "./ssh/session";
import { sessionLabels, sessionsStore, statusTick } from "./ssh/sessions";

export interface TitleInput {
	appName: string;
	/** The active tab's label, or null with no tabs open. */
	active: string | null;
	/** A session lost its connection and is trying to get it back. */
	lost: boolean;
	/** A background tab has output that has not been looked at. */
	unread: boolean;
}

/** "dev — ShellSetu", "● dev — ShellSetu" (new output elsewhere), "⚠ dev — ShellSetu" (a connection was lost). */
export function pageTitle({ appName, active, lost, unread }: TitleInput): string {
	const prefix = active ? `${active} — ` : "";
	return `${marker(lost, unread)}${prefix}${appName}`;
}

function marker(lost: boolean, unread: boolean): string {
	if (lost) return "⚠ ";
	return unread ? "● " : "";
}

export function followTitle(appName: string): void {
	const update = () => {
		const { sessions, activeId } = sessionsStore.get();
		const states: { status: SessionStatus; unread: boolean }[] = sessions.map(session => session.state);
		const title = pageTitle({
			appName,
			active: activeId ? (sessionLabels(sessions).get(activeId) ?? null) : null,
			lost: states.some(state => state.status === "reconnecting"),
			unread: states.some(state => state.unread),
		});
		if (document.title !== title) document.title = title;
	};
	update();
	sessionsStore.subscribe(update);
	statusTick.subscribe(update);
}
