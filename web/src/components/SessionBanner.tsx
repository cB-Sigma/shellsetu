import { CircleAlert, FileKey2, LoaderCircle, LogIn, LogOut, WifiOff } from "lucide-react";
import { useSyncExternalStore } from "react";
import { useNow } from "../lib/hooks";
import { describeError, needsIdentity, needsSignIn } from "../ssh/errors";
import { secondsUntil } from "../ssh/reconnect";
import type { SessionState } from "../ssh/base";
import type { AnySession } from "../ssh/sessions";
import { fixIdentity, requestClose, requestSignIn } from "../ui";

function subscribeOnline(listener: () => void): () => void {
	window.addEventListener("online", listener);
	window.addEventListener("offline", listener);
	return () => {
		window.removeEventListener("online", listener);
		window.removeEventListener("offline", listener);
	};
}

/**
 * The slim strip over a tab that has contents but no live connection: counting down to the next reconnect attempt,
 * or saying why the session ended.
 */
export function SessionBanner({ session, state }: Readonly<{ session: AnySession; state: SessionState }>) {
	if (state.status === "reconnecting") return <Reconnecting session={session} state={state} />;
	return <Ended session={session} state={state} />;
}

function Reconnecting({ session, state }: Readonly<{ session: AnySession; state: SessionState }>) {
	const now = useNow();
	const online = useSyncExternalStore(subscribeOnline, () => navigator.onLine);
	const attempt = state.reconnect?.attempt ?? 1;
	const at = state.reconnect?.at ?? null;
	const waiting = at !== null;
	return (
		<div className="banner" data-tone="warning" role="status" aria-live="polite">
			<ReconnectIcon waiting={waiting} online={online} />
			<span className="banner-text">
				<strong>{state.reconnect?.background ? "Connection lost while this tab was in the background" : "Connection lost"}</strong>
				<span className="banner-sep">—</span>
				{waiting ? (
					<span>
						{online ? "reconnecting" : "you're offline, retrying"} in <span className="tabular">{Math.max(1, secondsUntil(at, now))}s</span>
					</span>
				) : (
					<span>reconnecting…</span>
				)}
				<span className="banner-aside">(attempt {attempt})</span>
			</span>
			<span className="banner-actions">
				<button className="btn small" disabled={!waiting} onClick={() => session.reconnectNow()}>
					Reconnect now
				</button>
				<button className="btn small ghost" onClick={() => session.disconnect()}>
					Stop
				</button>
			</span>
		</div>
	);
}

function ReconnectIcon({ waiting, online }: Readonly<{ waiting: boolean; online: boolean }>) {
	if (!waiting) return <LoaderCircle size={14} className="spin" />;
	return online ? <CircleAlert size={14} /> : <WifiOff size={14} />;
}

function Ended({ session, state }: Readonly<{ session: AnySession; state: SessionState }>) {
	const error = state.error ?? { code: "closed" as const, message: "" };
	const text = describeError(error);
	const quiet = error.code === "closed" || error.code === "exited";
	const wantsIdentity = needsIdentity(error);
	// A quiet end is a status, which <output> is; an error is an alert.
	const Banner = quiet ? "output" : "div";
	return (
		<Banner className="banner" data-tone={quiet ? "neutral" : "error"} role={quiet ? undefined : "alert"}>
			{quiet ? <LogOut size={14} /> : <CircleAlert size={14} />}
			<span className="banner-text">
				<strong>{text.title}</strong>
				<span className="banner-sep">—</span>
				<span className="truncate">{text.detail}</span>
			</span>
			<span className="banner-actions">
				{wantsIdentity && (
					<button className="btn small" onClick={() => fixIdentity(error.local === "no_identity" ? "missing" : "expired", state.login)}>
						<FileKey2 size={12} /> {state.login === "certificate" ? "Get a new certificate" : "Import identity"}
					</button>
				)}
				{needsSignIn(error) && (
					<button className="btn small" onClick={() => void requestSignIn()}>
						<LogIn size={12} /> Sign in
					</button>
				)}
				<button className="btn small primary" onClick={() => session.connect()}>
					Connect again
				</button>
				<button className="btn small ghost" onClick={() => void requestClose(session)}>
					Close tab
				</button>
			</span>
		</Banner>
	);
}
