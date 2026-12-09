import { Check, CircleAlert, FileKey2, History, LoaderCircle, LogIn, LogOut } from "lucide-react";
import { useId, useState } from "react";
import { isValidUser } from "../lib/prefs";
import { useStore } from "../lib/store";
import type { SSHStep } from "../ssh/api";
import { authStore } from "../auth/signIn";
import { describeError, keychainFailed, loginRefused, needsIdentity, needsSignIn, technicalDetail } from "../ssh/errors";
import type { SessionState, TabKind } from "../ssh/base";
import { identityStore, ownKeyStore } from "../ssh/identity";
import { keyFor, loginFrom, type LoginMethod } from "../ssh/login";
import { closeSession, restoredSessions, sessionsStore, shownName, type AnySession } from "../ssh/sessions";
import { fixIdentity, reconnectRestored, requestSignIn, retryWith } from "../ui";
import { LoginChoice } from "./LoginChoice";
import { isPersonal, shownAddress } from "../lib/address";
import { listedPort, portField } from "../lib/ports";
import { DefaultPort, PortInput } from "./PortInput";

interface StepLine {
	step: Exclude<SSHStep, "ready">;
	label: string;
}

const COMMON_STEPS: StepLine[] = [
	{ step: "relay", label: "Reaching relay" },
	{ step: "handshake", label: "Opening SSH" },
	{ step: "hostkey", label: "Verifying host" },
	{ step: "auth", label: "Signing in" },
];

/** The steps of a connection: the same for every tab until the last, which is what the tab is for. */
const STEPS: Record<TabKind, StepLine[]> = {
	terminal: [...COMMON_STEPS, { step: "shell", label: "Starting shell" }],
	files: [...COMMON_STEPS, { step: "sftp", label: "Opening files" }],
};

/** Shown inside a tab's pane while a connection is being made, and when a first connection fails. */
export function ConnectOverlay({ session, state }: Readonly<{ session: AnySession; state: SessionState }>) {
	const failed = state.status === "ended";
	return (
		<div className="overlay" data-over-content={state.everConnected || undefined}>
			<div className="connect-card" role={failed ? "alert" : "status"} aria-live="polite">
				<ConnectCard session={session} state={state} />
			</div>
		</div>
	);
}

function ConnectCard({ session, state }: Readonly<{ session: AnySession; state: SessionState }>) {
	if (state.status !== "ended") return <Progress session={session} state={state} />;
	if (state.error?.local === "restored") return <Restored session={session} state={state} />;
	return <Failure session={session} state={state} />;
}

type StepStatus = "pending" | "done" | "current";

/** Where a step stands when the step at index `current` is the one in progress (-1: none yet). */
function stepStatus(index: number, current: number): StepStatus {
	if (current < 0 || index > current) return "pending";
	return index < current ? "done" : "current";
}

function StepMark({ status }: Readonly<{ status: StepStatus }>) {
	if (status === "done") return <Check size={12} strokeWidth={3} />;
	if (status === "current") return <LoaderCircle size={14} className="spin" />;
	return null;
}

function Progress({ session, state }: Readonly<{ session: AnySession; state: SessionState }>) {
	const steps = STEPS[session.kind];
	const current = steps.findIndex(s => s.step === state.step);
	return (
		<>
			<header className="connect-head">
				<h2>{session.kind === "files" ? `Opening files on ${shownName(session)}` : `Connecting to ${shownName(session)}`}</h2>
				<p className="mono">
					{state.user}@{shownAddress(session.shownTarget())}
				</p>
			</header>
			<ol className="steps">
				{steps.map((item, index) => {
					const status = stepStatus(index, current);
					return (
						<li key={item.step} data-status={status} aria-current={status === "current" ? "step" : undefined}>
							<span className="step-mark">
								<StepMark status={status} />
							</span>
							<span>{item.label}</span>
							{status === "current" && item.step === "hostkey" && state.hostKey && <span className="step-note">waiting for your answer</span>}
							{status === "current" && item.step === "auth" && state.authPrompt && <span className="step-note">waiting for your answer</span>}
						</li>
					);
				})}
			</ol>
			<footer className="connect-foot">
				<button className="btn ghost small" onClick={() => session.disconnect()}>
					Cancel
				</button>
			</footer>
		</>
	);
}

function Failure({ session, state }: Readonly<{ session: AnySession; state: SessionState }>) {
	const error = state.error ?? { code: "error" as const, message: "" };
	const text = describeError(error);
	const detail = technicalDetail(error);
	const userId = useId();
	const [user, setUser] = useState(state.user);
	const valid = isValidUser(user);
	const wantsIdentity = needsIdentity(error);
	const quiet = error.code === "closed" || error.code === "exited";
	// The server (or the page) said no to what this tab logs in with: another way to log in is offered right here.
	// The same when the identity of the keychain it was to log in with could not be had: the other logins are offered.
	const choose = wantsIdentity || loginRefused(error) || keychainFailed(error);
	const [login, setLogin] = useState<LoginMethod>(state.login);
	// A listed server can be tried on another port right here (lib/ports.ts); empty is the port it is listed on.
	const portId = useId();
	const listed = !isPersonal(session.target);
	const [port, setPort] = useState(String(state.port ?? ""));
	const portOk = !listed || portField(port) !== undefined;

	const retry = (event: React.FormEvent) => {
		event.preventDefault();
		if (!valid || !portOk) return;
		if (listed) session.setPort(portField(port) ?? null);
		if (choose) return retryWith(session, user, login);
		session.setUser(user);
		session.connect();
	};

	return (
		<form onSubmit={retry} className="connect-failure">
			<header className="connect-head">
				<span className="connect-icon" data-tone={quiet ? "neutral" : "error"}>
					{quiet ? <LogOut size={16} /> : <CircleAlert size={16} />}
				</span>
				<h2>{text.title}</h2>
				<p>{text.detail}</p>
				{detail && <code className="connect-detail">{detail}</code>}
			</header>
			<div className="connect-user">
				<label htmlFor={userId}>User</label>
				<input id={userId} className="input mono" value={user} spellCheck={false} autoComplete="off" autoCapitalize="off" aria-invalid={!valid || undefined} onChange={event => setUser(event.target.value.trim())} />
				<span className="mono at">@{session.target.name}</span>
				{listed && (
					<>
						<label htmlFor={portId}>Port</label>
						<PortInput id={portId} value={port} listed={listedPort(session.target)} onChange={setPort} />
						<DefaultPort value={port} listed={listedPort(session.target)} onReset={() => setPort("")} />
					</>
				)}
			</div>
			{choose && <LoginChoice value={login} onChange={setLogin} />}
			{choose && login === "password" && <p className="field-hint">The password is asked for while connecting.</p>}
			<footer className="connect-foot">
				<button type="button" className="btn ghost" onClick={() => closeSession(session.id)}>
					Close tab
				</button>
				{wantsIdentity && login !== "password" && (
					<button type="button" className="btn" onClick={() => fixIdentity(error.local === "no_identity" ? "missing" : "expired", login)}>
						<FileKey2 size={14} /> {login === "certificate" ? "Get a new certificate" : "Import identity"}
					</button>
				)}
				{error.local === "keychain_unavailable" && (
					<button type="button" className="btn" onClick={() => session.connect()}>
						Try the keychain again
					</button>
				)}
				{needsSignIn(error) && (
					<button type="button" className="btn" onClick={() => void requestSignIn()}>
						<LogIn size={14} /> Sign in
					</button>
				)}
				<button type="submit" className="btn primary" disabled={!valid || !portOk} autoFocus /* NOSONAR: focus goes to the reconnect action of the overlay the person is looking at */>
					{quiet ? "Connect again" : "Retry"}
				</button>
			</footer>
		</form>
	);
}

/** What a restored tab needs before it shows anything again. */
function restoredHint(kind: TabKind, hasIdentity: boolean, login: LoginMethod, keychainLabel: string | null): string {
	if (keychainLabel) return `Connect to log in with “${keychainLabel}” from your keychain again: it is fetched anew.`;
	if (!hasIdentity) return "Your key was kept in memory only, so import your identity to reconnect.";
	if (login === "password") return "Connect and type the password again: it was never stored.";
	return kind === "files" ? "Connect to browse the files again." : "Connect to start a new shell here.";
}

/** A tab brought back after a reload: says why it is not connected and offers to connect it, or all of them. */
function Restored({ session, state }: Readonly<{ session: AnySession; state: SessionState }>) {
	// Only a login with an imported key has something to import first: the certificate from sign-in is waited for
	// by the connection itself, and a password is asked for while connecting.
	useStore(authStore, auth => auth.certificates);
	useStore(identityStore);
	useStore(ownKeyStore);
	const login = loginFrom(state.login);
	const hasIdentity = state.identity !== null || login !== "key" || keyFor("key").identity !== null;
	// Re-rendered when tabs open or close, so the count stays right.
	useStore(sessionsStore);
	const others = restoredSessions().length - 1;
	const connectThis = () => {
		if (hasIdentity) session.connect();
		// Opening the import dialog with every restored tab pending covers this one too.
		else reconnectRestored();
	};
	return (
		<div className="connect-failure">
			<header className="connect-head">
				<span className="connect-icon" data-tone="neutral">
					<History size={16} />
				</span>
				<h2>
					{state.user}@{shownName(session)}
				</h2>
				<p>
					This tab was open before the page was reloaded. {restoredHint(session.kind, hasIdentity, login, state.identity?.label ?? null)}
				</p>
			</header>
			<footer className="connect-foot">
				<button type="button" className="btn ghost" onClick={() => closeSession(session.id)}>
					Close tab
				</button>
				{others > 0 && hasIdentity && (
					<button type="button" className="btn" onClick={reconnectRestored}>
						Reconnect all {others + 1} tabs
					</button>
				)}
				<button type="button" className="btn primary" autoFocus /* NOSONAR: focus goes to the connect action of the overlay the person is looking at */ onClick={connectThis}>
					{hasIdentity ? "Connect" : (
						<>
							<FileKey2 size={14} /> {others > 0 ? `Import identity and reconnect ${others + 1} tabs` : "Import identity and connect"}
						</>
					)}
				</button>
			</footer>
		</div>
	);
}
