import { ArrowDownUp, Clock, CopyPlus, FileSearch, FolderOpen, RotateCw, ScrollText, Shield, ShieldCheck, Unplug } from "lucide-react";
import { latencyQuality } from "../lib/format";
import { useAiOn } from "../suggest/ai";
import { AiChip } from "./AiPanel";
import { useNow } from "../lib/hooks";
import { logSearchStore, logSearchURL } from "../lib/logSearch";
import { useStore } from "../lib/store";
import { transfersStore } from "../sftp/transfers";
import { algorithmsSummary, keyExchangeMark } from "../ssh/algorithms";
import type { SSHAlgorithms } from "../ssh/api";
import type { SessionState } from "../ssh/base";
import { authStore } from "../auth/signIn";
import { certificateState, expiryLabel, expiryTone, identityStore } from "../ssh/identity";
import { activate, dotFor, duplicateSession, sessionsStore, shownName, type AnySession } from "../ssh/sessions";
import { openDialog, openFilesForActive } from "../ui";

function pillText(state: SessionState): string {
	switch (state.status) {
		case "connected":
			return "Connected";
		case "connecting":
			return "Connecting";
		case "reconnecting":
			return "Reconnecting";
		default:
			if (state.error?.code === "exited") return "Session ended";
			if (!state.error || state.error.code === "closed") return "Disconnected";
			return state.everConnected ? "Disconnected" : "Connection failed";
	}
}

/** The status of the tab in front, and what can be done with its connection. */
export function StatusBar({ session }: Readonly<{ session: AnySession }>) {
	const state = useStore(session.store);
	const status = dotFor(state.status, state.error?.code);
	const live = state.status === "connected";
	const signed = useStore(authStore, auth => auth.certificates);
	const quality = state.latency === null ? null : latencyQuality(state.latency);
	const terminal = session.kind === "terminal";
	const ai = useAiOn();

	return (
		<footer className="statusbar" aria-label="Session status">
			<output className="pill" data-status={status}>
				<span className="dot" data-status={status} />
				{pillText(state)}
			</output>
			<span className="status-item mono truncate" title="User and host">
				{state.user}@{shownName(session)}
			</span>
			{live && quality && (
				<span className="status-item" title={`Round-trip time to the server: ${state.latency} ms (${quality.label})`}>
					<span className="bars" data-level={quality.level} aria-hidden="true">
						<i />
						<i />
						<i />
					</span>
					<span className="tabular">{state.latency} ms</span>
				</span>
			)}
			{live && state.algorithms && <KeyExchange algorithms={state.algorithms} />}
			{/* The countdown is the identity's: a tab that logged in with a password (or another key) has no part in it. */}
			{state.login !== "password" && !(state.login === "key" && signed) && <CertificateLeft />}
			<span className="status-spacer" />
			<ShowLogs session={session} state={state} />
			{ai && session.kind === "terminal" && <AiChip session={session} />}
			<TransfersBadge />
			{terminal && (
				<span className="status-item mono" title="Terminal size (columns × rows)">
					{state.cols}×{state.rows}
				</span>
			)}
			<span className="status-actions">
				{terminal && (
					<>
						<button className="icon-btn small" onClick={() => openFilesForActive(session)} title="Open files for this host (in a tab of their own)" aria-label="Open files for this host">
							<FolderOpen size={13} />
						</button>
						<button className="icon-btn small" onClick={() => openDialog("snippets")} title="Snippets" aria-label="Snippets">
							<ScrollText size={13} />
						</button>
					</>
				)}
				<button className="icon-btn small" onClick={() => duplicateSession(session)} title={terminal ? "Duplicate session (same host and user, new tab)" : "Duplicate (the same files in a second tab)"} aria-label={terminal ? "Duplicate session" : "Duplicate files tab"}>
					<CopyPlus size={13} />
				</button>
				<button className="icon-btn small" onClick={() => session.reconnect()} title="Reconnect" aria-label="Reconnect">
					<RotateCw size={13} />
				</button>
				<button className="icon-btn small" onClick={() => session.disconnect()} disabled={state.status === "ended"} title="Disconnect" aria-label="Disconnect">
					<Unplug size={13} />
				</button>
			</span>
		</footer>
	);
}

/** Whether the session's key exchange is post-quantum; the tooltip names everything the handshake agreed on. */
function KeyExchange({ algorithms }: Readonly<{ algorithms: SSHAlgorithms }>) {
	const Icon = algorithms.postQuantum ? ShieldCheck : Shield;
	return (
		<span className={`status-item key-exchange tone-${algorithms.postQuantum ? "ok" : "neutral"}`} data-post-quantum={algorithms.postQuantum} title={algorithmsSummary(algorithms)}>
			<Icon size={12} aria-hidden="true" />
			{keyExchangeMark(algorithms)}
		</span>
	);
}

function CertificateLeft() {
	const info = useStore(identityStore, s => s.info);
	const now = useNow();
	if (!info?.certificate) return null;
	const state = certificateState(info, now);
	return (
		<span className={`status-item tone-${expiryTone(state)}`} title="Your certificate. New connections need a valid one; open sessions are not affected when it expires.">
			<Clock size={12} />
			<span className="tabular">{expiryLabel(state).replace(/^Expires in /, "Cert ")}</span>
		</span>
	);
}

/** Transfers under way in any tab; a click goes to the Files tab that runs the first of them. */
function TransfersBadge() {
	const transfers = useStore(transfersStore);
	const running = transfers.filter(t => t.status === "active" || t.status === "queued");
	if (running.length === 0) return null;
	const show = () => {
		const open = new Set(sessionsStore.get().sessions.map(session => session.id));
		const owner = running.find(transfer => open.has(transfer.sessionId));
		if (owner) activate(owner.sessionId);
	};
	return (
		<button className="status-item status-button" onClick={show} title="Show transfers">
			<ArrowDownUp size={12} />
			{running.length} {running.length === 1 ? "transfer" : "transfers"}
		</button>
	);
}

/**
 * "Show logs": the operator's log search (LOG_SEARCH_URL) for this tab's connection, in a new tab. The link is filled
 * again when it is clicked, so the time range ends then; it is shown only where a template is configured and the tab has
 * connected.
 */
function ShowLogs({ session, state }: Readonly<{ session: AnySession; state: SessionState }>) {
	const template = useStore(logSearchStore);
	const user = useStore(authStore, auth => auth.user);
	// {host} is the address alone, as logs name a server: a port is no part of it.
	const values = { serial: state.certificateSerial, host: session.target.host, user, start: state.connectedAt };
	// The link as rendered (and as copied from the context menu) ends at the clock's last tick; a click ends it now.
	const now = useNow();
	const href = logSearchURL(template, { ...values, end: now });
	if (!href || state.connectedAt === null) return null;
	const refresh = (event: React.MouseEvent<HTMLAnchorElement>) => {
		event.currentTarget.href = logSearchURL(template, { ...values, end: Date.now() }) ?? href;
	};
	return (
		<a className="status-item status-button" href={href} target="_blank" rel="noopener noreferrer" onClick={refresh} onAuxClick={refresh} title="Show this connection's logs in the log search (opens a new tab)">
			<FileSearch size={12} />
			Show logs
		</a>
	);
}
