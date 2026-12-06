import { ArrowDownUp, FolderOpen, Plus, SquareTerminal, X } from "lucide-react";
import { useRef } from "react";
import { useStore } from "../lib/store";
import { transfersStore } from "../sftp/transfers";
import { activate, dotFor, kindLabel, moveSession, sessionLabels, sessionsStore, shownName, statusTick, type AnySession } from "../ssh/sessions";
import { openPalette, requestClose } from "../ui";

export function TabStrip() {
	const { sessions, activeId } = useStore(sessionsStore);
	// A label names the port a tab's server was opened on, which can change while the tab is open (lib/ports.ts).
	useStore(statusTick);
	const labels = sessionLabels(sessions);
	const dragged = useRef<string | null>(null);
	const strip = useRef<HTMLDivElement>(null);

	const focusTab = (index: number) => {
		const session = sessions[(index + sessions.length) % sessions.length];
		if (!session) return;
		activate(session.id);
		strip.current?.querySelector<HTMLElement>(`[data-tab="${session.id}"]`)?.focus();
	};

	return (
		<div className="tabs">
			<div className="tablist" role="tablist" aria-label="Open tabs" ref={strip}>
				{sessions.map((session, index) => (
					<Tab
						key={session.id}
						session={session}
						label={labels.get(session.id)!}
						active={session.id === activeId}
						onKeyDown={event => {
							if (event.key === "ArrowRight") focusTab(index + 1);
							else if (event.key === "ArrowLeft") focusTab(index - 1);
							else if (event.key === "Home") focusTab(0);
							else if (event.key === "End") focusTab(sessions.length - 1);
							else if (event.key === "Delete") void requestClose(session);
							else return;
							event.preventDefault();
						}}
						onDragStart={() => (dragged.current = session.id)}
						onDragOver={() => {
							if (dragged.current && dragged.current !== session.id) moveSession(dragged.current, index);
						}}
						onDragEnd={() => (dragged.current = null)}
					/>
				))}
			</div>
			<button className="icon-btn tab-new" onClick={openPalette} title="New tab: pick a host for a terminal or its files" aria-label="New tab">
				<Plus size={15} />
			</button>
		</div>
	);
}

interface TabProps {
	session: AnySession;
	label: string;
	active: boolean;
	onKeyDown(event: React.KeyboardEvent): void;
	onDragStart(): void;
	onDragOver(): void;
	onDragEnd(): void;
}

function Tab({ session, label, active, onKeyDown, onDragStart, onDragOver, onDragEnd }: Readonly<TabProps>) {
	const state = useStore(session.store);
	const status = dotFor(state.status, state.error?.code);
	const files = session.kind === "files";
	const transferring = useStore(transfersStore, items => items.some(item => item.sessionId === session.id && (item.status === "active" || item.status === "queued")));
	const unread = state.unread && !active;
	const name = kindLabel(session.kind, label);
	return (
		<div
			className="tab"
			role="tab"
			id={`tab-${session.id}`}
			data-tab={session.id}
			data-kind={session.kind}
			aria-label={`${name}${unread ? ", new output" : ""}${transferring ? ", transferring" : ""}`}
			aria-selected={active}
			aria-controls={`pane-${session.id}`}
			tabIndex={active ? 0 : -1}
			title={`${files ? "Files" : "Terminal"} · ${state.user}@${shownName(session)}${unread ? " · new output" : ""}`}
			draggable
			onClick={() => activate(session.id)}
			onKeyDown={onKeyDown}
			onMouseDown={event => event.button === 1 && event.preventDefault()}
			onAuxClick={event => {
				if (event.button === 1) {
					event.preventDefault();
					void requestClose(session);
				}
			}}
			onDragStart={event => {
				event.dataTransfer.effectAllowed = "move";
				event.dataTransfer.setData("text/plain", label);
				onDragStart();
			}}
			onDragOver={event => {
				event.preventDefault();
				onDragOver();
			}}
			onDragEnd={onDragEnd}
		>
			<span className="tab-kind" data-status={status} aria-hidden="true">
				{files ? <FolderOpen size={14} /> : <SquareTerminal size={14} />}
				<span className="dot" data-status={status} />
			</span>
			<span className="tab-label truncate">{label}</span>
			{unread && <span className="tab-unread" title="New output" />}
			{transferring && (
				<span className="tab-transfers" title="Transfers in progress">
					<ArrowDownUp size={12} />
				</span>
			)}
			<button
				className="tab-close"
				tabIndex={-1}
				aria-label={files ? `Close files ${label}` : `Close ${label}`}
				title="Close (middle-click)"
				onClick={event => {
					event.stopPropagation();
					void requestClose(session);
				}}
			>
				<X size={13} />
			</button>
		</div>
	);
}
