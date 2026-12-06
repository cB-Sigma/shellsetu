import { CopyPlus, FileDown, FileKey2, FolderOpen, Info, Keyboard, LogIn, LogOut, Moon, Network, Play, Plus, RotateCw, ScrollText, Search, Server, Settings, Sparkles, SquareTerminal, Sun, Lock, Unplug, Vault } from "lucide-react";
import { Fragment, useId, useMemo, useRef, useState, type ReactNode } from "react";
import { shownAddress } from "../lib/address";
import { withChosenPort } from "../lib/ports";
import { isMac } from "../lib/hooks";
import { matchScore } from "../lib/match";
import { currentTheme, settingsStore, updateSettings } from "../lib/settings";
import { shortcutKeys } from "../lib/shortcuts";
import { keychainShown, keychainStore, lockKeychain, type KeychainState } from "../keychain/store";
import { keychainWords } from "../keychain/words";
import { snippetsStore, type Snippet } from "../lib/snippets";
import { aiOffers, aiOn, assistConfigStore } from "../suggest/ai";
import { useStore } from "../lib/store";
import type { Target } from "../api";
import { filesFor } from "../sftp/files";
import { activate, activeSession, dotFor, duplicateSession, hostStatus, kindLabel, sessionLabels, sessionsStore, type AnySession, type HostStatus } from "../ssh/sessions";
import { targetOf } from "../personal/model";
import { personalStore } from "../personal/store";
import { targetsStore } from "../targets";
import { authStore, type AuthState } from "../auth/signIn";
import { closePalette, connectTo, FILES_QUERY, fixIdentity, openDialog, openFilesForActive, openIdentityDialog, openKeychain, openNewConnection, openTerminalAt, requestSignIn, requestSignOut, runSnippet, saveScrollback, uiStore } from "../ui";
import { Listbox, ListboxOption } from "./aria";
import { Dialog } from "./Dialog";

interface Item {
	id: string;
	group: "Open tabs" | "Hosts" | "Files" | "Actions" | "Snippets";
	title: string;
	subtitle?: string;
	icon: ReactNode;
	status?: HostStatus;
	hint?: string;
	run(event: { newTab: boolean }): void;
}

export default function CommandPalette() {
	const titleId = useId();
	const listId = useId();
	const { sessions, activeId } = useStore(sessionsStore);
	const listed = useStore(targetsStore, state => state.targets);
	// The person's own connections stand beside the listed servers; "New connection" is offered where they can be added.
	const personal = useStore(personalStore);
	const targets = useMemo(() => [...listed, ...personal.hosts.map(targetOf)], [listed, personal.hosts]);
	const canAdd = personal.status === "ready";
	// The theme in effect; re-read when the setting changes.
	useStore(settingsStore, state => state.theme);
	const theme = currentTheme();
	const snippets = useStore(snippetsStore);
	const keychain = useStore(keychainStore);
	const auth = useStore(authStore);
	const ai = aiOn(useStore(assistConfigStore), useStore(settingsStore, state => state.aiConsent));
	const [query, setQuery] = useState(() => uiStore.get().paletteQuery);
	const [cursor, setCursor] = useState(0);
	const list = useRef<HTMLDivElement>(null);

	const items = useMemo(() => {
		const current = activeSession();
		return [...sessionItems(sessions, activeId), ...hostItems(targets, sessions), ...filesItems(targets, sessions), ...sessionActions(current), ...aiActions(current, ai), ...newConnectionAction(canAdd), ...appActions(theme, auth, keychain), ...snippetItems(current, snippets)];
	}, [sessions, activeId, targets, theme, snippets, auth, keychain, canAdd, ai]);

	const shown = useMemo(() => {
		const scored = items.map((item, index) => ({ item, index, score: matchScore(query, item.title, item.subtitle) })).filter(entry => entry.score > 0);
		// Groups keep their order; inside a group the better match comes first.
		if (query.trim()) scored.sort((a, b) => groupRank(a.item) - groupRank(b.item) || b.score - a.score || a.index - b.index);
		return scored.map(entry => entry.item);
	}, [items, query]);

	const active = Math.min(cursor, Math.max(0, shown.length - 1));

	const run = (item: Item | undefined, newTab = false) => {
		if (!item) return;
		closePalette();
		item.run({ newTab });
	};

	const move = (to: number) => {
		const next = (to + shown.length) % Math.max(1, shown.length);
		setCursor(next);
		list.current?.querySelector(`[data-index="${next}"]`)?.scrollIntoView({ block: "nearest" });
	};

	let lastGroup = "";
	return (
		<Dialog onClose={closePalette} labelledBy={titleId} width={580} className="palette">
			<h2 id={titleId} className="sr-only">
				Command palette
			</h2>
			<div className="palette-input">
				<Search size={16} aria-hidden="true" />
				<input
					data-autofocus=""
					role="combobox"
					aria-expanded="true"
					aria-controls={listId}
					aria-activedescendant={shown[active] ? `${listId}-${active}` : undefined}
					aria-label="Search hosts, tabs and actions"
					placeholder="Jump to a host, its files, a tab or an action…"
					value={query}
					spellCheck={false}
					autoComplete="off"
					onChange={event => {
						setQuery(event.target.value);
						setCursor(0);
					}}
					onKeyDown={event => {
						if (event.key === "ArrowDown") move(active + 1);
						else if (event.key === "ArrowUp") move(active - 1);
						else if (event.key === "Home" && !query) move(0);
						else if (event.key === "End" && !query) move(shown.length - 1);
						else if (event.key === "Enter") run(shown[active], event.ctrlKey || event.metaKey);
						else return;
						event.preventDefault();
					}}
				/>
				<kbd>Esc</kbd>
			</div>
			<Listbox className="palette-list" id={listId} aria-label="Results" ref={list}>
				{shown.length === 0 && <div className="palette-empty">Nothing matches “{query}”.</div>}
				{shown.map((item, index) => {
					const heading = item.group === lastGroup ? null : item.group;
					lastGroup = item.group;
					return (
						<Fragment key={item.id}>
							{heading && <div className="palette-group">{heading}</div>}
							<ListboxOption
								id={`${listId}-${index}`}
								className="palette-item"
								selected={index === active}
								data-index={index}
								onMouseMove={() => index !== active && setCursor(index)}
								onClick={event => run(item, event.ctrlKey || event.metaKey)}
							>
								<span className="palette-icon">{item.icon}</span>
								<span className="palette-title truncate">{item.title}</span>
								{item.subtitle && <span className="palette-sub truncate mono">{item.subtitle}</span>}
								<span className="palette-right">
									{item.hint && <span className="palette-hint-text">{item.hint}</span>}
									{item.status && <span className="dot" data-status={item.status} />}
								</span>
							</ListboxOption>
						</Fragment>
					);
				})}
			</Listbox>
			<div className="palette-foot">
				<span>
					<kbd>↑</kbd>
					<kbd>↓</kbd> navigate
				</span>
				<span>
					<kbd>↵</kbd> open
				</span>
			</div>
		</Dialog>
	);
}

function sessionItems(sessions: readonly AnySession[], activeId: string | null): Item[] {
	const labels = sessionLabels(sessions);
	return sessions.map(session => ({
		id: `session:${session.id}`,
		group: "Open tabs",
		title: kindLabel(session.kind, labels.get(session.id)!),
		subtitle: `${session.state.user}@${shownAddress(session.shownTarget())}`,
		icon: session.kind === "files" ? <FolderOpen size={15} /> : <SquareTerminal size={15} />,
		status: dotFor(session.state.status, session.state.error?.code),
		hint: session.id === activeId ? "current" : undefined,
		run: () => activate(session.id),
	}));
}

function hostItems(targets: readonly Target[], sessions: readonly AnySession[]): Item[] {
	return targets.map(target => {
		const open = sessions.some(s => s.kind === "terminal" && s.target.name === target.name);
		return {
			id: `host:${target.name}`,
			group: "Hosts",
			title: target.name,
			subtitle: shownAddress(withChosenPort(target)),
			icon: open ? <Plus size={15} /> : <Server size={15} />,
			status: hostStatus(sessions, target.name),
			hint: open ? "new session" : "terminal",
			run: () => connectTo(target, { newTab: true }),
		};
	});
}

/** One entry per host that opens its files in a tab of their own. */
function filesItems(targets: readonly Target[], sessions: readonly AnySession[]): Item[] {
	return targets.map(target => {
		const open = sessions.some(s => s.kind === "files" && s.target.name === target.name);
		return {
			id: `files:${target.name}`,
			group: "Files",
			title: `${FILES_QUERY}${target.name}`,
			subtitle: shownAddress(withChosenPort(target)),
			icon: <FolderOpen size={15} />,
			hint: open ? "new tab" : "SFTP",
			run: () => connectTo(target, { kind: "files", newTab: true }),
		};
	});
}

/** What can be done with the tab in front. */
function sessionActions(current: AnySession | null): Item[] {
	if (!current) return [];
	const connection: Item[] = [
		{ id: "reconnect", group: "Actions", title: "Reconnect this tab", icon: <RotateCw size={15} />, run: () => current.reconnect() },
		{ id: "disconnect", group: "Actions", title: "Disconnect this tab", icon: <Unplug size={15} />, run: () => current.disconnect() },
	];
	if (current.kind === "files") {
		const folder = filesFor(current).state.path;
		return [
			...(folder ? [{ id: "terminal-here", group: "Actions", title: "Open terminal here", subtitle: folder, icon: <SquareTerminal size={15} />, run: () => openTerminalAt(current, folder) } satisfies Item] : []),
			{ id: "duplicate", group: "Actions", title: "Duplicate this files tab", subtitle: "same host and user, new tab", icon: <CopyPlus size={15} />, run: () => duplicateSession(current) },
			...connection,
		];
	}
	return [
		{ id: "files", group: "Actions", title: "Open files for this host", subtitle: "SFTP, in a tab of their own", icon: <FolderOpen size={15} />, hint: shortcutKeys("files", isMac).join(" "), run: () => openFilesForActive(current) },
		{ id: "duplicate", group: "Actions", title: "Duplicate this session", subtitle: "same host and user, new tab", icon: <CopyPlus size={15} />, run: () => duplicateSession(current) },
		{ id: "scrollback", group: "Actions", title: "Save scrollback as a text file", icon: <FileDown size={15} />, run: () => saveScrollback(current) },
		...connection,
	];
}

/** AI suggestions for the terminal in front, only while they are on (suggest/ai.ts). */
function aiActions(current: AnySession | null, on: boolean): Item[] {
	if (!on || current?.kind !== "terminal") return [];
	const hint = shortcutKeys("aiAssist", isMac).join(" ");
	const items: Item[] = [];
	if (aiOffers("command")) items.push({ id: "ai-command", group: "Actions", title: "AI: suggest a command", subtitle: "typed at your prompt, never run", icon: <Sparkles size={15} />, hint, run: () => current.ai.openCommand() });
	if (aiOffers("explain")) items.push({ id: "ai-explain", group: "Actions", title: "AI: explain selection", subtitle: "or the command line you are typing", icon: <Sparkles size={15} />, run: () => current.ai.explain() });
	return items;
}

/** "New connection": a server by its address, where the service has connections of a person's own. */
function newConnectionAction(available: boolean): Item[] {
	if (!available) return [];
	return [{ id: "new-connection", group: "Actions", title: "New connection", subtitle: "a server by its address", icon: <Network size={15} />, run: openNewConnection }];
}

/** The identity and account actions, which depend on whether there is a sign-in and where certificates come from. */
function accountActions(auth: AuthState): Item[] {
	const items: Item[] = [];
	if (!auth.certificates) items.push({ id: "identity", group: "Actions", title: "Import identity", subtitle: "private key and certificate", icon: <FileKey2 size={15} />, run: () => openIdentityDialog() });
	if (auth.certificates && auth.status === "signed_in") items.push({ id: "renew", group: "Actions", title: "Renew certificate now", subtitle: "a new key, signed for you", icon: <FileKey2 size={15} />, run: () => fixIdentity("expired") });
	if (auth.status === "signed_in") items.push({ id: "signout", group: "Actions", title: "Sign out", subtitle: auth.user, icon: <LogOut size={15} />, run: () => void requestSignOut() });
	if (auth.status === "signed_out") items.push({ id: "signin", group: "Actions", title: "Sign in", icon: <LogIn size={15} />, run: () => void requestSignIn() });
	return items;
}

/** The keychain's entries: open it where there is one (or one to set up or unlock), and lock a browser keychain. */
function keychainActions(keychain: KeychainState): Item[] {
	const { status, driver } = keychain;
	if (!keychainShown(keychain)) return [];
	const items: Item[] = [{ id: "keychain", group: "Actions", title: "Keychain", subtitle: keychainWords(driver).paletteSubtitle, icon: <Vault size={15} />, run: openKeychain }];
	if (driver === "local" && status === "available") items.push({ id: "keychain-lock", group: "Actions", title: "Lock keychain", subtitle: "in this tab and your other tabs", icon: <Lock size={15} />, run: lockKeychain });
	return items;
}

function appActions(theme: "dark" | "light", auth: AuthState, keychain: KeychainState): Item[] {
	const dark = theme === "dark";
	return [
		...accountActions(auth),
		...keychainActions(keychain),
		{ id: "snippets", group: "Actions", title: "Snippets", subtitle: "saved commands", icon: <ScrollText size={15} />, run: () => openDialog("snippets") },
		{ id: "settings", group: "Actions", title: "Settings", subtitle: "theme, text size, cursor, clipboard", icon: <Settings size={15} />, hint: shortcutKeys("settings", isMac).join(" "), run: () => openDialog("settings") },
		{ id: "theme", group: "Actions", title: dark ? "Switch to light theme" : "Switch to dark theme", icon: dark ? <Sun size={15} /> : <Moon size={15} />, run: () => updateSettings({ theme: dark ? "light" : "dark" }) },
		{ id: "shortcuts", group: "Actions", title: "Keyboard shortcuts", icon: <Keyboard size={15} />, hint: shortcutKeys("shortcuts", isMac).join(" "), run: () => openDialog("shortcuts") },
		{ id: "about", group: "Actions", title: "About and help", subtitle: "versions, how keys are handled", icon: <Info size={15} />, run: () => openDialog("about") },
	];
}

/** Snippets run in the terminal in front, so they are offered only while it is one and connected. */
function snippetItems(current: AnySession | null, snippets: readonly Snippet[]): Item[] {
	if (current?.kind !== "terminal" || current.state.status !== "connected") return [];
	return snippets.map(snippet => ({ id: `snippet:${snippet.id}`, group: "Snippets", title: snippet.name, subtitle: snippet.command, icon: <Play size={15} />, hint: "run", run: () => runSnippet(current, snippet.command, true) }));
}

const GROUPS = ["Open tabs", "Hosts", "Files", "Actions", "Snippets"];
const groupRank = (item: Item) => GROUPS.indexOf(item.group);
