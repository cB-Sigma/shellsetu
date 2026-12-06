import { CircleAlert, CircleHelp, FolderOpen, LoaderCircle, MoreHorizontal, Pencil, Plus, RefreshCw, Search, ServerOff, Settings, Trash2, UserRound, Vault, X } from "lucide-react";
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import type { Target } from "../api";
import { config } from "../config";
import { isMac, useDismiss } from "../lib/hooks";
import type { IdentitySummary } from "../keychain/model";
import { currentLabel, keychainErrorText, keychainShown, keychainStore, saveIdentity, touchKeychain } from "../keychain/store";
import { keychainWords } from "../keychain/words";
import { connectionsTick, forgetConnection, loginOf, preferredConnection, savedFor, type Preferred, type SavedConnection } from "../lib/connections";
import { isPersonal, shownAddress } from "../lib/address";
import { chosenPortFor, choosePort, listedPort, portField, portsTick, withChosenPort } from "../lib/ports";
import { DefaultPort, PortInput } from "./PortInput";
import { isLabel, type IdentityRef } from "../lib/identityRef";
import { isValidUser } from "../lib/prefs";
import { clearOwnKey, identityStore, keyTypeLabel, ownKeyStore, shortFingerprint } from "../ssh/identity";
import { keyFor, LOGIN_LABEL, loginFrom, type LoginMethod } from "../ssh/login";
import { shortcutKeys } from "../lib/shortcuts";
import { useStore } from "../lib/store";
import { engineStore, preloadWebSSH } from "../ssh/loader";
import { hostStatus, sessionsStore, statusTick, type AnySession, type HostStatus } from "../ssh/sessions";
import { loadTargets, targetsStore } from "../targets";
import { authStore } from "../auth/signIn";
import { targetOf, type PersonalHost } from "../personal/model";
import { personalFor, personalStore, refreshPersonal, type PersonalState } from "../personal/store";
import { connectTo, movePersonalToKeychain, offerMoveToKeychain, openDialog, openIdentityDialog, openKeychain, openNewConnection, openPalette, removePersonalHost, renamePersonalHost, toast } from "../ui";
import { Account } from "./Account";
import { IdentityCard } from "./IdentityCard";
import { LoginChoice, LoginIcon } from "./LoginChoice";
import { Mark } from "./Mark";

const STATUS_LABEL: Record<HostStatus, string> = {
	idle: "Not connected",
	connecting: "Connecting",
	connected: "Connected",
	reconnecting: "Reconnecting",
	error: "Connection failed",
};

/** `onClose`: the sidebar is the phone layout's drawer, which has a close button where the palette hint would be. */
export function Sidebar({ onClose }: Readonly<{ onClose?: () => void }> = {}) {
	const { status, targets, error } = useStore(targetsStore);
	const { sessions, activeId } = useStore(sessionsStore);
	useStore(statusTick);
	// The host list shows the port a person chose for a server.
	useStore(portsTick);
	// Before sign-in there is no host list: the account block says what to do.
	const signInOn = useStore(authStore, auth => auth.status !== "off");
	const waitingForSignIn = useStore(authStore, auth => auth.status !== "off" && auth.status !== "signed_in");
	const [filter, setFilter] = useState("");
	const [menu, setMenu] = useState<{ target: Target; anchor: DOMRect } | null>(null);
	const hostsRef = useRef<HTMLElement>(null);

	const personal = useStore(personalStore);
	// Asked once, when a person with connections in this browser turns out to have a keychain.
	useEffect(() => {
		if (personal.offer) void offerMoveToKeychain();
	}, [personal.offer]);

	const query = filter.trim().toLowerCase();
	const matches = (t: Target) => !query || t.name.toLowerCase().includes(query) || shownAddress(withChosenPort(t)).toLowerCase().includes(query);
	const shown = targets.filter(matches);
	const own = personal.hosts.map(targetOf);
	const ownShown = own.filter(matches);
	const everyShown = [...shown, ...ownShown];
	const activeHost = sessions.find(s => s.id === activeId)?.target.name;

	const moveFocus = (event: React.KeyboardEvent, delta: number) => {
		const buttons = [...(hostsRef.current?.querySelectorAll<HTMLButtonElement>(".host-main") ?? [])];
		const index = buttons.indexOf(document.activeElement as HTMLButtonElement);
		const next = buttons[index + delta];
		if (next) {
			event.preventDefault();
			next.focus();
		}
	};

	return (
		<aside className="sidebar" aria-label="Hosts and identity">
			<header className="brand">
				<Mark />
				<h1 className="truncate">{config.appName}</h1>
				{onClose ? (
					<button className="icon-btn drawer-close" onClick={onClose} aria-label="Close hosts and settings">
						<X size={18} />
					</button>
				) : (
					<button className="palette-hint" onClick={openPalette} title="Command palette" aria-label="Open command palette">
						{shortcutKeys("palette", isMac).map(key => (
							<kbd key={key}>{key}</kbd>
						))}
					</button>
				)}
			</header>

			<div className="search">
				<Search size={14} aria-hidden="true" />
				<input
					className="input"
					type="search"
					placeholder="Filter hosts"
					aria-label="Filter hosts"
					value={filter}
					spellCheck={false}
					onChange={event => setFilter(event.target.value)}
					onKeyDown={event => {
						if (event.key === "ArrowDown") {
							event.preventDefault();
							hostsRef.current?.querySelector<HTMLButtonElement>(".host-main")?.focus();
						} else if (event.key === "Enter" && everyShown.length === 1) {
							// Without this the same key press goes on to "click" whatever a dialog opened here focuses first.
							event.preventDefault();
							connectTo(everyShown[0]);
						} else if (event.key === "Escape" && filter) {
							event.stopPropagation();
							setFilter("");
						}
					}}
				/>
			</div>

			<div className="section-head">
				<span>Hosts</span>
				{status === "ready" && !waitingForSignIn && <span className="count">{query ? `${shown.length}/${targets.length}` : targets.length}</span>}
				{personal.status === "ready" && (
					<button className="icon-btn small" onClick={openNewConnection} title="New connection: a server by its address" aria-label="New connection">
						<Plus size={13} />
					</button>
				)}
				<button className="icon-btn small" onClick={() => void loadTargets()} title="Refresh host list" aria-label="Refresh host list">
					<RefreshCw size={12} className={status === "loading" ? "spin" : undefined} />
				</button>
			</div>

			<nav className="hosts" aria-label="Hosts" ref={hostsRef}>
				{status === "loading" && targets.length === 0 && (
					<ul className="host-list" aria-hidden="true">
						{[72, 58, 84, 64, 76].map(width => (
							<li key={width} className="host skeleton">
								<span className="dot" />
								<span className="bar" style={{ width: `${width}%` }} />
							</li>
						))}
					</ul>
				)}
				{status === "error" && (
					<div className="hosts-message" role="alert">
						<CircleAlert size={16} />
						<strong>Couldn't load hosts</strong>
						<span>{error}</span>
						<button className="btn small" onClick={() => void loadTargets()}>
							Try again
						</button>
					</div>
				)}
				{status === "ready" && targets.length === 0 && !waitingForSignIn && (
					<div className="hosts-message">
						<ServerOff size={16} />
						<strong>No hosts yet</strong>
						<span>{signInOn ? "There is no server you can reach from this device." : "The relay has no servers configured."}</span>
					</div>
				)}
				{waitingForSignIn && (
					<div className="hosts-message">
						<span>Your servers are listed here once you are signed in.</span>
					</div>
				)}
				{targets.length > 0 && shown.length === 0 && (
					<div className="hosts-message">
						<span>No host matches “{filter}”.</span>
					</div>
				)}
				<ul className="host-list">
					{shown.map(target => (
						<HostRow key={target.name} target={target} sessions={sessions} active={activeHost === target.name} menuOpen={menu?.target.name === target.name} onMove={moveFocus} onMenu={anchor => setMenu({ target, anchor })} />
					))}
				</ul>
				{personal.status !== "off" && (
					<PersonalHosts personal={personal} shown={ownShown} filter={query ? filter : ""}>
						{ownShown.map(target => (
							<HostRow key={target.name} target={target} sessions={sessions} active={activeHost === target.name} menuOpen={menu?.target.name === target.name} onMove={moveFocus} onMenu={anchor => setMenu({ target, anchor })} />
						))}
					</PersonalHosts>
				)}
			</nav>

			{menu && <ConnectAs key={menu.target.name} target={menu.target} anchor={menu.anchor} onClose={() => setMenu(null)} />}

			<Account />
			<IdentityCard />
			<KeychainEntry />
			<SidebarFoot />
		</aside>
	);
}

/** One server of a list: a click connects, the folder opens its files, the dots open "Connect as…" (with the port, lib/ports.ts). */
function HostRow({ target, sessions, active, menuOpen, onMove, onMenu }: Readonly<{ target: Target; sessions: readonly AnySession[]; active: boolean; menuOpen: boolean; onMove(event: React.KeyboardEvent, delta: number): void; onMenu(anchor: DOMRect): void }>) {
	const hostState = hostStatus(sessions, target.name);
	return (
		<li className="host" data-active={active || undefined} data-menu={menuOpen || undefined}>
			<button
				className="host-main"
				onClick={event => connectTo(target, { newTab: event.ctrlKey || event.metaKey })}
				onAuxClick={event => event.button === 1 && connectTo(target, { newTab: true })}
				onKeyDown={event => {
					if (event.key === "ArrowDown") onMove(event, 1);
					else if (event.key === "ArrowUp") onMove(event, -1);
				}}
				title={`${target.name} · ${STATUS_LABEL[hostState]}`}
			>
				<span className="dot" data-status={hostState} />
				<span className="host-text">
					<span className="host-name truncate">{target.name}</span>
					<span className="host-addr truncate mono">{shownAddress(withChosenPort(target))}</span>
				</span>
				<span className="sr-only">{STATUS_LABEL[hostState]}</span>
			</button>
			<button
				className="icon-btn small host-files"
				aria-label={`Open files on ${target.name}`}
				title={`Open files on ${target.name}`}
				onClick={event => connectTo(target, { kind: "files", newTab: event.ctrlKey || event.metaKey })}
				onAuxClick={event => event.button === 1 && connectTo(target, { kind: "files", newTab: true })}
			>
				<FolderOpen size={14} />
			</button>
			<button className="icon-btn small host-more" aria-label={`Connection options for ${target.name}`} aria-haspopup="dialog" title={isPersonal(target) ? "Connect as…" : "Connect as…, or on another port"} onClick={event => onMenu(event.currentTarget.getBoundingClientRect())}>
				<MoreHorizontal size={14} />
			</button>
		</li>
	);
}

/** Where a person's own connections are kept, in words. */
function keptIn(where: PersonalState["where"]): string {
	return where === "keychain" ? "Kept in your keychain, so they follow you between devices" : "Kept in this browser";
}

/**
 * The person's own connections, under the listed hosts: servers they reach by an address they typed. Shown wherever
 * the service has such connections, with what there is to say while the list is read, empty or unreadable.
 */
function PersonalHosts({ personal, shown, filter, children }: Readonly<{ personal: PersonalState; shown: readonly Target[]; filter: string; children: React.ReactNode }>) {
	const total = personal.hosts.length;
	return (
		<section className="personal-hosts" aria-label="Personal connections">
			<div className="section-head" title={keptIn(personal.where)}>
				<span>Personal</span>
				{personal.status === "ready" && <span className="count">{filter ? `${shown.length}/${total}` : total}</span>}
			</div>
			{personal.status === "loading" && (
				<div className="hosts-message">
					<span>Reading your connections…</span>
				</div>
			)}
			{personal.status === "error" && (
				<div className="hosts-message" role="alert">
					<strong>Couldn't read your connections</strong>
					<span>{personal.error}</span>
					<button className="btn small" onClick={() => void refreshPersonal()}>
						Try again
					</button>
				</div>
			)}
			{personal.status === "ready" && total === 0 && (
				<div className="hosts-message">
					<span>Servers you add by address are listed here.</span>
					<button className="btn small" onClick={openNewConnection}>
						<Plus size={12} /> New connection
					</button>
				</div>
			)}
			{total > 0 && shown.length === 0 && (
				<div className="hosts-message">
					<span>None of your connections matches “{filter}”.</span>
				</div>
			)}
			<ul className="host-list">{children}</ul>
			{personal.local.length > 0 && (
				<div className="hosts-message personal-local">
					<span>
						{personal.local.length === 1 ? "1 more connection is" : `${personal.local.length} more connections are`} saved only in this browser.
					</span>
					<button className="btn small" onClick={() => void movePersonalToKeychain()}>
						Move to keychain
					</button>
				</div>
			)}
		</section>
	);
}

/** In "Connect as…" of a connection of the person's own: its address, and the ways to rename and remove it. */
function OwnConnection({ host, onClose }: Readonly<{ host: PersonalHost; onClose(): void }>) {
	const act = (action: (host: PersonalHost) => void) => () => {
		onClose();
		action(host);
	};
	return (
		<section className="own-connection" aria-label={`Your connection ${host.name}`}>
			<span className="label">Your own connection</span>
			<span className="mono truncate">{host.address}</span>
			<button type="button" className="icon-btn small" title={`Rename ${host.name}`} aria-label={`Rename ${host.name}`} onClick={act(renamePersonalHost)}>
				<Pencil size={13} />
			</button>
			<button type="button" className="icon-btn small" title={`Remove ${host.name}`} aria-label={`Remove ${host.name}`} onClick={act(entry => void removePersonalHost(entry))}>
				<Trash2 size={13} />
			</button>
		</section>
	);
}

/**
 * A small popover to connect as another user or with another login (a terminal or the files), or to open a second
 * session. It starts with what a click on the host would use, and lists the connections saved for the host and,
 * for someone who has a keychain, their identities: one click connects with that user and login. A password typed
 * here is this popover's state until Connect hands it to the new tab, and goes with it; it is saved as an identity
 * of the keychain only when the box that says so is ticked.
 */
function ConnectAs({ target, anchor, onClose }: Readonly<{ target: Target; anchor: DOMRect; onClose(): void }>) {
	const ref = useRef<HTMLDialogElement>(null);
	// Read again when a connection is saved or forgotten, and when the person signing in changes whose list it is.
	useStore(connectionsTick);
	useStore(authStore, auth => auth.user);
	const keychain = useStore(keychainStore);
	const identities = keychain.status === "available" ? keychain.index.identities : null;
	const saved = savedFor(target);
	const preferred = preferredConnection(target);
	// Set for a connection of the person's own; gone when it was removed elsewhere while the menu is open.
	const ownHost = useStore(personalStore, () => personalFor(target));
	const [user, setUser] = useState(preferred.user);
	const [login, setLogin] = useState<LoginMethod>(() => loginFrom(preferred.login));
	const [password, setPassword] = useState("");
	const [save, setSave] = useState(false);
	const [saveLabel, setSaveLabel] = useState("");
	const [busy, setBusy] = useState(false);
	const [problem, setProblem] = useState<string | null>(null);
	// A listed server can be opened on a port of the person's choosing (lib/ports.ts); empty is its own port.
	const listed = !ownHost && !isPersonal(target);
	const [port, setPort] = useState(() => String(chosenPortFor(target) ?? ""));
	const [position, setPosition] = useState<{ left: number; top: number } | null>(null);
	useDismiss(ref, true, onClose);
	// What a login needs is shown under the choice, and the saved connections above it, so the height follows them.
	useLayoutEffect(() => {
		const height = ref.current?.offsetHeight ?? 0;
		// Beside the button where it fits; on a phone, whose drawer leaves no room beside it, as far right as fits.
		const width = ref.current?.offsetWidth ?? 0;
		setPosition({ left: Math.max(8, Math.min(anchor.right - 8, window.innerWidth - width - 8)), top: Math.max(8, Math.min(anchor.top - 4, window.innerHeight - height - 8)) });
	}, [anchor, login, saved.length, identities?.length, save, problem, ownHost]);
	// The menu is hidden until it has been placed, and nothing hidden takes the focus (the field's autoFocus comes too
	// early): the keyboard goes to the user field once the menu shows.
	const placed = position !== null;
	const focusUser = () => ref.current?.querySelector<HTMLInputElement>("#connect-as-user")?.focus();
	useEffect(() => {
		if (placed) focusUser();
	}, [placed]);
	const valid = isValidUser(user) && (!listed || portField(port) !== undefined);
	/** Remembers the port typed for the server and says which to open it on (null: its own). */
	const chosen = (): number | null => (listed ? choosePort(target, portField(port) ?? null) : null);
	// Saving is offered where there is a keychain and a password has been typed; it is never the default.
	const canSave = identities !== null && login === "password" && password !== "";
	const label = saveLabel.trim() || `${user}@${target.name}`.slice(0, 64);

	/** Saves the typed password as an identity when that was asked for. Resolves false when it could not be saved. */
	const savedIdentity = async (): Promise<IdentityRef | null | false> => {
		if (!canSave || !save) return null;
		if (!isLabel(label)) {
			setProblem("Give the identity a label of 1 to 64 characters.");
			return false;
		}
		setBusy(true);
		try {
			const identity = await saveIdentity({ label, user, password });
			toast(`Identity “${identity.label}” saved in your keychain`, "ok");
			return { id: identity.id, label: identity.label };
		} catch (error) {
			// Nothing was saved and nothing is lost: the reason is shown, and unticking the box connects without saving.
			setProblem(`${keychainErrorText(error)} Untick the box to connect without saving.`);
			return false;
		} finally {
			setBusy(false);
		}
	};
	const open = async (kind: "terminal" | "files") => {
		if (!valid || busy) return;
		setProblem(null);
		const identity = await savedIdentity();
		if (identity === false) return;
		// Said in full: what is left unsaid is the saved connection, which need not be what is chosen here.
		connectTo(target, { kind, user, login, identity: identity ?? undefined, port: chosen() }, login === "password" ? password : undefined);
		onClose();
	};
	const openSaved = (kind: "terminal" | "files", entry: SavedConnection) => {
		if (!valid) return;
		connectTo(target, { kind, user: entry.user, login: loginOf(entry), identity: entry.identity, port: chosen() });
		onClose();
	};
	const openIdentity = (kind: "terminal" | "files", identity: IdentitySummary) => {
		if (!valid) return;
		connectTo(target, { kind, user: identity.user, login: identity.kind, identity: { id: identity.id, label: identity.label }, port: chosen() });
		onClose();
	};
	// Not a modal: `open` shows it in place, and useDismiss closes it on Esc or a press elsewhere.
	return (
		<dialog ref={ref} open className="menu connect-as" aria-label={`Connect to ${target.name}`} style={position ?? { visibility: "hidden" }}>
			{ownHost && <OwnConnection host={ownHost} onClose={onClose} />}
			{saved.length > 0 && (
				<section className="saved-connections" aria-label={`Saved connections for ${target.name}`}>
					<span className="label">Saved for {target.name}</span>
					<ul>
						{saved.map((entry, index) => (
							<SavedRow
								key={entry.user}
								entry={entry}
								first={index === 0}
								host={target.name}
								onOpen={kind => openSaved(kind, entry)}
								onForget={() => {
									forgetConnection(target, entry.user);
									// The button is gone with its row: the keyboard goes back to the field.
									focusUser();
								}}
							/>
						))}
					</ul>
				</section>
			)}
			{identities !== null && (
				<KeychainIdentities
					identities={identities}
					onOpen={openIdentity}
					onManage={() => {
						onClose();
						openKeychain();
					}}
				/>
			)}
			<form
				// Typing here counts as use of an unlocked browser keychain: it does not lock while a password to save is typed.
				onInput={touchKeychain}
				onSubmit={event => {
					event.preventDefault();
					void open("terminal");
				}}
			>
				<label className="label" htmlFor="connect-as-user">
					Connect to {target.name} as
				</label>
				<div className="connect-as-row">
					<input id="connect-as-user" className="input mono" value={user} autoFocus spellCheck={false} autoComplete="off" autoCapitalize="off" aria-invalid={!isValidUser(user) || undefined} onChange={event => setUser(event.target.value.trim())} />
					{listed && (
						<>
							<span className="port-colon" aria-hidden="true">
								:
							</span>
							<PortInput id="connect-as-port" value={port} listed={listedPort(target)} onChange={setPort} />
						</>
					)}
					<button className="btn primary" type="submit" disabled={!valid || busy}>
						{busy ? "Saving…" : "Connect"}
					</button>
				</div>
				{listed && portField(port) === undefined && (
					<span className="field-error" role="alert">
						A port is a number from 1 to 65535.
					</span>
				)}
				{listed && <DefaultPort value={port} listed={listedPort(target)} onReset={() => setPort(String(choosePort(target, null) ?? ""))} />}
				<LoginChoice value={login} onChange={setLogin} />
				<LoginNeeds login={login} password={password} onPassword={setPassword} onClose={onClose} />
				{canSave && <SavePassword save={save} onSave={setSave} label={saveLabel} placeholder={label} onLabel={setSaveLabel} />}
				{problem && (
					<span className="field-error" role="alert">
						{problem}
					</span>
				)}
				<button className="btn" type="button" disabled={!valid || busy} onClick={() => void open("files")}>
					<FolderOpen size={14} /> Open files as this user
				</button>
				<span className="field-hint plain-click">
					A click on {target.name} connects as <span className="mono">{preferred.user}</span> with {preferredHow(preferred)}
					{preferred.saved ? ", which last worked." : "."}
				</span>
				<span className="field-hint">
					Opens a new tab. The user and the kind of login that work are remembered for this host{listed ? ", and the port you type" : ""}, never a password or a key.
				</span>
			</form>
		</dialog>
	);
}

/** What a click on the host logs in with, in words. */
function preferredHow(preferred: Preferred): string {
	return preferred.identity ? `the identity “${currentLabel(preferred.identity)}” from your keychain` : LOGIN_LABEL[loginFrom(preferred.login)];
}

type OpenKind = "terminal" | "files";

/** One saved connection of the host: connect with it, open its files, or forget it. */
function SavedRow({ entry, first, host, onOpen, onForget }: Readonly<{ entry: SavedConnection; first: boolean; host: string; onOpen(kind: OpenKind): void; onForget(): void }>) {
	const how = loginOf(entry);
	// An identity of the keychain is named by its label: as the keychain has it now, else as it was when saved.
	const name = entry.identity ? `identity “${currentLabel(entry.identity)}”` : LOGIN_LABEL[how];
	const what = `${entry.user} with ${name}`;
	return (
		<li data-default={first || undefined}>
			<button type="button" className="saved-main" title={`Connect as ${what}${first ? " · what a click on the host uses" : ""}`} aria-label={`Connect as ${what}`} onClick={() => onOpen("terminal")}>
				{entry.identity ? <UserRound size={14} /> : <LoginIcon method={how} />}
				<span className="mono truncate">{entry.user}</span>
				<span className="saved-how truncate">{entry.identity ? currentLabel(entry.identity) : LOGIN_LABEL[how]}</span>
			</button>
			<button type="button" className="icon-btn small" title={`Open files as ${what}`} aria-label={`Open files as ${what}`} onClick={() => onOpen("files")}>
				<FolderOpen size={13} />
			</button>
			<button type="button" className="icon-btn small" title={`Forget ${entry.user} on ${host}`} aria-label={`Forget ${what}`} onClick={onForget}>
				<X size={13} />
			</button>
		</li>
	);
}

/** The identities of the person's keychain: one click connects with that identity's user name and its password or key. */
function KeychainIdentities({ identities, onOpen, onManage }: Readonly<{ identities: readonly IdentitySummary[]; onOpen(kind: OpenKind, identity: IdentitySummary): void; onManage(): void }>) {
	return (
		<section className="saved-connections keychain-identities" aria-label="Identities from your keychain">
			<span className="label keychain-head">
				<span>From your keychain</span>
				<button type="button" className="link" onClick={onManage}>
					Manage
				</button>
			</span>
			{identities.length === 0 ? (
				<span className="field-hint">No identities yet. Tick “Save as an identity” below after typing a password, or add one under Manage.</span>
			) : (
				<ul>
					{identities.map(identity => {
						const what = `the identity “${identity.label}” (${identity.user}, ${identity.kind === "password" ? "password" : "saved key"})`;
						return (
							<li key={identity.id}>
								<button type="button" className="saved-main" title={`Connect with ${what}`} aria-label={`Connect with ${what}`} onClick={() => onOpen("terminal", identity)}>
									<UserRound size={14} />
									<span className="truncate">{identity.label}</span>
									<span className="saved-how mono truncate">{identity.user}</span>
								</button>
								<button type="button" className="icon-btn small" title={`Open files with ${what}`} aria-label={`Open files with ${what}`} onClick={() => onOpen("files", identity)}>
									<FolderOpen size={13} />
								</button>
							</li>
						);
					})}
				</ul>
			)}
		</section>
	);
}

/** Under a typed password: the choice to keep it, with this user name, as an identity of the keychain. Not ticked by default. */
function SavePassword({ save, onSave, label, placeholder, onLabel }: Readonly<{ save: boolean; onSave(value: boolean): void; label: string; placeholder: string; onLabel(value: string): void }>) {
	const words = keychainWords(useStore(keychainStore, state => state.driver));
	return (
		<>
			<label className="keep-check">
				<input type="checkbox" checked={save} onChange={event => onSave(event.target.checked)} />
				<span>Save as an identity in my keychain</span>
			</label>
			{save && (
				<>
					<input className="input" aria-label="Label of the identity" placeholder={placeholder} value={label} maxLength={64} autoComplete="off" onChange={event => onLabel(event.target.value)} />
					<span className="field-hint">{words.identityHint}</span>
				</>
			)}
		</>
	);
}

/** Under the choice of a login: what that login uses, or the field for what it needs. */
export function LoginNeeds({ login, password, onPassword, onClose }: Readonly<{ login: LoginMethod; password: string; onPassword(value: string): void; onClose(): void }>) {
	// Re-rendered when a key is imported or removed.
	useStore(identityStore);
	useStore(ownKeyStore);
	const signed = useStore(authStore, auth => auth.certificates);
	if (login === "certificate") return <span className="field-hint">The certificate you were given at sign-in. Nothing to type.</span>;
	if (login === "password") {
		return (
			<>
				<input
					className="input"
					type="password"
					aria-label="Password"
					placeholder="Password"
					autoComplete="off"
					value={password}
					onChange={event => onPassword(event.target.value)}
				/>
				<span className="field-hint">Goes to the server inside the SSH connection and is not kept. Leave it empty to be asked while connecting.</span>
			</>
		);
	}
	const { info } = keyFor("key");
	if (!info) return <span className="field-hint">You are asked for your private key when you connect.</span>;
	return (
		<span className="field-hint">
			<span className="mono">
				{keyTypeLabel(info.keyType)} · {shortFingerprint(info.fingerprint, 6)}
			</span>
			{/* Where the page's identity is the signed certificate, this is the only place the person's own key shows. */}
			{signed && (
				<>
					{" · "}
					<button
						type="button"
						className="link"
						onClick={() => {
							onClose();
							openIdentityDialog();
						}}
					>
						Replace
					</button>
					{" · "}
					<button type="button" className="link" onClick={clearOwnKey}>
						Forget
					</button>
				</>
			)}
		</span>
	);
}

function readyText(mock: boolean): string {
	return mock ? "Mock SSH client" : "SSH client ready";
}

/** What the keychain's button says beside its name. */
const KEYCHAIN_STATE: Readonly<Record<string, string>> = { available: "Open", locked: "Locked", setup: "Set up", unsupported: "Unavailable here" };

/**
 * The keychain, named in words above the bottom bar, where there is one (Vault, or a browser keychain to set up or
 * unlock): the bottom bar's icon alone was easy to miss. In the phone layout's drawer too.
 */
function KeychainEntry() {
	const status = useStore(keychainStore, state => (keychainShown(state) ? state.status : null));
	if (status === null) return null;
	return (
		<button type="button" className="btn keychain-entry" onClick={openKeychain} title="Keychain: your saved keys and identities">
			<Vault size={14} aria-hidden="true" />
			{/* Its name is what it says: "Keychain", then its state ("Keychain Locked"). */}
			<span className="truncate">Keychain</span> <span className="keychain-entry-state">{KEYCHAIN_STATE[status] ?? ""}</span>
		</button>
	);
}

function SidebarFoot() {
	const engine = useStore(engineStore);
	// Shown only to someone who has a keychain (Vault said so after sign-in), or a browser keychain to set up or unlock.
	const keychain = useStore(keychainStore, keychainShown);
	return (
		<footer className="sidebar-foot">
			{engine.status === "error" ? (
				<button className="engine" data-status="error" onClick={preloadWebSSH} title={`${engine.error ?? ""} Click to try again.`}>
					<CircleAlert size={12} /> <span className="truncate">SSH client failed to load · Retry</span>
				</button>
			) : (
				<button className="engine" data-status={engine.status} onClick={() => openDialog("about")} title="About, versions and how your keys are handled">
					{engine.status === "ready" ? <span className="dot" data-status="connected" /> : <LoaderCircle size={12} className="spin" />}
					<span className="truncate">{engine.status === "ready" ? readyText(engine.mock) : "Loading SSH client…"}</span>
				</button>
			)}
			{keychain && (
				<button className="icon-btn small" onClick={openKeychain} title="Keychain: your saved keys and identities" aria-label="Open keychain">
					<Vault size={13} />
				</button>
			)}
			<button className="icon-btn small" onClick={() => openDialog("shortcuts")} title="Keyboard shortcuts" aria-label="Keyboard shortcuts">
				<CircleHelp size={13} />
			</button>
			<button className="icon-btn small" onClick={() => openDialog("settings")} title="Settings" aria-label="Settings">
				<Settings size={13} />
			</button>
		</footer>
	);
}
