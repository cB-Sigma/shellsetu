import { KeyRound, LoaderCircle, Lock, Pencil, Plus, RectangleEllipsis, ShieldAlert, Trash2, UserRound, Vault, X } from "lucide-react";
import { useEffect, useId, useState } from "react";
import { authStore } from "../../auth/signIn";
import { identitiesUsing, keyOf, LIMITS, type EntryKind, type IdentitySummary, type KeychainIndex, type KeySummary } from "../../keychain/model";
import { identityDeleteQuestion, keyDeleteQuestion } from "../../keychain/questions";
import { deleteEntry, deleteOrphans, keychainErrorText, keychainStore, refreshKeychain, renameEntry, saveIdentity, touchKeychain } from "../../keychain/store";
import { keychainWords } from "../../keychain/words";
import { BackupReminder, ImportForm, LocalTools, LocalWarnings, LockedBody, SetupForm } from "./LocalKeychain";
import { connectionsTick, savedConnections, serversUsing } from "../../lib/connections";
import { isLabel } from "../../lib/identityRef";
import { isValidUser } from "../../lib/prefs";
import { useStore } from "../../lib/store";
import { keyTypeLabel } from "../../ssh/identity";
import { closeDialog, confirm, openIdentityDialog, prompt, toast } from "../../ui";
import { Dialog } from "../Dialog";

type Mode = "list" | "identity" | "import";

/**
 * The person's keychain: the keys and identities kept in their own folder in Vault, or encrypted in this browser. It
 * lists what there is (labels, user names, key types and fingerprints; a key's text or a password is never read for
 * it), and adds, renames and deletes. With Vault every action is one visit to Vault. A browser keychain is made here,
 * unlocked here when it is locked, and locked, exported and imported from here.
 */
export function KeychainDialog() {
	const titleId = useId();
	const { status, driver, problem } = useStore(keychainStore);
	// Said once after the browser keychain was made: export a backup.
	const [made, setMade] = useState(false);
	// A keychain that is gone (signed out, or Vault says no now) takes its panel with it.
	useEffect(() => {
		if (status === "off" || status === "checking") closeDialog();
	}, [status]);
	if (status === "available") return <UnlockedKeychain titleId={titleId} local={driver === "local"} made={made} />;
	return (
		<Dialog onClose={closeDialog} labelledBy={titleId} width={600} className="keychain">
			<KeychainHead titleId={titleId} intro={keychainWords(driver).panelIntro} />
			{status === "setup" && <SetupForm onMade={() => setMade(true)} />}
			{status === "locked" && <LockedBody />}
			{status === "unsupported" && <UnsupportedBody problem={problem ?? ""} />}
		</Dialog>
	);
}

/** The relay chose the browser keychain and this browser cannot keep one: why, instead of no keychain at all. */
function UnsupportedBody({ problem }: Readonly<{ problem: string }>) {
	return (
		<div className="dialog-body keychain-body">
			<output className="notice" data-tone="warning">
				<ShieldAlert size={14} />
				<span>{problem}</span>
			</output>
		</div>
	);
}

function KeychainHead({ titleId, intro }: Readonly<{ titleId: string; intro: string }>) {
	return (
		<div className="dialog-head">
			<div className="dialog-icon">
				<Vault size={18} />
			</div>
			<div className="grow">
				<h2 id={titleId}>Keychain</h2>
				<p>{intro}</p>
			</div>
			<button className="icon-btn" onClick={closeDialog} aria-label="Close keychain">
				<X size={16} />
			</button>
		</div>
	);
}

function UnlockedKeychain({ titleId, local, made }: Readonly<{ titleId: string; local: boolean; made: boolean }>) {
	const { index, orphans, driver } = useStore(keychainStore);
	const [mode, setMode] = useState<Mode>("list");
	// Read again each time the panel opens (another tab or another browser may have changed it), and on "Try again".
	const [attempt, setAttempt] = useState(0);
	const [read, setRead] = useState<{ attempt: number; problem: string | null }>({ attempt: -1, problem: null });
	const loading = read.attempt !== attempt;
	const problem = loading ? null : read.problem;
	const load = () => setAttempt(count => count + 1);
	useEffect(() => {
		let showing = true;
		refreshKeychain().then(
			() => showing && setRead({ attempt, problem: null }),
			(error: unknown) => showing && setRead({ attempt, problem: keychainErrorText(error) }),
		);
		return () => {
			showing = false;
		};
	}, [attempt]);
	// The keyboard follows what the panel shows: the form's first field, and back in the list its main button.
	useEffect(() => {
		document.querySelector<HTMLElement>("dialog.keychain [data-autofocus]")?.focus();
	}, [mode]);
	return (
		<Dialog onClose={closeDialog} labelledBy={titleId} width={600} className="keychain" onInput={touchKeychain}>
			<KeychainHead titleId={titleId} intro={keychainWords(driver).panelIntro} />
			{mode === "identity" && <IdentityForm index={index} onDone={() => setMode("list")} />}
			{mode === "import" && <ImportForm onDone={() => setMode("list")} />}
			{mode === "list" && (
				<>
					<div className="dialog-body keychain-body">
						{local && <LocalTools onImport={() => setMode("import")} />}
						{local && made && <BackupReminder />}
						{problem && (
							<div className="notice" data-tone="error" role="alert">
								<ShieldAlert size={14} />
								<span>
									{problem}{" "}
									<button type="button" className="link" onClick={load}>
										Try again
									</button>
								</span>
							</div>
						)}
						{orphans.length > 0 && <Leftovers count={orphans.length} place={keychainWords(driver).place} />}
						<Identities index={index} />
						<Keys index={index} />
						{local && (
							<details className="keychain-limits">
								<summary>What this keychain cannot do</summary>
								<LocalWarnings />
							</details>
						)}
					</div>
					<div className="dialog-foot">
						<span className="grow keychain-status">
							{loading && (
								<output className="checking">
									<LoaderCircle size={14} className="spin" /> Reading your keychain…
								</output>
							)}
						</span>
						<button className="btn" onClick={() => openIdentityDialog({ saveOnly: true })}>
							<Plus size={14} /> Add key
						</button>
						<button className="btn primary" data-autofocus onClick={() => setMode("identity")}>
							<Plus size={14} /> New identity
						</button>
					</div>
				</>
			)}
		</Dialog>
	);
}

/** Runs a keychain action for a button, and says so when it fails. */
function act(action: () => Promise<void>, done: string): void {
	action().then(
		() => toast(done, "ok"),
		(error: unknown) => toast(keychainErrorText(error), "error"),
	);
}

/** What an interrupted save or delete left in the folder without a line in the list. */
function Leftovers({ count, place }: Readonly<{ count: number; place: string }>) {
	return (
		<div className="notice" data-tone="warning">
			<ShieldAlert size={14} />
			<span>
				{count === 1 ? `1 entry in ${place} is` : `${count} entries in ${place} are`} not in this list: a save or a delete that did not finish.{" "}
				<button type="button" className="link" onClick={() => act(deleteOrphans, "Leftover entries removed")}>
					Remove {count === 1 ? "it" : "them"}
				</button>
			</span>
		</div>
	);
}

function renameQuestion(kind: EntryKind, entry: { id: string; label: string }): void {
	void prompt({
		title: kind === "keys" ? "Rename key" : "Rename identity",
		label: "Label",
		initial: entry.label,
		confirmLabel: "Rename",
		submit: async value => {
			if (!isLabel(value)) throw new Error("A label is 1 to 64 characters.");
			if (value !== entry.label) await renameEntry(kind, entry.id, value);
		},
	});
}

/** How an identity logs in, in a few words. */
function howText(index: KeychainIndex, identity: IdentitySummary): string {
	if (identity.kind === "password") return "Password";
	const key = keyOf(index, identity);
	return key ? `Key “${key.label}”` : "Key that is no longer in the keychain";
}

function Identities({ index }: Readonly<{ index: KeychainIndex }>) {
	// Which saved connections use an identity is read from this browser's list, for whoever is signed in.
	useStore(connectionsTick);
	useStore(authStore, auth => auth.user);
	const connections = savedConnections();

	const remove = async (identity: IdentitySummary) => {
		const yes = await confirm({ ...identityDeleteQuestion(identity, serversUsing(connections, identity.id), keychainStore.get().driver ?? "vault"), confirmLabel: "Delete identity", danger: true });
		if (yes) act(() => deleteEntry("identities", identity.id), "Identity deleted");
	};

	return (
		<section aria-label="Identities">
			<h3>
				Identities <span className="count">{index.identities.length}</span>
			</h3>
			{index.identities.length === 0 ? (
				<p className="keychain-empty">No identities yet. An identity is a user name with a password or one of your saved keys: choose it in “Connect as…” and the server opens without typing either.</p>
			) : (
				<ul className="keychain-list">
					{index.identities.map(identity => {
						const servers = serversUsing(connections, identity.id);
						const broken = identity.kind === "key" && !keyOf(index, identity);
						return (
							<li key={identity.id} className="keychain-row" data-kind="identity">
								<span className="keychain-icon">{identity.kind === "password" ? <RectangleEllipsis size={15} /> : <UserRound size={15} />}</span>
								<div className="keychain-text">
									<strong className="truncate">{identity.label}</strong>
									<span className="truncate" data-tone={broken ? "error" : undefined}>
										<span className="mono">{identity.user}</span> · {howText(index, identity)}
									</span>
									<small className="truncate">{servers.length > 0 ? `Used by your saved connections to ${servers.join(", ")}` : "Not used by a saved connection in this browser"}</small>
								</div>
								<button className="icon-btn small" onClick={() => renameQuestion("identities", identity)} title="Rename" aria-label={`Rename identity ${identity.label}`}>
									<Pencil size={13} />
								</button>
								<button className="icon-btn small" onClick={() => void remove(identity)} title="Delete" aria-label={`Delete identity ${identity.label}`}>
									<Trash2 size={13} />
								</button>
							</li>
						);
					})}
				</ul>
			)}
		</section>
	);
}

function Keys({ index }: Readonly<{ index: KeychainIndex }>) {
	const remove = async (key: KeySummary) => {
		const question = keyDeleteQuestion(key, identitiesUsing(index, key.id), keychainStore.get().driver ?? "vault");
		const yes = await confirm({ ...question, confirmLabel: "Delete key", danger: true });
		if (yes) act(() => deleteEntry("keys", key.id), "Key deleted");
	};

	return (
		<section aria-label="Keys">
			<h3>
				Keys <span className="count">{index.keys.length}</span>
			</h3>
			{index.keys.length === 0 ? (
				<p className="keychain-empty">No keys yet. A saved key is kept exactly as you import it: one with a passphrase stays encrypted, and the passphrase is asked for when the key is used.</p>
			) : (
				<ul className="keychain-list">
					{index.keys.map(key => {
						const users = identitiesUsing(index, key.id).length;
						return (
							<li key={key.id} className="keychain-row" data-kind="key">
								<span className="keychain-icon">
									<KeyRound size={15} />
								</span>
								<div className="keychain-text">
									<strong className="truncate">{key.label}</strong>
									<span className="truncate">
										{keyTypeLabel(key.type)} · <span className="mono fp">{key.fingerprint}</span>
									</span>
									<small className="keychain-facts">
										{key.certificate && <span className="chip">with certificate</span>}
										{key.encrypted && (
											<span className="chip">
												<Lock size={10} /> passphrase asked at use
											</span>
										)}
										<span>{usedBy(users)}</span>
									</small>
								</div>
								<button className="icon-btn small" onClick={() => renameQuestion("keys", key)} title="Rename" aria-label={`Rename key ${key.label}`}>
									<Pencil size={13} />
								</button>
								<button className="icon-btn small" onClick={() => void remove(key)} title="Delete" aria-label={`Delete key ${key.label}`}>
									<Trash2 size={13} />
								</button>
							</li>
						);
					})}
				</ul>
			)}
		</section>
	);
}

/** A new identity: a label, a user name, and a password or one of the saved keys. */
function IdentityForm({ index, onDone }: Readonly<{ index: KeychainIndex; onDone(): void }>) {
	const labelId = useId();
	const userId = useId();
	const secretId = useId();
	const kindName = useId();
	const [label, setLabel] = useState("");
	const [user, setUser] = useState("");
	const [kind, setKind] = useState<"password" | "key">("password");
	const [password, setPassword] = useState("");
	const [key, setKey] = useState(index.keys[0]?.id ?? "");
	const [busy, setBusy] = useState(false);
	const [error, setError] = useState<string | null>(null);
	const full = index.identities.length >= LIMITS.identities;
	const ready = isLabel(label.trim()) && isValidUser(user) && (kind === "password" ? password !== "" : key !== "") && !full;

	const submit = (event: React.FormEvent) => {
		event.preventDefault();
		if (!ready || busy) return;
		setBusy(true);
		setError(null);
		const base = { label: label.trim(), user };
		saveIdentity(kind === "password" ? { ...base, password } : { ...base, key }).then(
			() => {
				toast("Identity saved in your keychain", "ok");
				onDone();
			},
			(reason: unknown) => {
				setBusy(false);
				setError(keychainErrorText(reason));
			},
		);
	};

	return (
		<form onSubmit={submit} style={{ display: "contents" }}>
			<div className="dialog-body keychain-body">
				<div className="field">
					<label htmlFor={labelId}>Label</label>
					<input id={labelId} className="input" data-autofocus="" value={label} maxLength={64} autoComplete="off" placeholder="Database servers" onChange={event => setLabel(event.target.value)} />
				</div>
				<div className="field">
					<label htmlFor={userId}>User name on the server</label>
					<input id={userId} className="input mono" value={user} spellCheck={false} autoComplete="off" autoCapitalize="off" placeholder="deploy" aria-invalid={(user !== "" && !isValidUser(user)) || undefined} onChange={event => setUser(event.target.value.trim())} />
				</div>
				<div className="field">
					<span className="label">Logs in with</span>
					<div className="segmented" role="radiogroup" aria-label="Logs in with">
						{(["password", "key"] as const).map(option => (
							<label key={option} data-checked={option === kind || undefined}>
								<input type="radio" className="sr-only" name={kindName} value={option} checked={option === kind} onChange={() => setKind(option)} />
								{option === "password" ? "A password" : "A saved key"}
							</label>
						))}
					</div>
				</div>
				{kind === "password" ? (
					<div className="field">
						<label htmlFor={secretId}>Password</label>
						<input id={secretId} className="input" type="password" autoComplete="off" value={password} onChange={event => setPassword(event.target.value)} />
						<span className="field-hint">{keychainWords(keychainStore.get().driver).passwordHint}</span>
					</div>
				) : (
					<div className="field">
						<label htmlFor={secretId}>Key</label>
						{index.keys.length === 0 ? (
							<span className="field-hint">There is no saved key yet. Go back and add one first.</span>
						) : (
							<select id={secretId} className="input select" value={key} onChange={event => setKey(event.target.value)}>
								{index.keys.map(saved => (
									<option key={saved.id} value={saved.id}>
										{saved.label} ({keyTypeLabel(saved.type)})
									</option>
								))}
							</select>
						)}
					</div>
				)}
				{full && <span className="field-error">A keychain holds {LIMITS.identities} identities at most. Delete one first.</span>}
				{error && (
					<span className="field-error" role="alert">
						{error}
					</span>
				)}
			</div>
			<div className="dialog-foot">
				<span className="grow" />
				<button type="button" className="btn" onClick={onDone}>
					Cancel
				</button>
				<button type="submit" className="btn primary" disabled={!ready || busy}>
					{busy ? "Saving…" : "Save identity"}
				</button>
			</div>
		</form>
	);
}

/** How many identities log in with a key, in words. */
function usedBy(users: number): string {
	if (users === 0) return "Not used by an identity";
	return users === 1 ? "Used by 1 identity" : `Used by ${users} identities`;
}
