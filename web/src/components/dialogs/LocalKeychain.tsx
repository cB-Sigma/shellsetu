/**
 * The browser keychain's own parts of the interface: making it (a passphrase, twice, after its limits are said),
 * unlocking it (here, in the keychain panel, in "Provide from Keychain" and before a connection that needs it),
 * locking it, and its backup. The passphrase is component state while it is typed and goes nowhere but to the key
 * derivation; it is never stored, and the fields are emptied once it has been used.
 */
import { Download, FileUp, Lock, ShieldAlert, Trash2, TriangleAlert } from "lucide-react";
import { useId, useState, type ReactNode } from "react";
import { BACKUP_EXTENSION, MAX_BACKUP_BYTES } from "../../keychain/drivers/local/backup";
import { passphraseProblem, PASSPHRASE } from "../../keychain/drivers/local/crypto";
import { deleteLocalKeychain, exportKeychain, importKeychain, keychainErrorText, lockKeychain, setupKeychain, unlockKeychain } from "../../keychain/store";
import { LOCAL_WARNINGS } from "../../keychain/words";
import { confirm, downloadText, toast } from "../../ui";

/** Lets the page draw "working" before the key derivation, which holds the page's thread for a moment. */
function painted(): Promise<void> {
	return new Promise(resolve => setTimeout(resolve, 30));
}

/** What the browser keychain cannot do, said plainly. */
export function LocalWarnings({ intro }: Readonly<{ intro?: ReactNode }>) {
	return (
		<div className="notice" data-tone="warning">
			<TriangleAlert size={14} />
			<div>
				{intro}
				<ul className="keychain-warnings">
					{LOCAL_WARNINGS.map(warning => (
						<li key={warning}>{warning}</li>
					))}
				</ul>
			</div>
		</div>
	);
}

/**
 * A hidden field for a passphrase, with its label. Never offered to the browser's or an extension's password manager:
 * on a shared browser profile a saved passphrase would be filled in for the next person, and the keychain with it.
 */
function PassphraseField({ id, label, value, onChange, autoFocus }: Readonly<{ id: string; label: string; value: string; onChange(value: string): void; autoFocus?: boolean }>) {
	return (
		<div className="field">
			<label htmlFor={id}>{label}</label>
			<input id={id} className="input" type="password" value={value} maxLength={PASSPHRASE.max} autoComplete="off" data-lpignore="true" data-1p-ignore="" data-bwignore="" spellCheck={false} data-autofocus={autoFocus ? "" : undefined} onChange={event => onChange(event.target.value)} />
		</div>
	);
}

/** Making the browser keychain. */
export function SetupForm({ onMade }: Readonly<{ onMade(): void }>) {
	const firstId = useId();
	const secondId = useId();
	const [first, setFirst] = useState("");
	const [second, setSecond] = useState("");
	const [busy, setBusy] = useState(false);
	const [problem, setProblem] = useState<string | null>(null);
	const weak = first ? passphraseProblem(first) : null;
	const ready = first !== "" && !weak && first === second;

	const submit = async (event: React.FormEvent) => {
		event.preventDefault();
		if (!ready || busy) return;
		setBusy(true);
		setProblem(null);
		await painted();
		try {
			await setupKeychain(first);
			setFirst("");
			setSecond("");
			onMade();
		} catch (error) {
			setProblem(keychainErrorText(error));
		} finally {
			setBusy(false);
		}
	};

	return (
		<form onSubmit={event => void submit(event)} style={{ display: "contents" }}>
			<div className="dialog-body keychain-body">
				<p>Keep keys and passwords in this browser, encrypted with a passphrase only you know, to log in to servers without typing them.</p>
				<LocalWarnings />
				<PassphraseField id={firstId} label="Passphrase" value={first} onChange={setFirst} autoFocus />
				<PassphraseField id={secondId} label="The same passphrase again" value={second} onChange={setSecond} />
				{weak && <span className="field-hint">{weak}</span>}
				{!weak && second !== "" && first !== second && <span className="field-hint">The two passphrases differ.</span>}
				{problem && (
					<span className="field-error" role="alert">
						{problem}
					</span>
				)}
			</div>
			<div className="dialog-foot">
				<span className="grow keychain-status">{busy && <output className="checking">Making your keychain…</output>}</span>
				<button type="submit" className="btn primary" disabled={!ready || busy}>
					Create keychain
				</button>
			</div>
		</form>
	);
}

/**
 * Unlocking: one passphrase field. `onUnlocked` runs once the keychain is open. Used by the panel and by the picker,
 * whose keystrokes go to this field, never to the terminal.
 */
export function UnlockForm({ onUnlocked, foot }: Readonly<{ onUnlocked?(): void; foot?: ReactNode }>) {
	const fieldId = useId();
	const [passphrase, setPassphrase] = useState("");
	const [busy, setBusy] = useState(false);
	const [problem, setProblem] = useState<string | null>(null);

	const submit = async (event: React.FormEvent) => {
		event.preventDefault();
		// The picker's form sits in a dialog that also listens for Enter: this one is the form's.
		event.stopPropagation();
		if (!passphrase || busy) return;
		setBusy(true);
		setProblem(null);
		await painted();
		try {
			await unlockKeychain(passphrase);
			setPassphrase("");
			onUnlocked?.();
		} catch (error) {
			setProblem(keychainErrorText(error));
		} finally {
			setBusy(false);
		}
	};

	return (
		<form className="keychain-unlock" onSubmit={event => void submit(event)}>
			<PassphraseField id={fieldId} label="Keychain passphrase" value={passphrase} onChange={setPassphrase} autoFocus />
			{problem && (
				<span className="field-error" role="alert">
					{problem}
				</span>
			)}
			<div className="keychain-unlock-actions">
				<span className="grow">{busy ? <output className="checking">Unlocking…</output> : foot}</span>
				<button type="submit" className="btn primary" disabled={!passphrase || busy}>
					<Lock size={14} /> Unlock
				</button>
			</div>
		</form>
	);
}

/** Deletes the browser keychain after asking, `body` saying what is lost. */
async function askToDelete(body: string): Promise<void> {
	const yes = await confirm({ title: "Delete the keychain in this browser?", body, confirmLabel: "Delete keychain", danger: true });
	if (!yes) return;
	deleteLocalKeychain().then(
		() => toast("Keychain deleted from this browser", "ok"),
		(error: unknown) => toast(keychainErrorText(error), "error"),
	);
}

/** The panel while locked: unlock, or (the passphrase forgotten) delete the keychain and start again. */
export function LockedBody() {
	const forget = () => askToDelete("Everything in it is deleted for good: without its passphrase nobody can open it. A backup you exported can be imported into a new keychain, with that backup's passphrase.");
	return (
		<div className="dialog-body keychain-body">
			<p>Your keychain is locked in this tab. Its passphrase unlocks it here until it locks again: after a while without use, when you lock it, or when this page is closed.</p>
			<UnlockForm
				foot={
					<button type="button" className="link" onClick={() => void forget()}>
						Forgot the passphrase?
					</button>
				}
			/>
		</div>
	);
}

/** Today's date for a file name. */
function stamp(): string {
	return new Date().toISOString().slice(0, 10);
}

/** Lock now, and the backup, above the list of an unlocked browser keychain. */
export function LocalTools({ onImport }: Readonly<{ onImport(): void }>) {
	const exportNow = () => {
		exportKeychain().then(
			text => {
				downloadText(text, `shellsetu-keychain-${stamp()}${BACKUP_EXTENSION}`);
				toast("Backup saved: it opens with your keychain's passphrase", "ok");
			},
			(error: unknown) => toast(keychainErrorText(error), "error"),
		);
	};
	return (
		<div className="keychain-tools">
			<button type="button" className="btn small" onClick={lockKeychain}>
				<Lock size={13} /> Lock now
			</button>
			<button type="button" className="btn small" onClick={exportNow}>
				<Download size={13} /> Export backup
			</button>
			<button type="button" className="btn small" onClick={onImport}>
				<FileUp size={13} /> Import backup
			</button>
			<span className="grow" />
			<DeleteKeychainButton />
		</div>
	);
}

/** Said once, right after the keychain was made. */
export function BackupReminder() {
	return (
		<div className="notice" data-tone="warning">
			<ShieldAlert size={14} />
			<span>Export a backup now and keep it somewhere safe: clearing this site's data, or Safari's 7-day limit, deletes the keychain.</span>
		</div>
	);
}

/** Adding a backup's keys and identities: the file, and that file's passphrase. */
export function ImportForm({ onDone }: Readonly<{ onDone(): void }>) {
	const fileId = useId();
	const passId = useId();
	const [text, setText] = useState<string | null>(null);
	const [passphrase, setPassphrase] = useState("");
	const [busy, setBusy] = useState(false);
	const [problem, setProblem] = useState<string | null>(null);

	const read = async (file: File | undefined) => {
		setText(null);
		setProblem(null);
		if (!file) return;
		if (file.size > MAX_BACKUP_BYTES) return setProblem("This file is too large to be a keychain backup.");
		setText(await file.text());
	};

	const submit = async (event: React.FormEvent) => {
		event.preventDefault();
		if (text === null || !passphrase || busy) return;
		setBusy(true);
		setProblem(null);
		await painted();
		try {
			const result = await importKeychain(text, passphrase);
			const skipped = result.skipped ? `, ${result.skipped} left out (damaged)` : "";
			toast(`Imported ${result.keys} ${result.keys === 1 ? "key" : "keys"} and ${result.identities} ${result.identities === 1 ? "identity" : "identities"}${skipped}`, "ok");
			setPassphrase("");
			onDone();
		} catch (error) {
			setProblem(keychainErrorText(error));
		} finally {
			setBusy(false);
		}
	};

	return (
		<form onSubmit={event => void submit(event)} style={{ display: "contents" }}>
			<div className="dialog-body keychain-body">
				<p>Adds the keys and identities of a backup to this keychain. A label that is taken gets a number; nothing here is replaced.</p>
				<div className="field">
					<label htmlFor={fileId}>Backup file</label>
					<input id={fileId} className="input" type="file" accept={`${BACKUP_EXTENSION},application/json`} data-autofocus="" onChange={event => void read(event.target.files?.[0])} />
				</div>
				<PassphraseField id={passId} label="The backup's passphrase" value={passphrase} onChange={setPassphrase} />
				{problem && (
					<span className="field-error" role="alert">
						{problem}
					</span>
				)}
			</div>
			<div className="dialog-foot">
				<span className="grow keychain-status">{busy && <output className="checking">Importing…</output>}</span>
				<button type="button" className="btn" onClick={onDone}>
					Cancel
				</button>
				<button type="submit" className="btn primary" disabled={text === null || !passphrase || busy}>
					Import
				</button>
			</div>
		</form>
	);
}

/** The panel's button to delete an unlocked browser keychain entirely. */
export function DeleteKeychainButton() {
	const remove = () => askToDelete("Every key and identity in it is deleted for good. Export a backup first if you may want them again.");
	return (
		<button type="button" className="btn small ghost" onClick={() => void remove()}>
			<Trash2 size={13} /> Delete keychain
		</button>
	);
}
