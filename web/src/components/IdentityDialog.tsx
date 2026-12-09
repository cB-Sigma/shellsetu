import { BadgeCheck, FileKey2, KeyRound, LoaderCircle, Lock, ShieldAlert, X } from "lucide-react";
import { useId, useRef, useState } from "react";
import { keyTextProblem } from "../keychain/model";
import { keychainErrorText, keychainStore, saveKey, touchKeychain } from "../keychain/store";
import { keychainWords, type KeychainWords } from "../keychain/words";
import { useNow } from "../lib/hooks";
import { isLabel } from "../lib/identityRef";
import { useStore } from "../lib/store";
import type { Identity, IdentityInfo } from "../ssh/api";
import { describeError, toSSHError } from "../ssh/errors";
import { certificateState, classifyKeyText, expiryLabel, expiryTone, keyTypeLabel } from "../ssh/identity";
import { importKey } from "../ssh/login";
import { isMock, loadWebSSH } from "../ssh/loader";
import { connectRestored, sessionsStore } from "../ssh/sessions";
import { closeIdentityDialog, connectTo, retryAfterImport, retryWith, toast, type IdentityDialogState } from "../ui";
import { Dialog } from "./Dialog";

interface Slot {
	text: string;
	/** File name, or "pasted". */
	source: string;
}

type Check = { status: "idle" } | { status: "checking" } | { status: "passphrase"; wrong: boolean } | { status: "ok"; info: IdentityInfo } | { status: "error"; message: string };

const MAX_FILE_BYTES = 64 * 1024;

export function IdentityDialog({ state }: Readonly<{ state: IdentityDialogState }>) {
	const titleId = useId();
	const passId = useId();
	const saveId = useId();
	const saveLabelId = useId();
	// Saving in the keychain is offered only to someone who has one, and is never the default.
	const keychain = useStore(keychainStore, keychainState => keychainState.status === "available");
	const words = keychainWords(useStore(keychainStore, keychainState => keychainState.driver));
	const [save, setSave] = useState(state.saveOnly === true);
	const [saveLabel, setSaveLabel] = useState("");
	const [saving, setSaving] = useState(false);
	const [key, setKey] = useState<Slot | null>(null);
	const [certificate, setCertificate] = useState<Slot | null>(null);
	const [passphrase, setPassphrase] = useState("");
	const [check, setCheck] = useState<Check>({ status: "idle" });
	const [problem, setProblem] = useState<string | null>(null);
	const [dragging, setDragging] = useState(false);
	const request = useRef(0);
	const keyInput = useRef<HTMLInputElement>(null);
	const certInput = useRef<HTMLInputElement>(null);
	const dragDepth = useRef(0);

	/** Asks the SSH client what this key and certificate are, without connecting. */
	const inspect = (nextKey: Slot | null, nextCertificate: Slot | null, pass: string) => {
		const id = ++request.current;
		if (!nextKey) return setCheck({ status: "idle" });
		setCheck({ status: "checking" });
		const identity: Identity = { privateKey: nextKey.text, certificate: nextCertificate?.text || undefined, passphrase: pass || undefined };
		loadWebSSH()
			.then(client => client.inspectIdentity(identity))
			.then(
				info => id === request.current && setCheck({ status: "ok", info }),
				(reason: unknown) => {
					if (id !== request.current) return;
					const error = toSSHError(reason);
					if (error.code === "passphrase_required") setCheck({ status: "passphrase", wrong: false });
					else if (error.code === "bad_passphrase") setCheck({ status: "passphrase", wrong: true });
					else if (error.code === "bad_identity") setCheck({ status: "error", message: describeError(error).detail });
					else setCheck({ status: "error", message: error.message || describeError(error).detail });
				},
			);
	};

	const accept = (text: string, source: string, into?: "key" | "certificate"): void => {
		const kind = classifyKeyText(text);
		setProblem(null);
		if (kind === "private_key" && into !== "certificate") {
			const slot = { text: text.trim() + "\n", source };
			setKey(slot);
			setPassphrase("");
			inspect(slot, certificate, "");
		} else if (kind === "certificate" && into !== "key") {
			const slot = { text: text.trim() + "\n", source };
			setCertificate(slot);
			inspect(key, slot, passphrase);
		} else if (kind === "public_key") {
			setProblem(`${source === "pasted" ? "That" : source} is a public key. The certificate is the file ending in -cert.pub.`);
		} else if (kind === "private_key") {
			setProblem("That is a private key, not a certificate.");
		} else if (kind === "certificate") {
			setProblem("That is a certificate, not a private key.");
		} else {
			setProblem(`${source === "pasted" ? "The pasted text" : source} is not an SSH private key or certificate.`);
		}
	};

	const acceptFiles = async (files: Iterable<File>, into?: "key" | "certificate") => {
		for (const file of files) {
			if (file.size > MAX_FILE_BYTES) {
				setProblem(`${file.name} is too large to be a key or certificate.`);
				continue;
			}
			accept(await file.text(), file.name, into); // NOSONAR: files are read in the order picked; each one can change where the next is filed
		}
	};

	const paste = async (into: "key" | "certificate") => {
		try {
			accept(await navigator.clipboard.readText(), "pasted", into);
		} catch {
			setProblem(`The browser did not allow reading the clipboard. Click here and press ${navigator.platform.includes("Mac") ? "⌘V" : "Ctrl+V"} instead.`);
		}
	};

	const wantsSave = keychain && (save || state.saveOnly === true);
	const label = saveLabel.trim() || defaultKeyLabel(key);

	/** Puts the key, as it was imported, into the person's keychain. The passphrase is not part of it. */
	const saveToKeychain = async (info: IdentityInfo, slot: Slot): Promise<boolean> => {
		const text = certificate?.text || undefined;
		const tooMuch = keyTextProblem(slot.text, text);
		if (tooMuch || !isLabel(label)) {
			setProblem(tooMuch ?? "Give the key a label of 1 to 64 characters.");
			return false;
		}
		setSaving(true);
		try {
			await saveKey({ label, privateKey: slot.text, certificate: text, type: info.keyType, fingerprint: info.fingerprint, encrypted: passphrase !== "" });
			toast(`Key “${label}” saved in your keychain`, "ok");
			return true;
		} catch (error) {
			setProblem(keychainErrorText(error));
			return false;
		} finally {
			setSaving(false);
		}
	};

	const use = async () => {
		if (check.status !== "ok" || !key || saving) return;
		// A key that could not be saved keeps the dialog open with the reason; nothing is lost, and unticking the box
		// uses the key without saving it.
		if (wantsSave && !(await saveToKeychain(check.info, key))) return;
		if (state.saveOnly) return closeIdentityDialog();
		importKey({ privateKey: key.text, certificate: certificate?.text || undefined, passphrase: passphrase || undefined }, check.info);
		closeIdentityDialog();
		if (state.pending) connectTo(state.pending.target, state.pending);
		if (state.reconnectRestored) connectRestored();
		if (state.retry) retryAfterImport(state.retry);
	};

	/** The other way in, for the connection this dialog was opened for: no key, the password is asked for while connecting. */
	const usePassword = () => {
		closeIdentityDialog();
		if (state.pending) connectTo(state.pending.target, { ...state.pending, login: "password" });
		const waiting = state.retry ? sessionsStore.get().sessions.find(session => session.id === state.retry) : undefined;
		if (waiting) retryWith(waiting, waiting.state.user, "password");
	};

	const demo = async (ttlSeconds: number) => {
		if (!import.meta.env.DEV) return;
		const { demoIdentityFiles } = await import("../ssh/mock");
		const files = demoIdentityFiles({ ttlSeconds });
		const keySlot = { text: files.privateKey, source: "id_ed25519" };
		const certSlot = files.certificate ? { text: files.certificate, source: "id_ed25519-cert.pub" } : null;
		setKey(keySlot);
		setCertificate(certSlot);
		setProblem(null);
		inspect(keySlot, certSlot, "");
	};

	return (
		<Dialog onClose={closeIdentityDialog} labelledBy={titleId} width={520} className="identity-dialog" onInput={touchKeychain}>
			<div className="dialog-head">
				<div className="dialog-icon">
					<FileKey2 size={18} />
				</div>
				<div className="grow">
					<h2 id={titleId}>{state.saveOnly ? "Add a key to your keychain" : "Import identity"}</h2>
					<p>
						Your SSH private key and its signed certificate, usually <span className="mono">id_ed25519</span> and <span className="mono">id_ed25519-cert.pub</span>.
					</p>
				</div>
				<button className="icon-btn" onClick={closeIdentityDialog} aria-label="Close">
					<X size={16} />
				</button>
			</div>

			<div
				className="dialog-body"
				onPaste={event => {
					if ((event.target as HTMLElement).tagName === "INPUT") return;
					const text = event.clipboardData.getData("text");
					if (text) {
						event.preventDefault();
						accept(text, "pasted");
					}
				}}
				onDragEnter={event => {
					event.preventDefault();
					dragDepth.current++;
					setDragging(true);
				}}
				onDragOver={event => event.preventDefault()}
				onDragLeave={() => {
					if (--dragDepth.current <= 0) {
						dragDepth.current = 0;
						setDragging(false);
					}
				}}
				onDrop={event => {
					event.preventDefault();
					dragDepth.current = 0;
					setDragging(false);
					void acceptFiles(event.dataTransfer.files);
				}}
			>
				{state.reason && (
					<output className="notice" data-tone="warning">
						<ShieldAlert size={14} />
						<span>
							{state.reason === "expired" ? "Your certificate is no longer valid. Import a new one" : "Import your key"}
							<Purpose state={state} />
						</span>
					</output>
				)}

				<div className="slots" data-dragging={dragging || undefined}>
					<SlotRow
						icon={<KeyRound size={15} />}
						label="Private key"
						hint="Drop, paste or choose id_ed25519"
						slot={key}
						onChoose={() => keyInput.current?.click()}
						onPaste={() => paste("key")}
						onClear={() => {
							setKey(null);
							setPassphrase("");
							inspect(null, certificate, "");
						}}
					/>
					<SlotRow
						icon={<BadgeCheck size={15} />}
						label="Certificate"
						hint="Drop, paste or choose id_ed25519-cert.pub"
						slot={certificate}
						onChoose={() => certInput.current?.click()}
						onPaste={() => paste("certificate")}
						onClear={() => {
							setCertificate(null);
							inspect(key, null, passphrase);
						}}
					/>
					{dragging && <div className="slots-drop">Drop the key and certificate here</div>}
					<input ref={keyInput} type="file" hidden onChange={event => void acceptFiles(event.target.files ?? [], "key").then(() => (event.target.value = ""))} />
					<input ref={certInput} type="file" hidden accept=".pub" onChange={event => void acceptFiles(event.target.files ?? [], "certificate").then(() => (event.target.value = ""))} />
				</div>

				{problem && (
					<div className="notice" data-tone="error" role="alert">
						<ShieldAlert size={14} />
						<span>{problem}</span>
					</div>
				)}

				{check.status === "passphrase" && (
					<form
						className="field"
						onSubmit={event => {
							event.preventDefault();
							if (passphrase) inspect(key, certificate, passphrase);
						}}
					>
						<label htmlFor={passId}>Passphrase for this key</label>
						<div className="passphrase-row">
							<input
								id={passId}
								className="input"
								type="password"
								autoFocus // NOSONAR: the passphrase field of the dialog the person just opened
								autoComplete="off"
								value={passphrase}
								aria-invalid={check.wrong || undefined}
								onChange={event => setPassphrase(event.target.value)}
							/>
							<button className="btn" type="submit" disabled={!passphrase}>
								<Lock size={13} /> Unlock
							</button>
						</div>
						{check.wrong ? (
							<span className="field-error" role="alert">
								That passphrase does not unlock this key.
							</span>
						) : (
							<span className="field-hint">The key is encrypted. The passphrase stays in this tab's memory with the key.</span>
						)}
					</form>
				)}

				{check.status === "checking" && (
					<output className="checking">
						<LoaderCircle size={14} className="spin" /> Reading key…
					</output>
				)}

				{check.status === "error" && (
					<div className="notice" data-tone="error" role="alert">
						<ShieldAlert size={14} />
						<span>{check.message}</span>
					</div>
				)}

				{check.status === "ok" && <Preview info={check.info} />}

				{keychain && check.status === "ok" && (
					<div className="keychain-save">
						{!state.saveOnly && (
							<label className="keep-check" htmlFor={saveId}>
								<input id={saveId} type="checkbox" checked={save} onChange={event => setSave(event.target.checked)} />
								<span>Save this key in my keychain</span>
							</label>
						)}
						{wantsSave && (
							<div className="field">
								<label htmlFor={saveLabelId}>Label in the keychain</label>
								<input id={saveLabelId} className="input" value={saveLabel} maxLength={64} autoComplete="off" placeholder={defaultKeyLabel(key)} onChange={event => setSaveLabel(event.target.value)} />
								<span className="field-hint">
									{words.keyHint(passphrase !== "")}
								</span>
							</div>
						)}
					</div>
				)}

				{(state.pending || state.retry) && (
					<p className="dialog-aside">
						No key for this server?{" "}
						<button type="button" className="link" onClick={usePassword}>
							Log in with a password instead
						</button>
					</p>
				)}
			</div>

			<div className="dialog-foot">
				<span className="grow">
					{import.meta.env.DEV && isMock ? (
						<span className="demo-links">
							Mock:{" "}
							<button className="link" type="button" onClick={() => void demo(3600)}>
								demo identity
							</button>
							<button className="link" type="button" onClick={() => void demo(240)}>
								4 min left
							</button>
							<button className="link" type="button" onClick={() => void demo(-180)}>
								expired
							</button>
						</span>
					) : (
						footText(state, wantsSave, words)
					)}
				</span>
				<button className="btn" onClick={closeIdentityDialog}>
					Cancel
				</button>
				<button className="btn primary" disabled={check.status !== "ok" || saving} onClick={() => void use()}>
					{saving ? "Saving…" : acceptLabel(state)}
				</button>
			</div>
		</Dialog>
	);
}

/** What the identity is asked for, ending the sentence the notice starts. */
function Purpose({ state }: Readonly<{ state: IdentityDialogState }>) {
	if (state.pending) {
		return (
			<>
				{" "}
				{state.pending.kind === "files" ? "to open the files on" : "to connect to"} <strong>{state.pending.target.name}</strong>.
			</>
		);
	}
	return <>{state.reconnectRestored ? " to reconnect the tabs that were open." : " to connect."}</>;
}

/** Where the key ends up, said under the dialog. */
function footText(state: IdentityDialogState, saved: boolean, words: KeychainWords): string {
	if (state.saveOnly) return words.savedOnly;
	return saved ? words.keptAndSaved : "Kept in memory only, never stored.";
}

/** What a key is called in the keychain when no label was typed: its file's name. */
function defaultKeyLabel(key: Slot | null): string {
	const name = key && key.source !== "pasted" ? key.source.trim().slice(0, 64) : "";
	return isLabel(name) ? name : "My key";
}

function acceptLabel(state: IdentityDialogState): string {
	if (state.saveOnly) return "Save in my keychain";
	if (state.pending || state.retry) return "Use and connect";
	return state.reconnectRestored ? "Use and reconnect" : "Use identity";
}

function SlotRow(props: Readonly<{ icon: React.ReactNode; label: string; hint: string; slot: Slot | null; onChoose(): void; onPaste(): void; onClear(): void }>) {
	const { slot } = props;
	return (
		<div className="slot" data-filled={slot ? true : undefined}>
			<span className="slot-icon">{props.icon}</span>
			<div className="slot-text">
				<strong>{props.label}</strong>
				<span className={slot ? "mono truncate" : "truncate"}>{slot ? `${slot.source} · ${slot.text.length.toLocaleString()} bytes` : props.hint}</span>
			</div>
			{slot ? (
				<button className="icon-btn" onClick={props.onClear} aria-label={`Remove ${props.label.toLowerCase()}`} title="Remove">
					<X size={14} />
				</button>
			) : (
				<>
					<button className="btn small ghost" type="button" onClick={props.onPaste}>
						Paste
					</button>
					<button className="btn small" type="button" onClick={props.onChoose}>
						Choose file
					</button>
				</>
			)}
		</div>
	);
}

function Preview({ info }: Readonly<{ info: IdentityInfo }>) {
	const now = useNow();
	const state = certificateState(info, now);
	const certificate = info.certificate;
	return (
		<>
			<dl className="facts">
				<dt>Key</dt>
				<dd>
					{keyTypeLabel(info.keyType)} <span className="mono fp">{info.fingerprint}</span>
				</dd>
				{certificate && (
					<>
						<dt>Key ID</dt>
						<dd>{certificate.keyId || "—"}</dd>
						<dt>Principals</dt>
						<dd>
							{certificate.principals.length ? (
								<span className="chips">
									{certificate.principals.map(principal => (
										<span key={principal} className="chip">
											{principal}
										</span>
									))}
								</span>
							) : (
								"Any"
							)}
						</dd>
						<dt>Validity</dt>
						<dd className={`tone-${expiryTone(state)}`} style={{ fontWeight: 500 }}>
							{expiryLabel(state)}
							{certificate.validBefore > 0 && <span className="fact-aside"> · until {new Date(certificate.validBefore * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}</span>}
						</dd>
						<dt>Signed by</dt>
						<dd className="mono">{certificate.caFingerprint}</dd>
					</>
				)}
			</dl>
			{!certificate && (
				<div className="notice" data-tone="warning">
					<ShieldAlert size={14} />
					<span>No certificate. Servers that only accept signed certificates will refuse this key.</span>
				</div>
			)}
			{certificate && state.state === "expired" && (
				<div className="notice" data-tone="error" role="alert">
					<ShieldAlert size={14} />
					<span>This certificate has expired, so servers will refuse it. Sign a new one and import it.</span>
				</div>
			)}
		</>
	);
}
