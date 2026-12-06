import { FolderOpen, Network, X } from "lucide-react";
import { useId, useState } from "react";
import { keychainStore } from "../../keychain/store";
import { typedEndpoint } from "../../lib/address";
import { DEFAULT_USER, isValidUser } from "../../lib/prefs";
import { useStore } from "../../lib/store";
import { personalStore } from "../../personal/store";
import type { TabKind } from "../../ssh/base";
import { defaultLogin, type LoginMethod } from "../../ssh/login";
import { closeDialog, connectToAddress } from "../../ui";
import { Dialog } from "../Dialog";
import { LoginChoice } from "../LoginChoice";
import { LoginNeeds } from "../Sidebar";

/** What "kept in" says under the form, by where the person's connections are. */
function keptText(where: "keychain" | "browser" | null): string {
	if (where === "keychain") return "It is saved in your keychain (your own folder in Vault) with its name and how you log in, never a password or a key, and follows you between devices.";
	return "It is saved in this browser with its name and how you log in, never a password or a key.";
}

/**
 * "New connection": a server that is not in the host list, by its IP address and port (22 unless another is typed). The same user name and choice of
 * login as "Connect as…", with the identities of the keychain where the person has one. The address is checked here
 * for a good message and by the relay for real; what the relay refuses is said under the field and nothing is saved.
 */
export function NewConnectionDialog() {
	const titleId = useId();
	const addressId = useId();
	const portId = useId();
	const nameId = useId();
	const userId = useId();
	const identityId = useId();
	const where = useStore(personalStore, state => state.where);
	const keychain = useStore(keychainStore);
	const identities = keychain.status === "available" ? keychain.index.identities : [];
	const [address, setAddress] = useState("");
	const [port, setPort] = useState("22");
	const [name, setName] = useState("");
	const [user, setUser] = useState(DEFAULT_USER);
	const [login, setLogin] = useState<LoginMethod>(defaultLogin);
	const [identity, setIdentity] = useState("");
	const [password, setPassword] = useState("");
	const [problem, setProblem] = useState<string | null>(null);
	const [busy, setBusy] = useState(false);

	const chosen = identities.find(entry => entry.id === identity);
	const validUser = chosen !== undefined || isValidUser(user);

	const open = async (kind: TabKind) => {
		if (busy) return;
		// Said before anything is asked of the relay: the reason is about what was typed.
		const parsed = typedEndpoint(address, port);
		if (!parsed.ok) return setProblem(parsed.problem);
		if (!validUser) return setProblem("That is not a user name a server would accept.");
		setBusy(true);
		setProblem(null);
		const how = chosen ? { user: chosen.user, login: chosen.kind, identity: { id: chosen.id, label: chosen.label } } : { user, login };
		const failed = await connectToAddress({ address, port, name, kind, ...how }, !chosen && login === "password" ? password : undefined);
		setBusy(false);
		if (failed) return setProblem(failed);
		closeDialog();
	};
	const edited = <T,>(set: (value: T) => void) => (value: T) => {
		set(value);
		setProblem(null);
	};

	return (
		<Dialog onClose={closeDialog} labelledBy={titleId} width={460} className="new-connection">
			<div className="dialog-head">
				<div className="dialog-icon">
					<Network size={18} />
				</div>
				<div className="grow">
					<h2 id={titleId}>New connection</h2>
					<p>A server that is not in your list, by its IP address and SSH port. This service connects only if that port answers as an SSH server.</p>
				</div>
				<button className="icon-btn" onClick={closeDialog} aria-label="Close new connection">
					<X size={16} />
				</button>
			</div>
			<form
				style={{ display: "contents" }}
				onSubmit={event => {
					event.preventDefault();
					void open("terminal");
				}}
			>
				<div className="dialog-body new-connection-body">
					<div className="field-row">
						<div className="field">
							<label htmlFor={addressId}>Address</label>
							<input id={addressId} className="input mono" data-autofocus="" value={address} placeholder="192.0.2.10" spellCheck={false} autoComplete="off" autoCapitalize="off" aria-invalid={problem ? true : undefined} onChange={event => edited(setAddress)(event.target.value)} />
						</div>
						<div className="field">
							<label htmlFor={portId}>Port</label>
							<input id={portId} className="input mono" value={port} inputMode="numeric" maxLength={5} placeholder="22" spellCheck={false} autoComplete="off" aria-invalid={problem ? true : undefined} onChange={event => edited(setPort)(event.target.value)} />
						</div>
					</div>
					{problem && (
						<span className="field-error" role="alert">
							{problem}
						</span>
					)}
					<div className="field">
						<label htmlFor={nameId}>Name (optional)</label>
						<input id={nameId} className="input" value={name} maxLength={64} placeholder="Shown in the sidebar; the address when left empty" autoComplete="off" onChange={event => edited(setName)(event.target.value)} />
					</div>
					{identities.length > 0 && (
						<div className="field">
							<label htmlFor={identityId}>Identity from your keychain</label>
							<select id={identityId} className="input" value={identity} onChange={event => edited(setIdentity)(event.target.value)}>
								<option value="">None: choose a user and a login below</option>
								{identities.map(entry => (
									<option key={entry.id} value={entry.id}>
										{entry.label} ({entry.user}, {entry.kind === "password" ? "password" : "saved key"})
									</option>
								))}
							</select>
						</div>
					)}
					{!chosen && (
						<>
							<div className="field">
								<label htmlFor={userId}>User</label>
								<input id={userId} className="input mono" value={user} spellCheck={false} autoComplete="off" autoCapitalize="off" aria-invalid={!validUser || undefined} onChange={event => edited(setUser)(event.target.value.trim())} />
							</div>
							<LoginChoice value={login} onChange={setLogin} />
							<LoginNeeds login={login} password={password} onPassword={setPassword} onClose={closeDialog} />
						</>
					)}
					<span className="field-hint">{keptText(where)}</span>
				</div>
				<div className="dialog-foot">
					<button type="button" className="btn" disabled={busy} onClick={() => void open("files")}>
						<FolderOpen size={14} /> Open files
					</button>
					<span className="grow" />
					<button type="button" className="btn" onClick={closeDialog}>
						Cancel
					</button>
					<button type="submit" className="btn primary" disabled={busy}>
						{busy ? "Checking…" : "Connect"}
					</button>
				</div>
			</form>
		</Dialog>
	);
}
