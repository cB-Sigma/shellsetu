import { KeyRound, LoaderCircle, RectangleEllipsis, X } from "lucide-react";
import { useEffect, useId, useMemo, useRef, useState, type KeyboardEvent } from "react";
import { credentialFor, keychainErrorText, keychainStore } from "../keychain/store";
import { connectionsTick, savedFor } from "../lib/connections";
import { useStore } from "../lib/store";
import type { Session } from "../ssh/session";
import { pickerCursor, pickerOrder, pickerSections, type PasswordIdentity, type PickerSections } from "../suggest/picker";
import { Listbox, ListboxOption } from "./aria";
import { Dialog } from "./Dialog";
import { UnlockForm } from "./dialogs/LocalKeychain";

/** The IDs of the identities saved connections to this server (and this tab) log in with. */
function useServerIds(session: Session): ReadonlySet<string> {
	useStore(connectionsTick);
	return useMemo(() => {
		const ids = new Set(savedFor(session.target).flatMap(saved => (saved.identity ? [saved.identity.id] : [])));
		const own = session.state.identity;
		if (own) ids.add(own.id);
		return ids;
	}, [session]);
}

/**
 * Fetches the chosen identity's password from Vault and hands it to the terminal for this opening of the picker
 * (`token`) only: a picker closed meanwhile, or a terminal that moved, gets nothing typed.
 */
function useProvide(session: Session, token: number) {
	const [busy, setBusy] = useState(false);
	const [problem, setProblem] = useState<string | null>(null);
	/** `confirmed`: the person answered "Type it anyway" where no password prompt was detected. */
	const provide = async (identity: PasswordIdentity | undefined, confirmed = false) => {
		if (!identity || busy) return;
		// A refusal that is certain already is said without asking Vault for the password.
		const early = session.assist.precheck(token, confirmed);
		setProblem(early);
		if (early) return;
		setBusy(true);
		let reason: string | null;
		try {
			const credential = await credentialFor({ id: identity.id, label: identity.label });
			const outcome = credential.kind === "password" ? session.assist.fill(token, credential.password, confirmed) : { done: "refused" as const, reason: "This identity has no password." };
			reason = outcome.done === "refused" ? outcome.reason : null;
		} catch (error) {
			reason = keychainErrorText(error);
		}
		setBusy(false);
		setProblem(reason);
	};
	return { busy, problem, provide, setProblem };
}

/**
 * "Provide from Keychain": the identities of the person's keychain that have a password, those saved for this server
 * first. Nothing is chosen until the person chooses: with no identity saved for this server, Enter does nothing until
 * an arrow key picks one. The one chosen is fetched from Vault at that moment (one login, its token revoked), typed
 * into the terminal without Enter, and let go. The page never shows, stores or logs it.
 */
export function KeychainPicker({ session, prompt, token }: Readonly<{ session: Session; prompt: string | null; token: number }>) {
	const titleId = useId();
	const listId = useId();
	const { index, status } = useStore(keychainStore);
	// A browser keychain that is locked is unlocked here first; what is typed goes to this dialog's field, never to
	// the terminal, and the checks of choosing (useProvide) run afterwards as always.
	const locked = status === "locked";
	const serverIds = useServerIds(session);
	const [query, setQuery] = useState("");
	const [cursor, setCursor] = useState<number | null>(null);
	const { busy, problem, provide, setProblem } = useProvide(session, token);
	// Where no password prompt was detected, choosing asks once more, before anything is fetched.
	const [unconfirmed, setUnconfirmed] = useState<PasswordIdentity | null>(null);
	const search = useRef<HTMLInputElement>(null);
	// Back from the question, the keyboard returns to the search field (the question's buttons are gone).
	const answered = () => {
		setUnconfirmed(null);
		search.current?.focus();
	};
	const choose = (identity: PasswordIdentity | undefined) => {
		if (!identity) return;
		if (prompt) {
			void provide(identity);
			return;
		}
		// Asked only where typing it could go ahead: at a shell's line, the refusal is said at once.
		const reason = session.assist.precheck(token, true);
		setProblem(reason);
		if (!reason) setUnconfirmed(identity);
	};
	const sections = pickerSections(index.identities, serverIds, query);
	const shown = pickerOrder(sections);
	const active = pickerCursor(sections, cursor);
	const close = () => session.assist.closePicker();

	const onKeyDown = (event: KeyboardEvent) => {
		const move: Record<string, number> = { ArrowDown: 1, ArrowUp: -1 };
		if (event.key in move) setCursor(Math.min(shown.length - 1, Math.max(0, active + move[event.key])));
		else if (event.key === "Enter") choose(shown[active]);
		else return;
		event.preventDefault();
	};

	return (
		<Dialog onClose={close} labelledBy={titleId} width={520} className="keychain-picker">
			<PickerHead titleId={titleId} server={session.target.name} prompt={prompt} onClose={close} />
			<div className="dialog-body picker-body">
				{locked ? (
					<UnlockForm onUnlocked={() => setTimeout(() => search.current?.focus(), 0)} foot="Your keychain is locked in this tab." />
				) : (
					<>
						<input
							ref={search}
							className="input"
							data-autofocus
							placeholder="Search by label or user name"
							aria-label="Search the keychain"
							role="combobox"
							aria-expanded="true"
							aria-controls={listId}
							aria-activedescendant={active >= 0 ? `${listId}-${active}` : undefined}
							value={query}
							spellCheck={false}
							onChange={event => {
								setQuery(event.target.value);
								setCursor(null);
							}}
							onKeyDown={onKeyDown}
						/>
						<PickerList listId={listId} sections={sections} active={active} query={query} empty={!index.identities.some(entry => entry.kind === "password")} onHover={setCursor} onChoose={choose} />
					</>
				)}
				{unconfirmed && (
					<ConfirmNoPrompt
						label={unconfirmed.label}
						onCancel={answered}
						onConfirm={() => {
							const identity = unconfirmed;
							answered();
							void provide(identity, true);
						}}
					/>
				)}
				{problem && (
					<div className="notice" data-tone="error" role="alert">
						{problem}
					</div>
				)}
			</div>
			<div className="dialog-foot">
				<span className="grow picker-hint">
					{busy ? (
						<output>
							<LoaderCircle size={14} className="spin" /> Fetching from your keychain…
						</output>
					) : (
						"Typed into the terminal without Enter: you press Enter. Keys are not listed here."
					)}
				</span>
				<button className="btn" onClick={close}>
					Cancel
				</button>
			</div>
		</Dialog>
	);
}

/**
 * The second question where no password prompt was detected. Cancel has the focus; Enter and Esc cancel, whichever
 * button has the focus, so no stray key confirms: only a click on "Type it anyway", or Space on it, does.
 */
function ConfirmNoPrompt({ label, onCancel, onConfirm }: Readonly<{ label: string; onCancel(): void; onConfirm(): void }>) {
	const cancel = useRef<HTMLButtonElement>(null);
	useEffect(() => cancel.current?.focus(), []);
	// On each button, the only things here that take the focus.
	const onKeyDown = (event: KeyboardEvent) => {
		if (event.key !== "Enter" && event.key !== "Escape") return;
		event.preventDefault();
		event.stopPropagation();
		onCancel();
	};
	return (
		<div className="notice picker-confirm" data-tone="warning" role="alertdialog" aria-label="No password prompt detected">
			<p>
				<strong>No password prompt detected — type it anyway?</strong> If this line is not asking for a password, the password of “{label}” will show
				on screen and may be saved.
			</p>
			<div className="picker-confirm-actions">
				<button ref={cancel} className="btn" onClick={onCancel} onKeyDown={onKeyDown}>
					Cancel
				</button>
				<button className="btn danger" onClick={onConfirm} onKeyDown={onKeyDown}>
					Type it anyway
				</button>
			</div>
		</div>
	);
}

function PickerHead({ titleId, server, prompt, onClose }: Readonly<{ titleId: string; server: string; prompt: string | null; onClose(): void }>) {
	return (
		<div className="dialog-head">
			<div className="dialog-icon">
				<KeyRound size={18} />
			</div>
			<div className="grow">
				<h2 id={titleId}>Provide from Keychain</h2>
				<p>
					Server <strong>{server}</strong>
					{" · "}
					{prompt ? <span className="mono picker-prompt">{prompt}</span> : <span>No prompt detected</span>}
				</p>
			</div>
			<button className="icon-btn" onClick={onClose} aria-label="Close">
				<X size={16} />
			</button>
		</div>
	);
}

interface PickerListProps {
	listId: string;
	sections: PickerSections;
	active: number;
	query: string;
	/** The keychain has no identity with a password at all. */
	empty: boolean;
	onHover(position: number): void;
	onChoose(identity: PasswordIdentity): void;
}

function PickerList({ listId, sections, active, query, empty, onHover, onChoose }: Readonly<PickerListProps>) {
	const option = (identity: PasswordIdentity, position: number, forServer: boolean) => (
		<ListboxOption key={identity.id} id={`${listId}-${position}`} className="picker-item" selected={position === active} onMouseMove={() => position !== active && onHover(position)} onClick={() => onChoose(identity)}>
			<RectangleEllipsis size={15} aria-hidden="true" />
			<span className="picker-label truncate">{identity.label}</span>
			<span className="picker-user mono truncate">{identity.user}</span>
			{forServer && <span className="picker-mark">saved for this server</span>}
		</ListboxOption>
	);
	const nothing = sections.forServer.length + sections.others.length === 0;
	return (
		<Listbox className="picker-list" id={listId} aria-label="Identities with a password">
			{nothing && <div className="picker-empty">{empty ? "Your keychain has no identity with a password." : `Nothing matches “${query}”.`}</div>}
			{sections.forServer.map((identity, position) => option(identity, position, true))}
			{sections.others.length > 0 && (
				<div className="picker-group" aria-hidden="true">
					Other entries
				</div>
			)}
			{sections.others.map((identity, position) => option(identity, sections.forServer.length + position, false))}
		</Listbox>
	);
}
