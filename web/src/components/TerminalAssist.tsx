import { KeyRound, X } from "lucide-react";
import { useEffect, useId } from "react";
import { isMac } from "../lib/hooks";
import { settingsStore } from "../lib/settings";
import { shortcutKeys } from "../lib/shortcuts";
import { useStore } from "../lib/store";
import type { Session } from "../ssh/session";
import type { Suggestion } from "../suggest/suggester";
import { Listbox, ListboxOption } from "./aria";

const KIND_LABELS: Record<Suggestion["kind"], string> = { history: "history", path: "path", command: "command", subcommand: "subcommand", option: "option" };

/**
 * What a terminal shows over its grid while the person types: the grey rest of the best suggestion after the
 * cursor, the list of suggestions (Tab), and at a password prompt the bar that offers the keychain. The keyboard
 * stays in the terminal; the keys these take are handled in suggest/assist.ts.
 */
export function TerminalAssist({ session }: Readonly<{ session: Session }>) {
	const state = useStore(session.assist.store);
	const fontSize = useStore(settingsStore, settings => settings.fontSize);
	const listId = useId();
	const { at, offer, ghost, open, suggestions, selected } = state;

	// The terminal's input names the list it controls and its current option, for assistive technology.
	useEffect(() => {
		const input = session.term.textarea;
		if (!input) return;
		if (open) {
			input.setAttribute("aria-controls", listId);
			input.setAttribute("aria-activedescendant", `${listId}-${selected}`);
		} else {
			input.removeAttribute("aria-controls");
			input.removeAttribute("aria-activedescendant");
		}
	}, [session, open, selected, listId]);

	if (!at) return null;
	const shortcut = shortcutKeys("keychainPassword", isMac).join(isMac ? "" : "+");
	return (
		<>
			{ghost && !offer && (
				<span className="assist-ghost" aria-hidden="true" style={{ left: at.left, top: at.top, height: at.height, lineHeight: `${at.height}px`, maxWidth: at.width, fontSize }}>
					{ghost}
				</span>
			)}
			{open && (
				<Listbox className="assist-list" id={listId} aria-label="Suggestions" style={{ left: at.left, top: at.top + at.height + 2 }}>
					{suggestions.map((suggestion, index) => (
						<ListboxOption
							key={`${suggestion.kind} ${suggestion.label}`}
							id={`${listId}-${index}`}
							className="assist-item"
							selected={index === selected}
							onMouseDown={event => event.preventDefault()}
							onClick={() => session.assist.choose(index)}
						>
							<span className="assist-label mono truncate">{suggestion.label}</span>
							<span className="assist-kind">{suggestion.detail ?? KIND_LABELS[suggestion.kind]}</span>
						</ListboxOption>
					))}
				</Listbox>
			)}
			{offer && (
				<fieldset className="assist-offer" aria-label="Password prompt" style={{ left: at.left, top: at.top + at.height + 4 }}>
					<KeyRound size={14} aria-hidden="true" />
					<span>Password prompt —</span>
					<button className="btn small primary" onMouseDown={event => event.preventDefault()} onClick={() => session.assist.openPicker()}>
						Provide from Keychain
					</button>
					<kbd>{shortcut}</kbd>
					<button className="icon-btn small" aria-label="Dismiss (Esc)" title="Dismiss (Esc)" onMouseDown={event => event.preventDefault()} onClick={() => session.assist.dismissOffer()}>
						<X size={13} />
					</button>
				</fieldset>
			)}
		</>
	);
}
