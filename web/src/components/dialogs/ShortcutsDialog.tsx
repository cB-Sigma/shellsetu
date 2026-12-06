import { Keyboard, X } from "lucide-react";
import { useId } from "react";
import { isMac } from "../../lib/hooks";
import { keychainService, keychainStore } from "../../keychain/store";
import { settingsStore } from "../../lib/settings";
import { useStore } from "../../lib/store";
import { aiOn, assistConfigStore } from "../../suggest/ai";
import { listedShortcuts, shortcutKeys, type Shortcut } from "../../lib/shortcuts";
import { closeDialog } from "../../ui";
import { Dialog } from "../Dialog";

const GROUPS: Shortcut["group"][] = ["General", "Sessions", "Terminal"];

/** Shortcuts that live in one component rather than in the app-wide table. */
const LOCAL: { group: string; rows: { label: string; keys: string[] }[] }[] = [
	{
		group: "Tabs (when a tab has focus)",
		rows: [
			{ label: "Move between tabs", keys: ["←", "→"] },
			{ label: "Close the tab", keys: ["Del"] },
		],
	},
	{
		group: "Autocomplete (while a suggestion is shown)",
		rows: [
			{ label: "Accept the grey suggestion (at the end of the line)", keys: ["→"] },
			{ label: "Open the list of suggestions (while the grey one shows), then move through it", keys: ["Tab"] },
			{ label: "Move through the list", keys: ["↑", "↓"] },
			{ label: "Accept the chosen one (typed, not run)", keys: ["Enter"] },
			{ label: "Close the list (the next Tab goes to the shell); dismiss the password offer", keys: ["Esc"] },
		],
	},
	{
		group: "Files tab",
		rows: [
			{ label: "Open folder or preview file", keys: ["Enter"] },
			{ label: "Up one folder", keys: ["Backspace"] },
			{ label: "Rename", keys: ["F2"] },
			{ label: "Delete", keys: ["Del"] },
			{ label: "Select all", keys: [isMac ? "⌘" : "Ctrl", "A"] },
			{ label: "Jump to a name", keys: ["type it"] },
		],
	},
];

export function ShortcutsDialog() {
	const titleId = useId();
	// Where the service has no keychain, its shortcut is not the app's: the key goes to the shell, unlisted.
	useStore(keychainStore, state => state.status);
	// The AI's likewise, unless AI suggestions are on.
	const ai = aiOn(useStore(assistConfigStore), useStore(settingsStore, settings => settings.aiConsent));
	const shortcuts = listedShortcuts({ keychainService: keychainService(), ai });
	return (
		<Dialog onClose={closeDialog} labelledBy={titleId} width={560} className="shortcuts-sheet">
			<div className="dialog-head">
				<div className="dialog-icon">
					<Keyboard size={18} />
				</div>
				<div className="grow">
					<h2 id={titleId}>Keyboard shortcuts</h2>
					<p>
						{isMac
							? "Shortcuts use ⌘, so every Ctrl key goes to the shell."
							: "Shortcuts use Ctrl+Shift, so plain Ctrl keys (Ctrl+K, Ctrl+C, Ctrl+R…) go to the shell untouched."}
					</p>
				</div>
				<button className="icon-btn" onClick={closeDialog} aria-label="Close shortcuts" data-autofocus>
					<X size={16} />
				</button>
			</div>
			<div className="dialog-body shortcuts-body">
				{GROUPS.map(group => (
					<section key={group}>
						<h3>{group}</h3>
						<dl>
							{shortcuts.filter(shortcut => shortcut.group === group).map(shortcut => (
								<div key={shortcut.id}>
									<dt>{shortcut.label}</dt>
									<dd>
										<Keys keys={shortcutKeys(shortcut.id, isMac)} />
									</dd>
								</div>
							))}
						</dl>
					</section>
				))}
				{LOCAL.map(section => (
					<section key={section.group}>
						<h3>{section.group}</h3>
						<dl>
							{section.rows.map(row => (
								<div key={row.label}>
									<dt>{row.label}</dt>
									<dd>
										<Keys keys={row.keys} />
									</dd>
								</div>
							))}
						</dl>
					</section>
				))}
			</div>
		</Dialog>
	);
}

export function Keys({ keys }: Readonly<{ keys: string[] }>) {
	return (
		<span className="keys">
			{keys.map(key => (
				<kbd key={key}>{key}</kbd>
			))}
		</span>
	);
}
