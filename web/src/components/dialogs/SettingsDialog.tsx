import { Minus, Plus, Settings as SettingsIcon, X } from "lucide-react";
import { useId } from "react";
import { authStore } from "../../auth/signIn";
import { keychainShown, keychainStore, type KeychainState } from "../../keychain/store";
import { keychainWords } from "../../keychain/words";
import { connectionsTick, forgetConnections, savedConnections } from "../../lib/connections";
import { forgetPorts, hasChosenPorts, portsTick } from "../../lib/ports";
import { listPlace } from "../../personal/store";
import { DEFAULT_SETTINGS, FONT_SIZE, resetSettings, SCROLLBACK_CHOICES, settingsStore, updateSettings, type Settings } from "../../lib/settings";
import { useStore } from "../../lib/store";
import { aiOn, assistConfigStore, turnOffAi, turnOnAi } from "../../suggest/ai";
import { closeDialog, confirm, openKeychain, toast } from "../../ui";
import { Dialog } from "../Dialog";

/** Appearance and terminal behaviour. Every change applies at once, to every open terminal, and is remembered. */
export function SettingsDialog() {
	const titleId = useId();
	const settings = useStore(settingsStore);
	const isDefault = (Object.keys(DEFAULT_SETTINGS) as (keyof Settings)[]).every(key => settings[key] === DEFAULT_SETTINGS[key]);
	// Read again when a connection is saved or forgotten, and when who is signed in changes.
	useStore(connectionsTick);
	useStore(portsTick);
	useStore(authStore, auth => auth.user);
	const saved = savedConnections().length;
	// Only someone who has a keychain sees anything of it here.
	const keychain = useStore(keychainStore);
	// Ports chosen for servers are cleared with the saved connections: the button is there for them alone too.
	const nothingSaved = saved === 0 && !hasChosenPorts();
	const scrollbackChoices = SCROLLBACK_CHOICES.includes(settings.scrollback) ? SCROLLBACK_CHOICES : [...SCROLLBACK_CHOICES, settings.scrollback].sort((a, b) => a - b);

	return (
		<Dialog onClose={closeDialog} labelledBy={titleId} width={480} className="settings">
			<div className="dialog-head">
				<div className="dialog-icon">
					<SettingsIcon size={18} />
				</div>
				<div className="grow">
					<h2 id={titleId}>Settings</h2>
					<p>Kept in this browser. Changes apply at once.</p>
				</div>
				<button className="icon-btn" onClick={closeDialog} aria-label="Close settings">
					<X size={16} />
				</button>
			</div>

			<div className="dialog-body settings-body">
				<h3>Appearance</h3>
				<Row label="Theme">
					<Choice label="Theme" value={settings.theme} options={[["dark", "Dark"], ["light", "Light"], ["system", "System"]]} onChange={theme => updateSettings({ theme })} />
				</Row>
				<Row label="Terminal text size" hint="Also with the keyboard while the terminal has focus, or by pinching it on a touch screen.">
					<fieldset className="stepper" aria-label="Terminal text size">
						<button className="icon-btn" disabled={settings.fontSize <= FONT_SIZE.min} onClick={() => updateSettings({ fontSize: settings.fontSize - 1 })} aria-label="Smaller text">
							<Minus size={14} />
						</button>
						<output className="tabular" aria-live="polite">
							{settings.fontSize} px
						</output>
						<button className="icon-btn" disabled={settings.fontSize >= FONT_SIZE.max} onClick={() => updateSettings({ fontSize: settings.fontSize + 1 })} aria-label="Larger text">
							<Plus size={14} />
						</button>
					</fieldset>
				</Row>

				<h3>Terminal</h3>
				<Row label="Cursor">
					<Choice label="Cursor style" value={settings.cursorStyle} options={[["bar", "Bar"], ["block", "Block"], ["underline", "Underline"]]} onChange={cursorStyle => updateSettings({ cursorStyle })} />
				</Row>
				<Toggle label="Blinking cursor" checked={settings.cursorBlink} onChange={cursorBlink => updateSettings({ cursorBlink })} />
				<Row label="Scrollback" hint="Lines kept above the screen, per terminal.">
					<select className="input select" aria-label="Scrollback lines" value={settings.scrollback} onChange={event => updateSettings({ scrollback: Number(event.target.value) })}>
						{scrollbackChoices.map(lines => (
							<option key={lines} value={lines}>
								{lines.toLocaleString()} lines
							</option>
						))}
					</select>
				</Row>
				<Row label="Key bar" hint="Esc, Tab, Ctrl, Alt, arrows and paste under the terminal, for keyboards that lack them.">
					<Choice label="Key bar" value={settings.keyBar} options={[["auto", "Touch"], ["on", "On"], ["off", "Off"]]} onChange={keyBar => updateSettings({ keyBar })} />
				</Row>
				<Row label="Bell">
					<Choice label="Bell" value={settings.bell} options={[["visual", "Flash"], ["none", "Off"]]} onChange={bell => updateSettings({ bell })} />
				</Row>

				<Toggle
					label="Autocomplete"
					hint="Suggests the rest of a command from your history on that server, its files and common commands. To do this it opens extra channels on the same SSH connection and runs a small fixed read-only command on the server, which the server's audit log records. Off: nothing is read from the server. → accepts the grey suggestion, Tab lists more; nothing runs until you press Enter."
					checked={settings.autocomplete}
					onChange={autocomplete => updateSettings({ autocomplete })}
				/>
				<Toggle label="Ghost text" hint="Shows the best suggestion in grey after the cursor; → and Tab act on it. Off: nothing is suggested, and nothing is read from the server." checked={settings.ghostText} disabled={!settings.autocomplete} onChange={ghostText => updateSettings({ ghostText })} />
				<AiToggle consent={settings.aiConsent} />

				<h3>Clipboard</h3>
				<Toggle label="Copy on select" hint="Selecting text in the terminal copies it." checked={settings.copyOnSelect} onChange={copyOnSelect => updateSettings({ copyOnSelect })} />
				<Row label="Right-click" hint="Pasting needs the browser's permission to read the clipboard.">
					<Choice label="Right-click" value={settings.rightClick} options={[["menu", "Browser menu"], ["paste", "Paste"]]} onChange={rightClick => updateSettings({ rightClick })} />
				</Row>
				<Toggle
					label="Confirm multi-line paste"
					hint="Ask before pasting text with line breaks: each one is Enter. Text with Esc or other control characters always asks."
					checked={settings.confirmMultilinePaste}
					onChange={confirmMultilinePaste => updateSettings({ confirmMultilinePaste })}
				/>

				<h3>Saved connections</h3>
				<Row
					label={saved === 1 ? "1 saved connection" : `${saved} saved connections`}
					hint={`Per server: the user names you connected as, the kind of login that worked and the port you chose, used the next time you click that server. Never a password or a key.${listPlace() === "keychain" ? " Kept in your keychain, so they follow you between devices; clearing them clears them there too." : ""}`}
				>
					<button
						className="btn"
						disabled={nothingSaved}
						onClick={() => {
							forgetPorts();
							forgetConnections();
							toast("Saved connections cleared", "ok");
						}}
					>
						Clear saved connections
					</button>
				</Row>

				{keychainShown(keychain) && (
					<>
						<h3>Keychain</h3>
						<Row label={keychainLabel(keychain)} hint={keychainWords(keychain.driver).settingsHint}>
							<button className="btn" onClick={openKeychain}>
								Open keychain
							</button>
						</Row>
					</>
				)}
			</div>

			<div className="dialog-foot">
				<button className="btn ghost" disabled={isDefault} onClick={resetSettings}>
					Reset to defaults
				</button>
				<span className="grow" />
				<button className="btn primary" data-autofocus onClick={closeDialog}>
					Done
				</button>
			</div>
		</Dialog>
	);
}

function keychainLabel(keychain: KeychainState): string {
	if (keychain.status === "locked") return "Locked";
	if (keychain.status === "setup") return "Not set up in this browser";
	if (keychain.status === "unsupported") return "Not available in this browser";
	return keychainCount(keychain.index.identities.length, keychain.index.keys.length);
}

function keychainCount(identities: number, keys: number): string {
	return `${identities} ${identities === 1 ? "identity" : "identities"}, ${keys} ${keys === 1 ? "key" : "keys"}`;
}

function Row({ label, hint, children }: Readonly<{ label: string; hint?: string; children: React.ReactNode }>) {
	return (
		<div className="setting">
			<div className="setting-text">
				<span>{label}</span>
				{hint && <small>{hint}</small>}
			</div>
			{children}
		</div>
	);
}

function Toggle({ label, hint, checked, disabled, onChange }: Readonly<{ label: string; hint?: string; checked: boolean; disabled?: boolean; onChange(value: boolean): void }>) {
	const id = useId();
	return (
		<div className="setting">
			<label className="setting-text" htmlFor={id}>
				<span>{label}</span>
				{hint && <small>{hint}</small>}
			</label>
			<input id={id} className="switch" type="checkbox" role="switch" checked={checked} disabled={disabled} onChange={event => onChange(event.target.checked)} />
		</div>
	);
}

/** AI suggestions, only where the server offers them; turning them on asks for consent first (suggest/ai.ts). */
function AiToggle({ consent }: Readonly<{ consent: string }>) {
	const config = useStore(assistConfigStore);
	if (!config) return null;
	return (
		<Toggle
			label="AI suggestions"
			hint={`Explain a selection, or describe what you want and get up to three commands, from ${config.provider}, the AI service this deployment uses. Text is sent only when you ask, with what looks like a secret taken out first. A command is typed at your prompt only when you choose it, and never run.`}
			checked={aiOn(config, consent)}
			onChange={on => (on ? void turnOnAi(confirm) : turnOffAi())}
		/>
	);
}

/** A segmented control: a radio group that looks like joined buttons. */
function Choice<T extends string>({ label, value, options, onChange }: Readonly<{ label: string; value: T; options: [T, string][]; onChange(value: T): void }>) {
	const name = useId();
	return (
		<div className="segmented" role="radiogroup" aria-label={label}>
			{options.map(([option, text]) => (
				<label key={option} data-checked={option === value || undefined}>
					<input type="radio" className="sr-only" name={name} value={option} checked={option === value} onChange={() => onChange(option)} />
					{text}
				</label>
			))}
		</div>
	);
}
