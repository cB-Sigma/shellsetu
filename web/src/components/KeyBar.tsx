import { ArrowDown, ArrowLeft, ArrowRight, ArrowUp, ClipboardPaste, Copy, KeyRound, TextSelect } from "lucide-react";
import { useId, type ReactNode } from "react";
import { keychainStore, keychainUsable } from "../keychain/store";
import type { BarKey, Latch } from "../lib/keys";
import { useStore } from "../lib/store";
import type { Session } from "../ssh/session";
import { toast } from "../ui";

interface KeyDef {
	key: BarKey;
	label: string;
	/** What the button shows, when not its label. */
	face?: ReactNode;
}

const ICON = 16;

const BEFORE_MODIFIERS: KeyDef[] = [
	{ key: "escape", label: "Esc" },
	{ key: "tab", label: "Tab" },
];

const AFTER_MODIFIERS: KeyDef[] = [
	{ key: "left", label: "Left arrow", face: <ArrowLeft size={ICON} /> },
	{ key: "down", label: "Down arrow", face: <ArrowDown size={ICON} /> },
	{ key: "up", label: "Up arrow", face: <ArrowUp size={ICON} /> },
	{ key: "right", label: "Right arrow", face: <ArrowRight size={ICON} /> },
	{ key: "|", label: "Pipe", face: "|" },
	{ key: "~", label: "Tilde", face: "~" },
	{ key: "/", label: "Slash", face: "/" },
	{ key: "-", label: "Minus", face: "-" },
	{ key: "home", label: "Home" },
	{ key: "end", label: "End" },
	{ key: "pageUp", label: "Page up", face: "PgUp" },
	{ key: "pageDown", label: "Page down", face: "PgDn" },
];

/** Keeps the keyboard (and the phone's on-screen keyboard) in the terminal when a key of the bar is pressed. */
const keepFocus = (event: React.PointerEvent | React.MouseEvent) => event.preventDefault();

interface BarButtonProps {
	label: string;
	title?: string;
	/** The element that says a state that is not in the name (so the name stays the same), for a screen reader. */
	describedBy?: string;
	pressed?: boolean;
	className?: string;
	latch?: Latch;
	onPress(): void;
	children: ReactNode;
}

/** A key of the bar: a native button that leaves the focus where it is. */
function BarButton({ label, title, describedBy, pressed, className, latch, onPress, children }: Readonly<BarButtonProps>) {
	return (
		<button type="button" className={["keybar-key", className].filter(Boolean).join(" ")} aria-label={label} aria-describedby={describedBy} aria-pressed={pressed} title={title ?? label} data-latch={latch} onPointerDown={keepFocus} onMouseDown={keepFocus} onClick={onPress}>
			{children}
		</button>
	);
}

const LATCH_WORDS: Record<Latch, string> = { off: "off", once: "on for the next key", locked: "locked on" };

function Key({ def, session }: Readonly<{ def: KeyDef; session: Session }>) {
	return (
		<BarButton label={def.label} onPress={() => session.pressKey(def.key)}>
			{def.face ?? def.label}
		</BarButton>
	);
}

function Modifier({ name, latch, session }: Readonly<{ name: "ctrl" | "alt"; latch: Latch; session: Session }>) {
	const label = name === "ctrl" ? "Ctrl" : "Alt";
	const state = useId();
	return (
		<BarButton className="keybar-modifier" label={label} describedBy={state} title={`${label}: ${LATCH_WORDS[latch]}. Once for the next key, twice to lock`} pressed={latch !== "off"} latch={latch} onPress={() => session.modifiers.press(name)}>
			{label}
			<span id={state} className="sr-only">
				{LATCH_WORDS[latch]}
			</span>
		</BarButton>
	);
}

/**
 * The keys a phone's keyboard lacks, above it: Esc, Tab, sticky Ctrl and Alt, arrows, a few symbols, Home/End and
 * PgUp/PgDn, and Select, Copy and Paste. Every key goes through the terminal's own input path (Session.pressKey) and a
 * paste through its paste path, so the shell gets what typing them would send. They do not drive autocomplete: Esc
 * closes the password offer or the suggestion list as the keyboard's Esc does, but no key of the bar inserts a
 * suggestion. Where the person has a keychain, the key button opens "Provide from Keychain", as Ctrl+Shift+L does.
 */
export function KeyBar({ session }: Readonly<{ session: Session }>) {
	const latch = useStore(session.modifiers.store);
	const touch = useStore(session.touch.store);
	// A locked keychain too: the picker offers to unlock it.
	const keychain = useStore(keychainStore, () => keychainUsable());

	const paste = async () => {
		if (!(await session.pasteClipboard())) toast("The browser did not hand over the clipboard. Allow it for this site, or long-press the terminal and choose Paste.", "error");
	};
	const copy = async () => {
		const copied = await session.copySelection();
		toast(copied ? "Copied" : "The browser did not allow copying.", copied ? "ok" : "error");
		if (copied) session.touch.setSelecting(false);
	};

	return (
		<div className="keybar" role="toolbar" aria-label="Terminal keys">
			{BEFORE_MODIFIERS.map(def => (
				<Key key={def.key} def={def} session={session} />
			))}
			<Modifier name="ctrl" latch={latch.ctrl} session={session} />
			<Modifier name="alt" latch={latch.alt} session={session} />
			{AFTER_MODIFIERS.map(def => (
				<Key key={def.key} def={def} session={session} />
			))}
			<BarButton label="Select text" title="Select text by dragging" pressed={touch.selecting} onPress={() => session.touch.setSelecting(!touch.selecting)}>
				<TextSelect size={ICON} />
			</BarButton>
			{touch.hasSelection && (
				<BarButton label="Copy selection" onPress={() => void copy()}>
					<Copy size={ICON} />
				</BarButton>
			)}
			<BarButton label="Paste" onPress={() => void paste()}>
				<ClipboardPaste size={ICON} />
			</BarButton>
			{keychain && (
				<BarButton label="Password from Keychain" title="Provide a password from the Keychain" onPress={() => session.assist.openPicker()}>
					<KeyRound size={ICON} />
				</BarButton>
			)}
		</div>
	);
}
