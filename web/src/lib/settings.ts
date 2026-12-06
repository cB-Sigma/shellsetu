/**
 * Terminal and appearance settings, kept in localStorage (nothing here is secret). `sanitizeSettings` is the single
 * gate: whatever is stored or passed in, the app only ever sees valid values.
 */
import { createStore } from "./store";

export type ThemeSetting = "dark" | "light" | "system";
/** What is actually applied to the page. */
export type Theme = "dark" | "light";
export type CursorStyle = "bar" | "block" | "underline";

export interface Settings {
	/** Terminal font size in CSS pixels. */
	fontSize: number;
	theme: ThemeSetting;
	cursorStyle: CursorStyle;
	cursorBlink: boolean;
	/** Lines kept above the screen, per terminal. */
	scrollback: number;
	/** Selecting text in the terminal copies it. */
	copyOnSelect: boolean;
	/** What a right-click in the terminal does: the browser's menu, or paste. */
	rightClick: "menu" | "paste";
	/**
	 * Ask before pasting text with a line break into a terminal. Pastes with Esc or other control characters ask
	 * whatever this says.
	 */
	confirmMultilinePaste: boolean;
	bell: "none" | "visual";
	/** Suggest the rest of a command line while typing (history, paths, common commands). */
	autocomplete: boolean;
	/** Show the best suggestion as grey text after the cursor (with autocomplete on). */
	ghostText: boolean;
	/**
	 * AI suggestions (docs/GUIDE.md, "AI suggestions"): the AI service the person agreed to send text to, by the name the
	 * server gives it; "" is off, the default. Agreeing to one service is not agreeing to another, so the suggestions
	 * are on only while this is the name the server gives now.
	 */
	aiConsent: string;
	/** The on-screen key bar under a terminal (Esc, Tab, Ctrl, arrows...): on touch screens only, always, or never. */
	keyBar: "auto" | "on" | "off";
}

export const FONT_SIZE = { min: 9, max: 28, fallback: 13 };
export const SCROLLBACK = { min: 500, max: 200_000, fallback: 10_000 };
export const SCROLLBACK_CHOICES = [1_000, 5_000, 10_000, 50_000, 100_000];

export const DEFAULT_SETTINGS: Settings = {
	fontSize: FONT_SIZE.fallback,
	theme: "dark",
	cursorStyle: "bar",
	cursorBlink: true,
	scrollback: SCROLLBACK.fallback,
	copyOnSelect: false,
	rightClick: "menu",
	confirmMultilinePaste: true,
	bell: "visual",
	autocomplete: true,
	ghostText: true,
	aiConsent: "",
	keyBar: "auto",
};

function oneOf<T extends string>(value: unknown, allowed: readonly T[], fallback: T): T {
	return allowed.includes(value as T) ? (value as T) : fallback;
}

function whole(value: unknown, range: { min: number; max: number; fallback: number }): number {
	return typeof value === "number" && Number.isFinite(value) ? Math.min(range.max, Math.max(range.min, Math.round(value))) : range.fallback;
}

/** Any value (stored JSON, a partial update) → complete, valid settings. Unknown fields are dropped. */
export function sanitizeSettings(raw: unknown): Settings {
	const value = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
	return {
		fontSize: whole(value.fontSize, FONT_SIZE),
		theme: oneOf(value.theme, ["dark", "light", "system"], DEFAULT_SETTINGS.theme),
		cursorStyle: oneOf(value.cursorStyle, ["bar", "block", "underline"], DEFAULT_SETTINGS.cursorStyle),
		cursorBlink: typeof value.cursorBlink === "boolean" ? value.cursorBlink : DEFAULT_SETTINGS.cursorBlink,
		scrollback: whole(value.scrollback, SCROLLBACK),
		copyOnSelect: typeof value.copyOnSelect === "boolean" ? value.copyOnSelect : DEFAULT_SETTINGS.copyOnSelect,
		rightClick: oneOf(value.rightClick, ["menu", "paste"], DEFAULT_SETTINGS.rightClick),
		confirmMultilinePaste: typeof value.confirmMultilinePaste === "boolean" ? value.confirmMultilinePaste : DEFAULT_SETTINGS.confirmMultilinePaste,
		bell: oneOf(value.bell, ["none", "visual"], DEFAULT_SETTINGS.bell),
		autocomplete: typeof value.autocomplete === "boolean" ? value.autocomplete : DEFAULT_SETTINGS.autocomplete,
		ghostText: typeof value.ghostText === "boolean" ? value.ghostText : DEFAULT_SETTINGS.ghostText,
		aiConsent: typeof value.aiConsent === "string" ? value.aiConsent.slice(0, 200) : DEFAULT_SETTINGS.aiConsent,
		keyBar: oneOf(value.keyBar, ["auto", "on", "off"], DEFAULT_SETTINGS.keyBar),
	};
}

/** The theme to apply: "system" follows the operating system's preference. */
export function resolveTheme(setting: ThemeSetting, systemPrefersDark: boolean): Theme {
	if (setting === "system") return systemPrefersDark ? "dark" : "light";
	return setting;
}

type StorageLike = Pick<Storage, "getItem" | "setItem">;

const KEY = "shellsetu.settings.v1";

function safeStorage(): StorageLike | null {
	try {
		return globalThis.localStorage ?? null;
	} catch {
		return null;
	}
}

export function loadSettings(storage: StorageLike | null = safeStorage()): Settings {
	try {
		const stored = storage?.getItem(KEY);
		if (stored != null) return sanitizeSettings(JSON.parse(stored));
	} catch {
		// Unreadable storage or JSON: the defaults.
	}
	return { ...DEFAULT_SETTINGS };
}

export function saveSettings(settings: Settings, storage: StorageLike | null = safeStorage()): void {
	try {
		storage?.setItem(KEY, JSON.stringify(settings));
	} catch {
		// Blocked or full storage only costs the preference.
	}
}

export const settingsStore = createStore<Settings>(loadSettings());

export function updateSettings(patch: Partial<Settings>): void {
	const next = sanitizeSettings({ ...settingsStore.get(), ...patch });
	settingsStore.set(next);
	saveSettings(next);
}

export function resetSettings(): void {
	updateSettings(DEFAULT_SETTINGS);
}

const darkQuery = typeof matchMedia === "function" ? matchMedia("(prefers-color-scheme: dark)") : null;

/** The theme in effect right now. */
export function currentTheme(): Theme {
	return resolveTheme(settingsStore.get().theme, darkQuery?.matches ?? true);
}

/** Calls `listener` when the operating system switches between light and dark. */
export function onSystemThemeChange(listener: () => void): () => void {
	darkQuery?.addEventListener("change", listener);
	return () => darkQuery?.removeEventListener("change", listener);
}

/** Whether the key bar is shown, given the setting and whether the primary pointer is a finger. */
export function keyBarShown(setting: Settings["keyBar"], touch: boolean): boolean {
	return setting === "on" || (setting === "auto" && touch);
}
