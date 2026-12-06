/**
 * AI suggestions in a terminal tab (docs/GUIDE.md, "AI suggestions"): "Explain" for the selection, and "Suggest a command"
 * from the person's own words. Off unless the server offers them (AI_PROVIDER) and the person agreed to send text to
 * that service; on demand only, never while typing.
 *
 * Nothing the AI service answers runs: a command is typed at an empty prompt only when the person chooses it, never
 * with Enter (TerminalAssist.insertCommand), and anything else can only be copied. The answer is shown as plain text.
 */
import { APIError, postJSON } from "../api";
import type { AssistConfig } from "../config";
import { settingsStore, updateSettings } from "../lib/settings";
import { createStore, useStore } from "../lib/store";
import { assistConfigStore } from "./aiConfig";
import type { AiSource } from "./assist";
import { commandPayload, explainPayload, type AiKind, type AiPayload, type Prepared } from "./context";
import { commandProblem } from "./command";

export { assistConfigStore };

/** True when AI suggestions are on: the server offers them and the person agreed to send text to that service. */
export function aiOn(config: AssistConfig | null = assistConfigStore.get(), consent: string = settingsStore.get().aiConsent): boolean {
	return config !== null && consent !== "" && consent === config.provider;
}

/** aiOn, for a component: read again when the server's offer or the person's consent changes. */
export function useAiOn(): boolean {
	return aiOn(useStore(assistConfigStore), useStore(settingsStore, settings => settings.aiConsent));
}

/** True when the server offers this kind of request. */
export function aiOffers(kind: AiKind, config: AssistConfig | null = assistConfigStore.get()): boolean {
	return config?.kinds.includes(kind) ?? false;
}

type Confirm = (options: { title: string; body: string; confirmLabel: string; preview?: string }) => Promise<boolean>;

/** The consent dialog's text, naming the service. */
export function consentText(provider: string): { title: string; body: string } {
	return {
		title: `Send terminal text to ${provider}?`,
		body:
			`AI suggestions send text from this page to ${provider}, the AI service this deployment's operator chose, through the relay. ` +
			"Only when you ask: the text you select for Explain, or your own words and the folder you are in for Suggest a command; never your scrollback, your history or a password the keychain typed. " +
			"Secrets that look like secrets (tokens, keys, passwords in NAME=value) are replaced with «redacted» first, and each answer shows exactly what was sent. " +
			"Suggested commands are typed at your prompt only when you choose one, and never run: you press Enter yourself. See \"Privacy\" in the ShellSetu guide.",
	};
}

/**
 * Turns AI suggestions on for this browser after the consent dialog; false when the person said no or the server
 * offers none. Agreeing is remembered per service name: another service asks again.
 */
export async function turnOnAi(ask: Confirm): Promise<boolean> {
	const config = assistConfigStore.get();
	if (!config) return false;
	if (aiOn(config)) return true;
	const yes = await ask({ ...consentText(config.provider), confirmLabel: "Turn on" });
	if (yes) updateSettings({ aiConsent: config.provider });
	return yes;
}

export function turnOffAi(): void {
	updateSettings({ aiConsent: "" });
}

/** A random name for one tab's sessions, sent with the relay's WebSocket request (?assist=) and with each request. */
export function newAssistHandle(): string {
	// 24 bytes are 32 base64 characters, with no padding to take off.
	const bytes = crypto.getRandomValues(new Uint8Array(24));
	return btoa(String.fromCodePoint(...bytes))
		.replaceAll("+", "-")
		.replaceAll("/", "_");
}

export interface AiResult {
	command: string;
	explanation: string;
	/** Why it cannot be typed (it can still be copied); null when it can. */
	problem: string | null;
}

export interface AiPanelState {
	open: boolean;
	kind: AiKind;
	phase: "editing" | "sending" | "answered" | "failed";
	/** What the person typed into "Describe what you want…". */
	words: string;
	/** Exactly what was sent (after redaction), for "What was sent". */
	sent: AiPayload | null;
	/** Secrets the page took out, and the relay after it. */
	redacted: number;
	results: AiResult[];
	explanation: string;
	selected: number;
	/** The folder "Suggest a command" sends with the words (before redaction), read when the panel opened; shown first. */
	folder: string | null;
	/** A refusal or failure, or what an insert said; null when there is nothing to say. */
	message: string | null;
}

const CLOSED: AiPanelState = { open: false, kind: "command", phase: "editing", words: "", sent: null, redacted: 0, results: [], explanation: "", selected: 0, folder: null, message: null };

/** How long after the answer came Enter on the results does nothing: a key pressed (or held) to ask is not a choice. */
export const ENTER_GUARD_MS = 300;

/** The answer of POST /api/v1/assist. */
interface Answer {
	explanation?: unknown;
	suggestions?: unknown;
	redacted?: unknown;
}

/** What the AI panel needs of its tab. */
export interface AiHost {
	/** The session's handle, as sent with its relay connection. */
	readonly handle: string;
	source(): AiSource;
	/** Types a chosen command (TerminalAssist.insertCommand); why it did not, or null. */
	insert(command: string): string | null;
	/** Keeps the Enter that just typed a command from reaching the shell (TerminalAssist.holdEnter). */
	holdEnter(): void;
	/** Gives the keyboard back to the terminal. */
	focus(): void;
	/** Copies text; false when the browser refused. */
	copy(text: string): Promise<boolean>;
}

type Post = (path: string, body: unknown, signal?: AbortSignal) => Promise<Answer>;

/** The panel of one terminal tab: one request at a time, and Esc cancels it. */
export class AiAssist {
	readonly store = createStore<AiPanelState>(CLOSED);
	private abort: AbortController | null = null;
	/** When the last answer came (now()). */
	private answeredAt = Number.NEGATIVE_INFINITY;

	constructor(
		private readonly host: AiHost,
		private readonly post: Post = postJSON,
		private readonly now: () => number = () => performance.now(),
	) {}

	get state(): AiPanelState {
		return this.store.get();
	}

	/** The shortcut: with a selection it explains it; without one it opens "Describe what you want…". */
	start(): void {
		if (this.host.source().selection.trim() !== "" && aiOffers("explain")) this.explain();
		else this.openCommand();
	}

	openCommand(): void {
		if (!aiOn() || !aiOffers("command")) return;
		this.cancelRequest();
		const words = this.state.open && this.state.kind === "command" ? this.state.words : "";
		this.store.set({ ...CLOSED, open: true, kind: "command", words, folder: this.host.source().folder });
	}

	/** Explains the selection (or the command line), as the page would send it: sent at once, with what was sent shown. */
	explain(): void {
		const config = assistConfigStore.get();
		if (!config || !aiOn(config) || !aiOffers("explain", config)) return;
		this.cancelRequest();
		this.store.set({ ...CLOSED, open: true, kind: "explain" });
		this.send(explainPayload(this.host.source(), config.maxInputBytes));
	}

	setWords(words: string): void {
		this.store.patch({ words });
	}

	/** Asks for commands for the words typed into the panel. */
	ask(): void {
		const config = assistConfigStore.get();
		if (!config || !aiOn(config) || this.state.phase === "sending") return;
		// The folder shown since the panel opened, not one the terminal reported since.
		this.send(commandPayload(this.state.words, { folder: this.state.folder }, config.maxInputBytes));
	}

	private send(prepared: Prepared): void {
		if ("problem" in prepared) {
			this.store.patch({ phase: "failed", message: prepared.problem, results: [], explanation: "", sent: null });
			return;
		}
		const abort = new AbortController();
		this.abort = abort;
		this.store.patch({ phase: "sending", sent: prepared.payload, redacted: prepared.redacted, message: null, results: [], explanation: "", selected: 0 });
		this.post("/api/v1/assist", { ...prepared.payload, session: this.host.handle }, abort.signal).then(
			answer => {
				if (this.abort === abort) this.answered(answer, prepared.redacted);
			},
			(error: unknown) => {
				if (this.abort === abort) this.failed(error);
			},
		);
	}

	private answered(answer: Answer, redacted: number): void {
		this.abort = null;
		this.answeredAt = this.now();
		const results = suggestionsOf(answer.suggestions);
		const explanation = typeof answer.explanation === "string" ? answer.explanation : "";
		const relay = typeof answer.redacted === "number" && answer.redacted > 0 ? answer.redacted : 0;
		const empty = results.length === 0 && explanation === "";
		this.store.patch({ phase: empty ? "failed" : "answered", results, explanation, redacted: redacted + relay, selected: 0, message: empty ? "The AI service gave no usable answer." : null });
	}

	private failed(error: unknown): void {
		this.abort = null;
		this.store.patch({ phase: "failed", message: failureText(error) });
	}

	/** Esc: stops a request on its way (the relay stops the AI service's), or closes the panel. */
	escape(): void {
		if (this.state.phase === "sending") {
			this.cancelRequest();
			this.store.patch({ phase: this.state.kind === "command" ? "editing" : "failed", message: "Cancelled." });
			return;
		}
		this.close();
	}

	close(): void {
		this.cancelRequest();
		this.store.set(CLOSED);
		this.host.focus();
	}

	private cancelRequest(): void {
		this.abort?.abort();
		this.abort = null;
	}

	choose(index: number): void {
		const count = this.state.results.length;
		if (count > 0) this.store.patch({ selected: ((index % count) + count) % count });
	}

	/** Types the chosen command at the prompt (never Enter) and closes; or says why not and stays open. */
	insert(index: number = this.state.selected): boolean {
		const result = this.state.results[index];
		if (!result) return false;
		const problem = result.problem ?? this.host.insert(result.command);
		if (problem) {
			this.store.patch({ selected: index, message: problem });
			return false;
		}
		this.close();
		return true;
	}

	/**
	 * Enter on the results: inserts the chosen command, unless the answer came within ENTER_GUARD_MS (an Enter held
	 * or pressed twice to ask is not a choice). The Enter that inserts is then kept from the shell while it is held.
	 */
	insertByKey(): boolean {
		if (this.now() - this.answeredAt < ENTER_GUARD_MS) return false;
		const inserted = this.insert();
		if (inserted) this.host.holdEnter();
		return inserted;
	}

	/** Copies the chosen command, or the explanation. */
	async copy(index: number = this.state.selected): Promise<boolean> {
		const text = this.state.kind === "explain" ? this.state.explanation : (this.state.results[index]?.command ?? "");
		if (!text) return false;
		const copied = await this.host.copy(text);
		this.store.patch({ message: copied ? "Copied." : "The browser did not allow copying." });
		return copied;
	}

	dispose(): void {
		this.cancelRequest();
		this.store.set(CLOSED);
	}
}

/** The suggestions of an answer, each checked here again: the page never trusts the relay's filtering alone. */
export function suggestionsOf(raw: unknown): AiResult[] {
	if (!Array.isArray(raw)) return [];
	const results: AiResult[] = [];
	for (const item of raw.slice(0, 3)) {
		const command = typeof item?.command === "string" ? item.command : "";
		const explanation = typeof item?.explanation === "string" ? item.explanation : "";
		if (command === "") continue;
		results.push({ command, explanation, problem: commandProblem(command) });
	}
	return results;
}

/** A refusal or failure, said quietly and specifically. */
export function failureText(error: unknown): string {
	if (!(error instanceof APIError)) return "The AI service didn't answer. Check your connection and try again.";
	switch (error.code) {
		case "rate_limited":
			return error.retryAfter > 0 ? `Rate limit reached, try again in ${waitText(error.retryAfter)}.` : "Rate limit reached, try again later.";
		case "busy":
			return "AI is busy; try again in a moment.";
		case "too_large":
			return "Too much text: select less.";
		case "no_session":
			return "This tab has no open connection on the relay: reconnect, then ask again.";
		case "no_answer":
			return "The AI service gave no usable answer. Try asking differently.";
		case "cancelled":
			return "Cancelled: you asked again elsewhere.";
		case "provider_unavailable":
			return "The AI service didn't answer. Try again in a moment.";
		default:
			if (error.status === 401) return "Your sign-in has ended: sign in again.";
			if (error.status === 404) return "AI suggestions are not offered here any more.";
			return "The AI service didn't answer. Try again in a moment.";
	}
}

/** Seconds as "12 min", "2 h", "45 s". */
export function waitText(seconds: number): string {
	if (seconds < 60) return `${Math.ceil(seconds)} s`;
	if (seconds < 3600) return `${Math.ceil(seconds / 60)} min`;
	return `${Math.ceil(seconds / 3600)} h`;
}
