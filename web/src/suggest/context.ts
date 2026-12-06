/**
 * What an AI request sends (docs/GUIDE.md, "AI suggestions"): the minimum for the kind asked, with secrets taken out
 * (redact.ts), and exactly what the person can look at under "What was sent".
 *
 * - explain: the selection, or else the command line being typed. Nothing else.
 * - command: the person's own words, and the shell's folder when the page knows it. No scrollback, no history.
 *
 * Never sent: anything of the alternate screen (vim, less, htop), a line the page typed a password onto (the tracker
 * gives no line then), and a command line that starts with a space, which shells keep out of their history.
 */
import type { AiSource } from "./assist";
import { redact } from "./redact";

export type AiKind = "explain" | "command";

/** The body of POST /api/v1/assist, less the session's handle. */
export interface AiPayload {
	kind: AiKind;
	input: string;
	context: { cwd?: string };
}

/** A payload ready to send and how many secrets were taken out of it; or why there is nothing to send. */
export type Prepared = { payload: AiPayload; redacted: number } | { problem: string };

const encoder = new TextEncoder();

/** The size of a payload as the relay counts it (input and context together), in bytes. */
export function payloadBytes(payload: AiPayload): number {
	return encoder.encode(payload.input).length + encoder.encode(payload.context.cwd ?? "").length;
}

const TOO_MUCH = "Too much text: select less.";

function sized(payload: AiPayload, redacted: number, maxBytes: number): Prepared {
	if (payloadBytes(payload) > maxBytes) return { problem: TOO_MUCH };
	return { payload, redacted };
}

/**
 * Text too long to be sent even once its secrets are replaced: more than twice the limit, in UTF-16 code units (each
 * at least one byte). Checked before redacting, so that a huge selection never reaches the patterns.
 */
export function tooLongToRedact(text: string, maxBytes: number): boolean {
	return text.length > 2 * maxBytes;
}

/** What "Explain" sends for this terminal now. */
export function explainPayload(source: AiSource, maxBytes: number): Prepared {
	if (source.alternate) return { problem: "Nothing is sent from a full-screen program (vim, less, top and the like)." };
	const selected = source.selection.trim() !== "";
	const text = selected ? source.selection : (source.line ?? "");
	if (!selected && /^\s/.test(text)) return { problem: "A command line that starts with a space is kept private: nothing was sent." };
	if (text.trim() === "") return { problem: "Select the text to explain first (or type a command at the prompt)." };
	if (tooLongToRedact(text, maxBytes)) return { problem: TOO_MUCH };
	const { text: input, count } = redact(text.replace(/\r\n?/g, "\n"));
	return sized({ kind: "explain", input, context: {} }, count, maxBytes);
}

/** The folder as "Suggest a command" sends it (redacted), for the panel to show before anything is sent. */
export function folderToSend(folder: string | null): string | null {
	return folder ? redact(folder).text : null;
}

/** What "Suggest a command" sends for the person's words. */
export function commandPayload(words: string, source: Pick<AiSource, "folder">, maxBytes: number): Prepared {
	if (words.trim() === "") return { problem: "Describe what you want first." };
	if (tooLongToRedact(words, maxBytes) || tooLongToRedact(source.folder ?? "", maxBytes)) return { problem: "Too much text: describe it in fewer words." };
	const { text: input, count } = redact(words.trim());
	const folder = source.folder ? redact(source.folder) : null;
	const context = folder ? { cwd: folder.text } : {};
	return sized({ kind: "command", input, context }, count + (folder?.count ?? 0), maxBytes);
}
