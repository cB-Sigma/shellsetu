import { Copy, CornerDownLeft, Sparkles, X } from "lucide-react";
import { useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { isMac } from "../lib/hooks";
import { useStore } from "../lib/store";
import type { Session } from "../ssh/session";
import type { CellBox } from "../suggest/assist";
import { folderToSend } from "../suggest/context";
import { aiOffers, assistConfigStore, type AiPanelState, type AiResult } from "../suggest/ai";
import { Listbox, ListboxOption, ScrollRegion } from "./aria";

/**
 * The AI panel of a terminal tab (suggest/ai.ts): "Describe what you want…" and up to three commands, or the
 * explanation of a selection. Everything the AI service answered is shown as plain text. ↑/↓ choose, Enter types the
 * command at the prompt (never runs it), Ctrl+C or ⌘C copies, Esc cancels or closes. Below 600px it is a bottom sheet.
 */
export function AiPanel({ session }: Readonly<{ session: Session }>) {
	const state = useStore(session.ai.store);
	const at = useStore(session.assist.store, assist => assist.at);
	const provider = useStore(assistConfigStore)?.provider ?? "";
	const panel = useRef<HTMLDialogElement>(null);
	const input = useRef<HTMLInputElement>(null);
	const list = useRef<HTMLDivElement>(null);
	const listId = useId();
	const [fit, setFit] = useState({ above: false, left: 8 });
	const { kind, phase, results } = state;

	// The keyboard goes to the field while describing, and to the results once they are there.
	useEffect(() => {
		if (kind === "command" && phase === "editing") input.current?.focus();
		else if (phase === "answered" && results.length > 0) list.current?.focus();
		else panel.current?.focus();
	}, [kind, phase, results]);

	// Below the cursor where it fits, otherwise above it; never past the right edge.
	useLayoutEffect(() => {
		const element = panel.current;
		const area = element?.parentElement;
		if (!element || !area || !at) return;
		const above = at.top + at.height + 4 + element.offsetHeight > area.clientHeight && at.top > area.clientHeight / 2;
		const left = Math.max(8, Math.min(at.left, area.clientWidth - element.offsetWidth - 8));
		setFit(current => (current.above === above && current.left === left ? current : { above, left }));
	}, [at, state]);

	const place = placement(at, fit);

	const onKeyDown = (event: React.KeyboardEvent) => {
		if (ignoredRepeat(event, input.current)) {
			event.preventDefault();
			return;
		}
		if (event.key === "Escape") {
			event.preventDefault();
			event.stopPropagation();
			session.ai.escape();
			return;
		}
		if (Object.is(event.target, input.current)) {
			if (event.key === "Enter" && !event.shiftKey) {
				event.preventDefault();
				session.ai.ask();
			} else if (event.key === "ArrowDown" && results.length > 0) {
				event.preventDefault();
				list.current?.focus();
			}
			return;
		}
		resultKey(event, session, state);
	};

	const title = kind === "explain" ? "Explain" : "Suggest a command";
	return (
		// A non-modal native dialog: the terminal stays usable around it, and its keys are the panel's own (Esc is handled
		// below, not by the browser, which closes only modal dialogs on it).
		<dialog ref={panel} open className="ai-panel" aria-label={`AI: ${title}`} tabIndex={-1} style={place} onKeyDown={onKeyDown}>
			<div className="ai-head">
				<Sparkles size={14} aria-hidden="true" />
				<span className="grow truncate">
					{title} <span className="ai-provider">· {provider}</span>
				</span>
				<button className="icon-btn small" aria-label="Close (Esc)" title="Close (Esc)" onClick={() => session.ai.close()}>
					<X size={13} />
				</button>
			</div>
			{kind === "command" && (
				<input
					ref={input}
					className="input ai-input"
					placeholder="Describe what you want…"
					aria-label="Describe what you want"
					value={state.words}
					spellCheck={false}
					autoComplete="off"
					maxLength={2000}
					onChange={event => session.ai.setWords(event.target.value)}
				/>
			)}
			{kind === "command" && <FolderNote folder={state.folder} />}
			{phase === "sending" && (
				<p className="ai-status" aria-live="polite">
					Asking {provider}… <kbd>Esc</kbd> cancels.
				</p>
			)}
			{state.message &&
				(phase === "failed" ? (
					<p className="ai-message" role="alert">
						{state.message}
					</p>
				) : (
					<output className="ai-message">{state.message}</output>
				))}
			{kind === "explain" && state.explanation && (
				<>
					<ScrollRegion className="ai-prose" aria-label="Explanation">
						{state.explanation}
					</ScrollRegion>
					<div className="ai-actions">
						<button className="btn small" onClick={() => void session.ai.copy()}>
							<Copy size={13} /> Copy
						</button>
					</div>
				</>
			)}
			{results.length > 0 && (
				<Listbox
					ref={list}
					id={listId}
					className="ai-results"
					aria-label="Suggested commands"
					tabIndex={0}
					aria-activedescendant={`${listId}-${state.selected}`}
				>
					{results.map((result, index) => (
						<ResultRow key={`${index} ${result.command}`} id={`${listId}-${index}`} result={result} selected={index === state.selected} session={session} index={index} />
					))}
				</Listbox>
			)}
			{state.sent && <Sent state={state} />}
			{kind === "command" && <p className="ai-foot">Inserted at your prompt; press Enter yourself to run it.</p>}
		</dialog>
	);
}

/** ↑/↓, Enter, Ctrl+C or ⌘C on the results. */
function resultKey(event: React.KeyboardEvent, session: Session, state: AiPanelState): void {
	const copyKey = (isMac ? event.metaKey : event.ctrlKey) && event.key.toLowerCase() === "c" && !globalThis.getSelection()?.toString();
	if (copyKey) {
		event.preventDefault();
		void session.ai.copy();
		return;
	}
	if (state.results.length === 0) return;
	if (event.key === "ArrowDown" || event.key === "ArrowUp") {
		event.preventDefault();
		session.ai.choose(state.selected + (event.key === "ArrowDown" ? 1 : -1));
	} else if (event.key === "Enter" && event.target instanceof HTMLElement && event.target.getAttribute("role") === "listbox") {
		event.preventDefault();
		session.ai.insertByKey();
	}
}

/**
 * A held key repeats: a held Enter must not ask, then insert, then run. Only ↑/↓ and the field's own typing (a held
 * letter or Backspace) may repeat in the panel.
 */
function ignoredRepeat(event: React.KeyboardEvent, field: HTMLInputElement | null): boolean {
	if (!event.repeat) return false;
	if (event.key === "Enter") return true;
	return !Object.is(event.target, field) && event.key !== "ArrowDown" && event.key !== "ArrowUp";
}

/** Where the panel goes: below the cursor where it fits, otherwise above it; at the bottom left without a cursor. */
function placement(at: CellBox | null, fit: { above: boolean; left: number }): React.CSSProperties {
	if (!at) return { bottom: 8, left: 8 };
	if (fit.above) return { bottom: `calc(100% - ${at.top - 4}px)`, left: fit.left };
	return { top: at.top + at.height + 4, left: fit.left };
}

/** The folder that goes with "Suggest a command", shown before anything is sent (it comes from the terminal). */
function FolderNote({ folder }: Readonly<{ folder: string | null }>) {
	const sent = folderToSend(folder);
	return <p className="ai-sent-context">{sent ? <>Also sent: the folder <code className="mono">{sent}</code></> : "Only your words are sent."}</p>;
}

function ResultRow({ id, result, selected, session, index }: Readonly<{ id: string; result: AiResult; selected: boolean; session: Session; index: number }>) {
	return (
		<ListboxOption id={id} className="ai-result" selected={selected} onClick={() => session.ai.choose(index)}>
			<code className="ai-command mono">{result.command}</code>
			{result.explanation && <span className="ai-explanation">{result.explanation}</span>}
			<span className="ai-actions">
				{result.problem === null ? (
					<button className="btn small primary" tabIndex={-1} onClick={() => session.ai.insert(index)}>
						<CornerDownLeft size={13} /> Insert
					</button>
				) : (
					<span className="ai-copy-only">{result.problem}</span>
				)}
				<button className="btn small" tabIndex={-1} onClick={() => void session.ai.copy(index)}>
					<Copy size={13} /> Copy
				</button>
			</span>
		</ListboxOption>
	);
}

/** "What was sent": exactly the text that left the page, after redaction. */
function Sent({ state }: Readonly<{ state: AiPanelState }>) {
	const { sent, redacted } = state;
	if (!sent) return null;
	const secrets = redacted === 1 ? "secret" : "secrets";
	return (
		<details className="ai-sent">
			<summary>
				What was sent{redacted > 0 ? ` (${redacted} ${secrets} replaced with «redacted»)` : ""}
			</summary>
			<pre className="mono">{sent.input}</pre>
			{sent.context.cwd && <p className="ai-sent-context">Folder: {sent.context.cwd}</p>}
		</details>
	);
}

/** "Explain" over the terminal while text is selected in it, for the pointer and touch (a long press selects). */
export function AiExplainButton({ session }: Readonly<{ session: Session }>) {
	const [selected, setSelected] = useState(() => session.term.hasSelection());
	const open = useStore(session.ai.store, state => state.open);
	useEffect(() => {
		const subscription = session.term.onSelectionChange(() => setSelected(session.term.hasSelection()));
		return () => subscription.dispose();
	}, [session]);
	if (!selected || open || !aiOffers("explain")) return null;
	return (
		<button className="btn small ai-explain" onMouseDown={event => event.preventDefault()} onClick={() => session.ai.explain()}>
			<Sparkles size={13} /> Explain
		</button>
	);
}

/** The "AI" chip of a terminal's status bar while AI suggestions are on; it opens the panel, and says when it sends. */
export function AiChip({ session }: Readonly<{ session: Session }>) {
	const sending = useStore(session.ai.store, state => state.phase === "sending");
	return (
		<button className="status-item status-button ai-chip" data-sending={sending || undefined} onClick={() => session.ai.start()} title="AI suggestions are on: explain the selection, or suggest a command">
			<Sparkles size={12} />
			{sending ? "AI · sending" : "AI"}
		</button>
	);
}
