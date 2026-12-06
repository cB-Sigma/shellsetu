import { ClipboardPaste, Pencil, Play, Plus, ScrollText, Trash2, X } from "lucide-react";
import { useId, useState } from "react";
import { exportSnippets, importSnippets, removeSnippet, replaceSnippets, saveSnippet, snippetsStore, type Snippet } from "../../lib/snippets";
import { useStore } from "../../lib/store";
import { activeSession } from "../../ssh/sessions";
import { closeDialog, copyText, runSnippet, toast } from "../../ui";
import { Dialog } from "../Dialog";

type Mode = { kind: "list" } | { kind: "edit"; snippet: Snippet | null } | { kind: "transfer" };

/** Saved one-line commands: run them in the active session, or paste them at the prompt to edit first. */
export function SnippetsDialog() {
	const titleId = useId();
	const snippets = useStore(snippetsStore);
	const [mode, setMode] = useState<Mode>({ kind: "list" });
	// Snippets are typed into a shell: only a terminal tab can take them.
	const front = activeSession();
	const session = front?.kind === "terminal" ? front : null;
	const live = session?.state.status === "connected";

	const use = (snippet: Snippet, run: boolean) => {
		if (!session || !runSnippet(session, snippet.command, run)) return;
		closeDialog();
		// Closing hands focus back to the button that opened the dialog; the command went to the terminal, so the
		// keyboard should follow it there.
		setTimeout(() => session.focus(), 0);
	};

	return (
		<Dialog onClose={closeDialog} labelledBy={titleId} width={560} className="snippets">
			<div className="dialog-head">
				<div className="dialog-icon">
					<ScrollText size={18} />
				</div>
				<div className="grow">
					<h2 id={titleId}>Snippets</h2>
					<p>Commands you use often. Stored as plain text in this browser: never put passwords or tokens in one.</p>
				</div>
				<button className="icon-btn" onClick={closeDialog} aria-label="Close snippets">
					<X size={16} />
				</button>
			</div>

			<Body mode={mode} setMode={setMode} snippets={snippets} live={live} onUse={use} />
		</Dialog>
	);
}

/** What the dialog shows under its heading: the list, the form for one snippet, or import and export. */
function Body({ mode, setMode, snippets, live, onUse }: Readonly<{ mode: Mode; setMode(mode: Mode): void; snippets: readonly Snippet[]; live: boolean; onUse(snippet: Snippet, run: boolean): void }>) {
	const toList = () => setMode({ kind: "list" });
	if (mode.kind === "edit") return <SnippetForm snippet={mode.snippet} onDone={toList} />;
	if (mode.kind === "transfer") return <Transfer snippets={snippets} onDone={toList} />;
	return (
		<>
			<div className="dialog-body snippets-body">
				{snippets.length === 0 ? (
					<div className="snippets-empty">
						<strong>No snippets yet</strong>
						<span>Save a command once, then run it in any session from here or from the command palette.</span>
						<button className="btn primary" data-autofocus onClick={() => setMode({ kind: "edit", snippet: null })}>
							<Plus size={14} /> New snippet
						</button>
					</div>
				) : (
					<ul className="snippet-list">
						{snippets.map(snippet => (
							<li key={snippet.id} className="snippet">
								<div className="snippet-text">
									<strong className="truncate">{snippet.name}</strong>
									<code className="truncate" title={snippet.command}>
										{snippet.command}
									</code>
								</div>
								<button className="btn small primary" disabled={!live} onClick={() => onUse(snippet, true)} title={live ? "Type it and press Enter" : "Needs a connected terminal"} aria-label={`Run ${snippet.name}`}>
									<Play size={12} /> Run
								</button>
								<button className="btn small" disabled={!live} onClick={() => onUse(snippet, false)} title={live ? "Type it at the prompt without pressing Enter" : "Needs a connected terminal"} aria-label={`Paste ${snippet.name}`}>
									<ClipboardPaste size={12} /> Paste
								</button>
								<button className="icon-btn small" onClick={() => setMode({ kind: "edit", snippet })} title="Edit" aria-label={`Edit ${snippet.name}`}>
									<Pencil size={13} />
								</button>
								<button className="icon-btn small" onClick={() => removeSnippet(snippet.id)} title="Delete" aria-label={`Delete ${snippet.name}`}>
									<Trash2 size={13} />
								</button>
							</li>
						))}
					</ul>
				)}
				{snippets.length > 0 && !live && <p className="snippets-note">Open a connected terminal tab to run or paste a snippet.</p>}
			</div>
			<div className="dialog-foot">
				<button className="btn ghost" onClick={() => setMode({ kind: "transfer" })}>
					Import / export
				</button>
				<span className="grow" />
				{snippets.length > 0 && (
					<button className="btn" data-autofocus onClick={() => setMode({ kind: "edit", snippet: null })}>
						<Plus size={14} /> New snippet
					</button>
				)}
			</div>
		</>
	);
}

function SnippetForm({ snippet, onDone }: Readonly<{ snippet: Snippet | null; onDone(): void }>) {
	const nameId = useId();
	const commandId = useId();
	const [name, setName] = useState(snippet?.name ?? "");
	const [command, setCommand] = useState(snippet?.command ?? "");
	const [error, setError] = useState<string | null>(null);

	const submit = (event: React.FormEvent) => {
		event.preventDefault();
		try {
			saveSnippet(name, command, snippet?.id);
			onDone();
		} catch (reason) {
			setError(reason instanceof Error ? reason.message : String(reason));
		}
	};

	return (
		<form onSubmit={submit} style={{ display: "contents" }}>
			<div className="dialog-body snippets-body">
				<div className="field">
					<label htmlFor={nameId}>Name</label>
					<input id={nameId} className="input" data-autofocus="" value={name} autoComplete="off" placeholder="Disk usage" onChange={event => {
							setName(event.target.value);
							setError(null);
						}}
					/>
				</div>
				<div className="field">
					<label htmlFor={commandId}>Command (one line)</label>
					<input id={commandId} className="input mono" value={command} autoComplete="off" spellCheck={false} autoCapitalize="off" placeholder="df -h" onChange={event => {
							setCommand(event.target.value);
							setError(null);
						}}
					/>
					{error && (
						<span className="field-error" role="alert">
							{error}
						</span>
					)}
				</div>
			</div>
			<div className="dialog-foot">
				<span className="grow" />
				<button type="button" className="btn" onClick={onDone}>
					Cancel
				</button>
				<button type="submit" className="btn primary">
					{snippet ? "Save" : "Add snippet"}
				</button>
			</div>
		</form>
	);
}

function importSummary(added: number, skipped: number): string {
	if (added === 0) return "Nothing new to import";
	const skippedNote = skipped ? `, skipped ${skipped}` : "";
	return `Imported ${added} ${added === 1 ? "snippet" : "snippets"}${skippedNote}`;
}

function Transfer({ snippets, onDone }: Readonly<{ snippets: readonly Snippet[]; onDone(): void }>) {
	const textId = useId();
	const [text, setText] = useState(() => exportSnippets(snippets));
	const [error, setError] = useState<string | null>(null);

	const merge = () => {
		try {
			const result = importSnippets(snippetsStore.get(), text);
			replaceSnippets(result.snippets);
			toast(importSummary(result.added, result.skipped), result.added ? "ok" : "neutral");
			onDone();
		} catch (reason) {
			setError(reason instanceof Error ? reason.message : String(reason));
		}
	};

	return (
		<>
			<div className="dialog-body snippets-body">
				<div className="field">
					<label htmlFor={textId}>Snippets as JSON: copy this to export, or paste an export here and import it</label>
					<textarea id={textId} className="input mono" rows={10} value={text} spellCheck={false} data-autofocus="" aria-invalid={error ? true : undefined} onChange={event => {
							setText(event.target.value);
							setError(null);
						}}
					/>
					{error && (
						<span className="field-error" role="alert">
							{error}
						</span>
					)}
				</div>
			</div>
			<div className="dialog-foot">
				<button className="btn ghost" onClick={() => void copyText(text, "Snippets copied")}>
					Copy
				</button>
				<span className="grow" />
				<button className="btn" onClick={onDone}>
					Back
				</button>
				<button className="btn primary" onClick={merge}>
					Import
				</button>
			</div>
		</>
	);
}
