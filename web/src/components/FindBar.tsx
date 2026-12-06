import { CaseSensitive, ChevronDown, ChevronUp, X } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { currentTheme } from "../lib/settings";
import type { Session } from "../ssh/session";
import { searchDecorations } from "../ssh/terminalTheme";

interface Results {
	index: number;
	count: number;
}

function countText(results: Results): string {
	return results.count === 0 ? "No results" : `${results.index + 1} of ${results.count}`;
}

/** Search in the terminal's scrollback (Ctrl+Shift+F). */
export function FindBar({ session }: Readonly<{ session: Session }>) {
	const [query, setQuery] = useState(() => {
		const selection = session.term.getSelection();
		return selection && !selection.includes("\n") ? selection : "";
	});
	const [caseSensitive, setCaseSensitive] = useState(false);
	const [results, setResults] = useState<Results | null>(null);
	const input = useRef<HTMLInputElement>(null);

	useEffect(() => {
		const subscription = session.search.onDidChangeResults(event => setResults({ index: event.resultIndex, count: event.resultCount }));
		input.current?.focus();
		input.current?.select();
		return () => subscription.dispose();
	}, [session]);

	const find = (text: string, direction: "next" | "previous", incremental = false, matchCase = caseSensitive) => {
		if (!text) {
			session.search.clearDecorations();
			setResults(null);
			return;
		}
		const options = { caseSensitive: matchCase, incremental, decorations: searchDecorations(currentTheme()) };
		if (direction === "next") session.search.findNext(text, options);
		else session.search.findPrevious(text, options);
	};

	// Esc closes the bar from whichever of its controls has the focus.
	const closeOnEscape = (event: React.KeyboardEvent) => {
		if (event.key === "Escape") {
			event.stopPropagation();
			session.setFindOpen(false);
		}
	};

	return (
		<div className="findbar" role="search">
			<input
				ref={input}
				className="input"
				placeholder="Find in terminal"
				aria-label="Find in terminal"
				value={query}
				spellCheck={false}
				onChange={event => {
					setQuery(event.target.value);
					find(event.target.value, "next", true);
				}}
				onKeyDown={event => {
					closeOnEscape(event);
					if (event.key === "Enter") {
						event.preventDefault();
						find(query, event.shiftKey ? "previous" : "next");
					}
				}}
			/>
			<span className="find-count tabular" aria-live="polite">
				{query && results ? countText(results) : ""}
			</span>
			<button
				className="icon-btn small"
				aria-pressed={caseSensitive}
				title="Match case"
				aria-label="Match case"
				onKeyDown={closeOnEscape}
				onClick={() => {
					setCaseSensitive(!caseSensitive);
					find(query, "next", true, !caseSensitive);
				}}
			>
				<CaseSensitive size={15} />
			</button>
			<button className="icon-btn small" disabled={!query} onKeyDown={closeOnEscape} onClick={() => find(query, "previous")} title="Previous (Shift+Enter)" aria-label="Previous match">
				<ChevronUp size={15} />
			</button>
			<button className="icon-btn small" disabled={!query} onKeyDown={closeOnEscape} onClick={() => find(query, "next")} title="Next (Enter)" aria-label="Next match">
				<ChevronDown size={15} />
			</button>
			<button className="icon-btn small" onKeyDown={closeOnEscape} onClick={() => session.setFindOpen(false)} title="Close (Esc)" aria-label="Close find">
				<X size={14} />
			</button>
		</div>
	);
}
