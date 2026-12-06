import { RotateCcw } from "lucide-react";
import { portField } from "../lib/ports";

/**
 * The port a listed server is opened on (lib/ports.ts), as typed: empty is the port it is listed on, which the
 * placeholder shows. What is typed is remembered for the server when the person connects.
 */
export function PortInput({ id, value, listed, onChange }: Readonly<{ id: string; value: string; listed: number; onChange(value: string): void }>) {
	return (
		<input
			id={id}
			className="input mono port-input"
			value={value}
			inputMode="numeric"
			maxLength={5}
			placeholder={String(listed)}
			spellCheck={false}
			autoComplete="off"
			aria-label="Port"
			title={`The port to connect to (${listed} when left empty)`}
			aria-invalid={portField(value) === undefined || undefined}
			onChange={event => onChange(event.target.value.trim())}
		/>
	);
}

/** Puts the port field back to the server's own port; shown only while another is typed. */
export function DefaultPort({ value, listed, onReset }: Readonly<{ value: string; listed: number; onReset(): void }>) {
	if (value === "" || portField(value) === listed) return null;
	return (
		<button type="button" className="btn ghost small" title={`Connect on port ${listed}, the server's own, from now on`} onClick={onReset}>
			<RotateCcw size={12} /> Default port
		</button>
	);
}
