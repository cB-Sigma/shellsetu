import { LoaderCircle, ShieldCheck } from "lucide-react";
import { useId, useState } from "react";
import { CLASSES, hasPermission, KINDS, parseOctal, symbolic, toOctal, withPermission } from "../../lib/chmod";
import type { FilesController } from "../../sftp/files";
import type { FileEntry } from "../../ssh/api";
import { errorLine } from "../../ssh/errors";
import { toast } from "../../ui";
import { Dialog } from "../Dialog";

const CLASS_LABEL = { owner: "Owner", group: "Group", other: "Others" } as const;
const KIND_LABEL = { read: "Read", write: "Write", execute: "Execute" } as const;

/** chmod for one entry: nine checkboxes and the octal number, each following the other. */
export function PermissionsDialog({ controller, entry, onClose }: Readonly<{ controller: FilesController; entry: FileEntry; onClose(): void }>) {
	const titleId = useId();
	const octalId = useId();
	const original = entry.mode & 0o7777;
	const [mode, setMode] = useState(original);
	const [octal, setOctal] = useState(() => toOctal(original));
	const [busy, setBusy] = useState(false);
	const [error, setError] = useState<string | null>(null);
	const valid = parseOctal(octal) !== null;
	const folder = entry.kind === "directory";

	const change = (next: number) => {
		setMode(next);
		setOctal(toOctal(next));
		setError(null);
	};

	const apply = async (event: React.FormEvent) => {
		event.preventDefault();
		if (!valid || busy) return;
		setBusy(true);
		try {
			await controller.chmod(entry, mode);
			toast(`Permissions of ${entry.name} set to ${toOctal(mode)}`, "ok");
			onClose();
		} catch (reason) {
			setError(errorLine(reason));
			setBusy(false);
		}
	};

	return (
		<Dialog onClose={onClose} labelledBy={titleId} width={420} className="permissions">
			<form onSubmit={apply} style={{ display: "contents" }}>
				<div className="dialog-head">
					<div className="dialog-icon">
						<ShieldCheck size={18} />
					</div>
					<div className="grow">
						<h2 id={titleId}>Permissions of “{entry.name}”</h2>
						<p className="mono">
							uid {entry.uid} · gid {entry.gid}
						</p>
					</div>
				</div>
				<div className="dialog-body">
					<table className="perm-grid">
						<thead>
							<tr>
								<td />
								{KINDS.map(kind => (
									<th key={kind} scope="col">
										{KIND_LABEL[kind]}
										{folder && kind === "execute" ? " (enter)" : ""}
									</th>
								))}
							</tr>
						</thead>
						<tbody>
							{CLASSES.map(who => (
								<tr key={who}>
									<th scope="row">{CLASS_LABEL[who]}</th>
									{KINDS.map(kind => (
										<td key={kind}>
											<input
												type="checkbox"
												aria-label={`${CLASS_LABEL[who]} ${KIND_LABEL[kind].toLowerCase()}`}
												checked={hasPermission(mode, who, kind)}
												onChange={event => change(withPermission(mode, who, kind, event.target.checked))}
											/>
										</td>
									))}
								</tr>
							))}
						</tbody>
					</table>
					<div className="perm-octal">
						<label htmlFor={octalId}>Octal</label>
						<input
							id={octalId}
							className="input mono"
							data-autofocus=""
							inputMode="numeric"
							maxLength={4}
							value={octal}
							aria-invalid={!valid || undefined}
							onChange={event => {
								setOctal(event.target.value);
								setError(null);
								const parsed = parseOctal(event.target.value);
								if (parsed !== null) setMode(parsed);
							}}
						/>
						<output className="mono" aria-label="Symbolic form">
							{symbolic(mode)}
						</output>
					</div>
					{!valid && <span className="field-error">Three or four digits from 0 to 7, like 644 or 0755.</span>}
					{error && (
						<span className="field-error" role="alert">
							{error}
						</span>
					)}
				</div>
				<div className="dialog-foot">
					<span className="grow" />
					<button type="button" className="btn" onClick={onClose}>
						Cancel
					</button>
					<button type="submit" className="btn primary" disabled={!valid || busy || mode === original}>
						{busy && <LoaderCircle size={13} className="spin" />} Apply
					</button>
				</div>
			</form>
		</Dialog>
	);
}
