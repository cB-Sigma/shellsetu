import { ArrowDownToLine, ArrowUpFromLine, Check, ChevronDown, CircleAlert, RotateCw, Trash2, X } from "lucide-react";
import { useState } from "react";
import { formatBytes, formatDuration, formatSpeed } from "../../lib/format";
import { useStore } from "../../lib/store";
import { fraction } from "../../sftp/speed";
import { cancelTransfer, clearFinished, isFinished, PartialChangedError, removePartial, removeTransfer, retryTransfer, transfersStore, type TransferItem } from "../../sftp/transfers";
import { errorLine } from "../../ssh/errors";
import { sessionsStore } from "../../ssh/sessions";
import { toast } from "../../ui";

function describe(item: TransferItem): string {
	const total = item.size === undefined ? null : formatBytes(item.size);
	const ofTotal = total ? ` · ${total}` : "";
	switch (item.status) {
		case "queued":
			return `Waiting${ofTotal}`;
		case "done":
			return `${item.kind === "upload" ? "Uploaded" : "Downloaded"}${ofTotal}`;
		case "cancelled":
			return item.partial ? "Cancelled · part of the file is on the server" : "Cancelled";
		case "failed":
			return `${item.error ?? "Failed"}${item.partial ? " · part of the file is on the server" : ""}`;
		default:
			return describeProgress(item, total);
	}
}

/** A transfer under way: how much of how much, how fast and how long still. */
function describeProgress(item: TransferItem, total: string | null): string {
	const parts = [total ? `${formatBytes(item.transferred)} of ${total}` : formatBytes(item.transferred)];
	if (item.speed > 0) {
		parts.push(formatSpeed(item.speed));
		if (item.eta !== null) parts.push(`${formatDuration(item.eta)} left`);
	}
	return parts.join(" · ");
}

function TransferIcon({ item }: Readonly<{ item: TransferItem }>) {
	if (item.status === "done") return <Check size={13} strokeWidth={3} />;
	if (item.status === "failed") return <CircleAlert size={13} />;
	return item.kind === "upload" ? <ArrowUpFromLine size={13} /> : <ArrowDownToLine size={13} />;
}

/** Uploads and downloads in progress, in the file browser of a Files tab: beside the list when it is wide, under it when narrow. */
export function TransfersTray() {
	const items = useStore(transfersStore);
	const [open, setOpen] = useState(true);
	if (items.length === 0) return null;
	const running = items.filter(item => !isFinished(item.status)).length;
	const finished = items.length - running;

	return (
		<section className="transfers" aria-label="Transfers">
			<header className="transfers-head">
				<button className="transfers-toggle" aria-expanded={open} onClick={() => setOpen(!open)}>
					<ChevronDown size={14} data-open={open || undefined} />
					<span>Transfers</span>
					<span className="count">{running > 0 ? `${running} active` : `${finished} finished`}</span>
				</button>
				{finished > 0 && (
					<button className="btn ghost small" onClick={clearFinished}>
						Clear finished
					</button>
				)}
			</header>
			{open && (
				<ul className="transfers-list">
					{[...items].reverse().map(item => (
						<TransferRow key={item.id} item={item} />
					))}
				</ul>
			)}
		</section>
	);
}

function TransferRow({ item }: Readonly<{ item: TransferItem }>) {
	const progress = fraction(item.transferred, item.size);
	const active = item.status === "active" || item.status === "queued";
	const running = item.status === "active";
	// The partial file can only be deleted through the session that uploaded it, while that session is connected.
	const session = useStore(sessionsStore, state => state.sessions.find(candidate => candidate.id === item.sessionId));
	const deletePartial = () => {
		if (!session) return;
		removePartial(item.id, session).then(
			() => toast(`Deleted the partial ${item.name}`, "ok"),
			(error: unknown) => toast(error instanceof PartialChangedError ? error.message : `Couldn't delete the partial file: ${errorLine(error)}`, "error"),
		);
	};
	return (
		<li className="transfer" data-status={item.status}>
			<span className="transfer-icon" title={item.kind === "upload" ? "Upload" : "Download"}>
				<TransferIcon item={item} />
			</span>
			<div className="transfer-text">
				<span className="transfer-name truncate" title={`${item.host}:${item.remotePath}`}>
					{item.name}
				</span>
				<span className="transfer-sub truncate tabular">{describe(item)}</span>
			</div>
			{item.partial && session && (
				<button className="icon-btn small" onClick={deletePartial} title="Delete the partial file from the server" aria-label="Delete the partial file">
					<Trash2 size={12} />
				</button>
			)}
			{(item.status === "failed" || item.status === "cancelled") && (
				<button className="icon-btn small" onClick={() => retryTransfer(item.id)} title="Try again" aria-label={`Retry ${item.name}`}>
					<RotateCw size={12} />
				</button>
			)}
			<button
				className="icon-btn small"
				onClick={() => (active ? cancelTransfer(item.id) : removeTransfer(item.id))}
				title={active ? "Cancel" : "Remove from list"}
				aria-label={active ? `Cancel ${item.name}` : `Remove ${item.name} from the list`}
			>
				<X size={13} />
			</button>
			{running && (
				<div className="progress" data-indeterminate={progress === null || undefined}>
					{/* The bar is drawn by the span; the <progress> element is what a screen reader is told. */}
					<progress className="sr-only" aria-label={`${item.name} progress`} max={100} value={progress === null ? undefined : Math.round(progress * 100)} />
					<span style={{ width: `${(progress ?? 0) * 100}%` }} />
				</div>
			)}
		</li>
	);
}
