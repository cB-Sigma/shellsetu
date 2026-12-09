import { Download, FileQuestion, LoaderCircle, Pencil, Save, X } from "lucide-react";
import { useEffect, useId, useMemo, useState } from "react";
import { formatBytes, formatModified } from "../../lib/format";
import type { FilesController } from "../../sftp/files";
import { encodeText, IMAGE_PREVIEW_LIMIT, openText, previewKind, TEXT_PREVIEW_LIMIT, type ReadOnlyReason } from "../../sftp/listing";
import { enqueueDownload } from "../../sftp/transfers";
import type { FileEntry } from "../../ssh/api";
import { errorLine } from "../../ssh/errors";
import type { BaseSession } from "../../ssh/base";
import { confirm, toast } from "../../ui";
import { ScrollRegion } from "../aria";
import { Dialog } from "../Dialog";

type Content =
	| { kind: "loading" }
	| { kind: "text"; text: string; truncated: boolean; size: number; readOnly: ReadOnlyReason | null }
	| { kind: "image"; url: string }
	| { kind: "none"; reason: string }
	| { kind: "error"; message: string };

/** What each reason means for the person looking at the file. */
const READ_ONLY_DETAIL: Record<ReadOnlyReason, string> = {
	"Not valid UTF-8": "Bytes that are not text are shown as \ufffd. Saving from here would replace them, so editing is off.",
	"Too large to edit here": "Only the beginning is shown, so it cannot be saved from here.",
	"Starts with a byte-order mark": "Saving from here would drop the mark, so editing is off.",
	"Windows line endings": "Saving from here would turn CRLF into LF on every line, so editing is off.",
};

/**
 * Preview of a remote file: text, images, or a pointer to Download. Text can be edited only when saving writes back
 * exactly what was edited (see openText); otherwise it is shown read-only with the reason.
 */
export default function Viewer({ session, controller, entry }: Readonly<{ session: BaseSession; controller: FilesController; entry: FileEntry }>) {
	const titleId = useId();
	const [content, setContent] = useState<Content>(() => {
		const kind = previewKind(entry);
		return kind.kind === "none" ? { kind: "none", reason: kind.reason } : { kind: "loading" };
	});
	const [draft, setDraft] = useState<string | null>(null);
	const [saving, setSaving] = useState(false);

	useEffect(() => {
		const kind = previewKind(entry);
		if (kind.kind === "none") return;
		let stale = false;
		(async () => {
			const sftp = await session.sftp();
			if (kind.kind === "image") {
				const { data, truncated } = await sftp.read(entry.path, IMAGE_PREVIEW_LIMIT);
				if (stale) return;
				if (truncated) return setContent({ kind: "none", reason: "This image is too large to preview." });
				// A data: URL, not a blob: URL: the page's Content-Security-Policy allows images from 'self' and data: only.
				const url = await dataUrl(new Blob([data as BlobPart], { type: kind.mime }));
				if (!stale) setContent({ kind: "image", url });
				return;
			}
			const { data, truncated, size } = await sftp.read(entry.path, TEXT_PREVIEW_LIMIT);
			if (stale) return;
			const opened = openText(data, truncated);
			if (opened.kind === "binary") return setContent({ kind: "none", reason: "This looks like a binary file." });
			setContent({ kind: "text", text: opened.text, truncated, size, readOnly: opened.readOnly });
		})().catch((error: unknown) => !stale && setContent({ kind: "error", message: errorLine(error) }));
		return () => {
			stale = true;
		};
	}, [session, entry]);

	const dirty = draft !== null && content.kind === "text" && draft !== content.text;

	const close = async () => {
		if (dirty && !(await confirm({ title: "Discard your changes?", body: `Your edits to ${entry.name} have not been saved.`, confirmLabel: "Discard", danger: true }))) return;
		controller.closeViewer();
	};

	const save = async () => {
		if (draft === null || saving) return;
		setSaving(true);
		try {
			const sftp = await session.sftp();
			const data = encodeText(draft);
			await sftp.write(entry.path, data);
			setContent({ kind: "text", text: draft, truncated: false, size: data.length, readOnly: null });
			setDraft(null);
			toast(`Saved ${entry.name}`, "ok");
			void controller.refresh();
		} catch (error) {
			toast(`Couldn't save: ${errorLine(error)}`, "error");
		} finally {
			setSaving(false);
		}
	};

	const download = () => {
		enqueueDownload(session, entry.path, entry.name, entry.size);
		toast(`Downloading ${entry.name}`);
	};

	const editable = content.kind === "text" && content.readOnly === null;

	return (
		<Dialog onClose={() => void close()} labelledBy={titleId} width={980} className="viewer" dismissable={!dirty}>
			<header className="viewer-head">
				<div className="viewer-title">
					<h2 id={titleId} className="truncate">
						{entry.name}
					</h2>
					<span className="truncate">
						<span className="mono">{entry.path}</span> · {formatBytes(entry.size)} · {entry.modeText} · {formatModified(entry.modified)}
					</span>
				</div>
				{editable &&
					(draft === null ? (
						<button className="btn small" onClick={() => setDraft(content.text)}>
							<Pencil size={13} /> Edit
						</button>
					) : (
						<>
							<button className="btn small ghost" disabled={saving} onClick={() => setDraft(null)}>
								Cancel
							</button>
							<button className="btn small primary" disabled={!dirty || saving} onClick={() => void save()}>
								{saving ? <LoaderCircle size={13} className="spin" /> : <Save size={13} />} Save
							</button>
						</>
					))}
				<button className="btn small" onClick={download}>
					<Download size={13} /> Download
				</button>
				<button className="icon-btn" onClick={() => void close()} aria-label="Close preview">
					<X size={16} />
				</button>
			</header>

			{content.kind === "text" && (content.readOnly || content.truncated) && (
				<output className="viewer-notice">
					<span>
						{content.readOnly && (
							<>
								<strong>{content.readOnly}.</strong> {READ_ONLY_DETAIL[content.readOnly]}{" "}
							</>
						)}
						{content.truncated && `Showing the first ${formatBytes(TEXT_PREVIEW_LIMIT)} of ${formatBytes(content.size)}.`}
					</span>
					<button className="btn small" onClick={download}>
						<Download size={13} /> Download to edit
					</button>
				</output>
			)}

			<div className="viewer-body" data-kind={content.kind} tabIndex={-1} data-autofocus>
				{content.kind === "loading" && (
					<output className="viewer-center">
						<LoaderCircle size={18} className="spin" />
						<span>Loading…</span>
					</output>
				)}
				{content.kind === "text" &&
					(draft === null ? (
						<TextView text={content.text} />
					) : (
						<textarea
							className="viewer-editor"
							aria-label={`Contents of ${entry.name}`}
							value={draft}
							autoFocus // NOSONAR: the editor the person just opened
							spellCheck={false}
							onChange={event => setDraft(event.target.value)}
							onKeyDown={event => {
								if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "s") {
									event.preventDefault();
									void save();
								}
							}}
						/>
					))}
				{content.kind === "image" && <ImageView url={content.url} name={entry.name} />}
				{(content.kind === "none" || content.kind === "error") && (
					<div className="viewer-center" role={content.kind === "error" ? "alert" : undefined}>
						<FileQuestion size={28} />
						<strong>{content.kind === "error" ? "Couldn't open this file" : "No preview"}</strong>
						<span>{content.kind === "error" ? content.message : content.reason}</span>
						<button className="btn primary" onClick={download}>
							<Download size={14} /> Download
						</button>
					</div>
				)}
			</div>
		</Dialog>
	);
}

function TextView({ text }: Readonly<{ text: string }>) {
	const lines = useMemo(() => {
		let count = 1;
		for (let i = text.indexOf("\n"); i >= 0; i = text.indexOf("\n", i + 1)) count++;
		if (text.endsWith("\n")) count--;
		return Array.from({ length: Math.max(1, count) }, (_, i) => i + 1).join("\n");
	}, [text]);
	if (text === "") return <div className="viewer-center">This file is empty.</div>;
	return (
		<ScrollRegion className="viewer-text">
			<pre className="gutter" aria-hidden="true">
				{lines}
			</pre>
			<pre className="code">{text}</pre>
		</ScrollRegion>
	);
}

function dataUrl(blob: Blob): Promise<string> {
	return new Promise((resolve, reject) => {
		const reader = new FileReader();
		// readAsDataURL gives a string.
		reader.onload = () => resolve(typeof reader.result === "string" ? reader.result : "");
		reader.onerror = () => reject(reader.error ?? new Error("The image could not be read."));
		reader.readAsDataURL(blob);
	});
}

/** An <img> never runs scripts, so an SVG from the server is safe to show this way. */
function ImageView({ url, name }: Readonly<{ url: string; name: string }>) {
	const [failed, setFailed] = useState(false);
	if (failed) return <div className="viewer-center">This image could not be displayed.</div>;
	return (
		<div className="viewer-image">
			<img src={url} alt={name} onError={() => setFailed(true)} />
		</div>
	);
}
