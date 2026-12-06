import { AlertCircle, CheckCircle2, Info, TriangleAlert } from "lucide-react";
import { useId, useRef, useState } from "react";
import { useStore } from "../lib/store";
import { closeRequest, uiStore, type ConfirmRequest, type PromptRequest, type Toast } from "../ui";
import { Dialog } from "./Dialog";

export function Toasts() {
	const toasts = useStore(uiStore, state => state.toasts);
	return (
		<div className="toasts" role="status" aria-live="polite">
			{toasts.map(toast => (
				<div key={toast.id} className="toast" data-tone={toast.tone}>
					<ToastIcon tone={toast.tone} />
					<span>{toast.message}</span>
				</div>
			))}
		</div>
	);
}

function ToastIcon({ tone }: Readonly<{ tone: Toast["tone"] }>) {
	if (tone === "error") return <AlertCircle size={15} />;
	return tone === "ok" ? <CheckCircle2 size={15} /> : <Info size={15} />;
}

/** Renders the confirm or prompt dialog currently requested through ui.ts. */
export function Requests() {
	const request = useStore(uiStore, state => state.request);
	if (!request) return null;
	return request.kind === "confirm" ? <ConfirmDialog request={request} /> : <PromptDialog request={request} />;
}

function ConfirmDialog({ request }: Readonly<{ request: ConfirmRequest }>) {
	const titleId = useId();
	const bodyId = useId();
	return (
		<Dialog onClose={() => closeRequest(false)} labelledBy={titleId} describedBy={bodyId} width={request.preview !== undefined ? 520 : 420}>
			<div className="dialog-head" style={{ paddingBottom: 20 }}>
				{request.danger && (
					<div className="dialog-icon" data-tone="danger">
						<TriangleAlert size={18} />
					</div>
				)}
				<div className="grow">
					<h2 id={titleId}>{request.title}</h2>
					<p id={bodyId}>{request.body}</p>
				</div>
			</div>
			{request.preview !== undefined && (
				<div className="dialog-body">
					<pre className="confirm-preview mono">{request.preview}</pre>
				</div>
			)}
			<div className="dialog-foot">
				<button className="btn" data-autofocus onClick={() => closeRequest(false)}>
					Cancel
				</button>
				<button className={`btn ${request.danger ? "danger" : "primary"}`} onClick={() => closeRequest(true)}>
					{request.confirmLabel}
				</button>
			</div>
		</Dialog>
	);
}

function PromptDialog({ request }: Readonly<{ request: PromptRequest }>) {
	const titleId = useId();
	const inputId = useId();
	const [value, setValue] = useState(request.initial);
	const [error, setError] = useState<string | null>(null);
	const [busy, setBusy] = useState(false);
	const selected = useRef(false);

	const submit = async (event: React.FormEvent) => {
		event.preventDefault();
		if (busy || !value.trim()) return;
		setBusy(true);
		setError(null);
		try {
			await request.submit(value.trim());
			closeRequest(true);
		} catch (reason) {
			setError(reason instanceof Error ? reason.message : String((reason as { message?: string })?.message ?? reason));
			setBusy(false);
		}
	};

	return (
		<Dialog onClose={() => closeRequest(false)} labelledBy={titleId} width={400}>
			<form onSubmit={submit} style={{ display: "contents" }}>
				<div className="dialog-head">
					<h2 id={titleId}>{request.title}</h2>
				</div>
				<div className="dialog-body">
					<div className="field">
						<label htmlFor={inputId}>{request.label}</label>
						<input
							id={inputId}
							className="input mono"
							value={value}
							data-autofocus=""
							spellCheck={false}
							autoComplete="off"
							aria-invalid={error ? true : undefined}
							onChange={event => {
								setValue(event.target.value);
								setError(null);
							}}
							onFocus={event => {
								if (selected.current) return;
								selected.current = true;
								const dot = request.selectStem ? request.initial.lastIndexOf(".") : -1;
								event.target.setSelectionRange(0, dot > 0 ? dot : request.initial.length);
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
					<button type="button" className="btn" onClick={() => closeRequest(false)}>
						Cancel
					</button>
					<button type="submit" className="btn primary" disabled={busy || !value.trim()}>
						{request.confirmLabel}
					</button>
				</div>
			</form>
		</Dialog>
	);
}
