import { ShieldAlert, ShieldQuestion } from "lucide-react";
import { useId, useState } from "react";
import { keyTypeLabel } from "../ssh/identity";
import type { HostKeyPrompt } from "../ssh/base";
import type { AnySession } from "../ssh/sessions";
import { Dialog } from "./Dialog";
import { shownAddress } from "../lib/address";

/** Asks before trusting a host key: a calm question the first time, a blocking warning when the key changed. */
export function HostKeyDialog({ session, prompt }: Readonly<{ session: AnySession; prompt: HostKeyPrompt }>) {
	const titleId = useId();
	const bodyId = useId();
	const checkId = useId();
	const [verified, setVerified] = useState(false);
	const { info, known } = prompt;
	const host = session.target.name;

	if (prompt.kind === "changed") {
		return (
			<Dialog onClose={() => session.answerHostKey(false)} labelledBy={titleId} describedBy={bodyId} width={540} tone="danger" dismissable={false}>
				<div className="dialog-head">
					<div className="dialog-icon" data-tone="danger">
						<ShieldAlert size={18} />
					</div>
					<div className="grow">
						<h2 id={titleId}>The host key for {host} has changed</h2>
						<p id={bodyId}>
							The server is presenting a different key than the one you trusted{known ? ` on ${new Date(known.addedAt).toLocaleDateString(undefined, { dateStyle: "medium" })}` : ""}. The server may have
							been reinstalled, or someone may be intercepting this connection.
						</p>
					</div>
				</div>
				<div className="dialog-body">
					<dl className="facts">
						<dt>Trusted before</dt>
						<dd className="mono">
							{known ? `${keyTypeLabel(known.type)} ${known.fingerprint}` : "—"}
							{known?.caFingerprint && <div className="fact-aside">CA {known.caFingerprint}</div>}
						</dd>
						<dt>Presented now</dt>
						<dd className="mono tone-error">
							{keyTypeLabel(info.type)} {info.fingerprint}
							{info.isCertificate && info.caFingerprint && <div className="fact-aside">CA {info.caFingerprint}</div>}
						</dd>
					</dl>
					<label className="check" htmlFor={checkId}>
						<input id={checkId} type="checkbox" checked={verified} onChange={event => setVerified(event.target.checked)} />
						<span>I have verified the new fingerprint with the server's owner.</span>
					</label>
				</div>
				<div className="dialog-foot">
					<button className="btn danger" disabled={!verified} onClick={() => session.answerHostKey(true)}>
						Replace key and connect
					</button>
					<span className="grow" />
					<button className="btn" data-autofocus onClick={() => session.answerHostKey(false)}>
						Don't connect
					</button>
				</div>
			</Dialog>
		);
	}

	return (
		<Dialog onClose={() => session.answerHostKey(false)} labelledBy={titleId} describedBy={bodyId} width={500} dismissable={false}>
			<div className="dialog-head">
				<div className="dialog-icon">
					<ShieldQuestion size={18} />
				</div>
				<div className="grow">
					<h2 id={titleId}>Trust {host}?</h2>
					<p id={bodyId}>
						This is the first connection to this host from this browser. Compare the fingerprint with one you know to be right before continuing.
					</p>
				</div>
			</div>
			<div className="dialog-body">
				<dl className="facts">
					<dt>Host</dt>
					<dd>
						{host} <span className="fact-aside">({shownAddress(session.shownTarget())})</span>
					</dd>
					<dt>Key type</dt>
					<dd>{info.isCertificate ? `${keyTypeLabel(info.type)} host certificate` : keyTypeLabel(info.type)}</dd>
					<dt>Fingerprint</dt>
					<dd className="mono">{info.fingerprint}</dd>
					{info.isCertificate && info.caFingerprint && (
						<>
							<dt>Signed by CA</dt>
							<dd className="mono">{info.caFingerprint}</dd>
						</>
					)}
				</dl>
				{info.isCertificate && <p className="dialog-aside">Trusting this host trusts its certificate authority for {host}, so a renewed host certificate is accepted without asking again.</p>}
			</div>
			<div className="dialog-foot">
				<span className="grow">Remembered in this browser.</span>
				<button className="btn" onClick={() => session.answerHostKey(false)}>
					Cancel
				</button>
				<button className="btn primary" data-autofocus onClick={() => session.answerHostKey(true)}>
					Trust and connect
				</button>
			</div>
		</Dialog>
	);
}
