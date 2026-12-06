import { CircleAlert, Clock, KeyRound, LoaderCircle, RefreshCw, Trash2, Upload } from "lucide-react";
import { certificateJob } from "../auth/certificate";
import { authStore } from "../auth/signIn";
import { useNow } from "../lib/hooks";
import { useStore } from "../lib/store";
import { certificateState, clearIdentity, expiryLabel, expiryTone, identityStore, keyTypeLabel, meterStep, shortFingerprint } from "../ssh/identity";
import { confirm, fixIdentity, openIdentityDialog } from "../ui";

/**
 * Pinned to the bottom of the sidebar: the identity connections use and how long its certificate has left. Imported
 * by the person, or, where the service signs certificates, obtained for them after sign-in.
 */
export function IdentityCard() {
	const { info } = useStore(identityStore);
	const signed = useStore(authStore, auth => auth.certificates);
	const signedIn = useStore(authStore, auth => auth.status === "signed_in");
	if (info) return <LoadedIdentity />;
	if (signed) return signedIn ? <PendingCertificate /> : null;
	return (
		<section className="identity identity-empty" aria-label="Identity">
			<button className="identity-import" onClick={() => openIdentityDialog()}>
				<span className="identity-import-icon">
					<Upload size={15} />
				</span>
				<span className="identity-import-text">
					<strong>Import identity</strong>
					<span>Private key and certificate</span>
				</span>
			</button>
		</section>
	);
}

/** Signed in, and the certificate is on its way or could not be had. */
function PendingCertificate() {
	const job = useStore(certificateJob);
	const failed = job.status === "error";
	return (
		<section className="identity" aria-label="Identity">
			<div className="identity-head">
				<span className="identity-icon" data-tone={failed ? "error" : undefined}>
					{failed ? <CircleAlert size={14} /> : <LoaderCircle size={14} className="spin" />}
				</span>
				<div className="identity-title">
					<strong>{failed ? "No certificate" : "Getting your certificate…"}</strong>
					<span>{failed ? "The certificate service did not sign one" : "A key is made in this tab and signed for you"}</span>
				</div>
			</div>
			{failed && (
				<>
					<p className="identity-note" role="alert">
						{job.error}
					</p>
					<button className="btn small" onClick={() => fixIdentity("missing")}>
						Try again
					</button>
				</>
			)}
		</section>
	);
}

function LoadedIdentity() {
	const info = useStore(identityStore, state => state.info)!;
	const signed = useStore(identityStore, state => state.source === "signed");
	const job = useStore(certificateJob);
	const now = useNow();
	const state = certificateState(info, now);
	const tone = expiryTone(state);
	const certificate = info.certificate;
	let remaining: number | null = null;
	if (certificate && (state.state === "valid" || state.state === "warning") && certificate.validBefore > certificate.validAfter) {
		const validity = certificate.validBefore - certificate.validAfter;
		const step = meterStep(validity);
		remaining = Math.min(1, (Math.ceil(state.secondsLeft / step) * step) / validity);
	}

	const remove = async () => {
		const yes = await confirm({
			title: "Remove this identity?",
			body: "The key and certificate are forgotten. Open sessions stay connected; new connections need an identity again.",
			confirmLabel: "Remove",
		});
		if (yes) clearIdentity();
	};

	return (
		<section className="identity" aria-label="Identity">
			<div className="identity-head">
				<span className="identity-icon">
					<KeyRound size={14} />
				</span>
				<div className="identity-title">
					<strong className="truncate" title={certificate?.keyId}>
						{certificate?.keyId || "SSH key"}
					</strong>
					<span className="truncate mono" title={info.fingerprint}>
						{keyTypeLabel(info.keyType)} · {shortFingerprint(info.fingerprint, 6)}
					</span>
				</div>
				{signed ? (
					<button className="icon-btn small" onClick={() => fixIdentity("expired")} disabled={job.status === "working"} title="Renew certificate now" aria-label="Renew certificate now">
						<RefreshCw size={13} className={job.status === "working" ? "spin" : undefined} />
					</button>
				) : (
					<>
						<button className="icon-btn small" onClick={() => openIdentityDialog()} title="Replace identity" aria-label="Replace identity">
							<RefreshCw size={13} />
						</button>
						<button className="icon-btn small" onClick={remove} title="Remove identity" aria-label="Remove identity">
							<Trash2 size={13} />
						</button>
					</>
				)}
			</div>
			{certificate && certificate.principals.length > 0 && (
				<div className="chips" aria-label="Principals">
					{certificate.principals.slice(0, 6).map(principal => (
						<span key={principal} className="chip">
							{principal}
						</span>
					))}
					{certificate.principals.length > 6 && <span className="chip">+{certificate.principals.length - 6}</span>}
				</div>
			)}
			<div className={`identity-expiry tone-${tone}`} role="timer" aria-live="off">
				<Clock size={12} />
				<span>{expiryLabel(state)}</span>
			</div>
			{remaining !== null && (
				<div className="meter" data-tone={tone} aria-hidden="true">
					<span style={{ width: `${Math.max(2, remaining * 100)}%` }} />
				</div>
			)}
			{signed && job.status === "error" && (
				<p className="identity-note tone-error" role="alert">
					Renewal failed: {job.error}
				</p>
			)}
			<p className="identity-note">{signed ? "Signed for you at sign-in and renewed before it expires. The key was made in this tab and never leaves it." : "Kept in memory only. Reloading the tab forgets it."}</p>
		</section>
	);
}
