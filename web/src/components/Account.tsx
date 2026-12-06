import { CircleAlert, LoaderCircle, LogIn, LogOut, UserRound } from "lucide-react";
import { authStore, type AuthState } from "../auth/signIn";
import { useStore } from "../lib/store";
import { requestSignIn, requestSignOut } from "../ui";

/** What to say when sign-in exists but cannot work now. */
const TROUBLE: Partial<Record<AuthState["status"], { title: string; detail: string }>> = {
	misconfigured: { title: "Sign-in is not set up", detail: "This service is configured incompletely and opens no sessions. Whoever runs it has to finish the configuration." },
	unavailable: { title: "Sign-in is unavailable", detail: "The sign-in service could not be reached. Reload the page to try again." },
};

/** In the sidebar, above the identity: who is signed in, with sign out; or the way to sign in. Nothing without a sign-in. */
export function Account() {
	const auth = useStore(authStore);
	if (auth.status === "off" || auth.status === "loading") return null;
	if (auth.status === "signed_in") {
		return (
			<section className="account" aria-label="Account">
				<span className="account-icon">
					<UserRound size={14} />
				</span>
				<div className="account-text">
					<strong className="truncate" title={auth.name}>
						{auth.name || auth.user}
					</strong>
					<span className="truncate" title={auth.user}>
						{auth.user}
					</span>
				</div>
				<button className="icon-btn small" onClick={() => void requestSignOut()} title="Sign out" aria-label="Sign out">
					<LogOut size={13} />
				</button>
			</section>
		);
	}
	const trouble = TROUBLE[auth.status];
	if (trouble) {
		return (
			<section className="account account-trouble" aria-label="Account" role="alert">
				<span className="account-icon" data-tone="error">
					<CircleAlert size={14} />
				</span>
				<div className="account-text">
					<strong>{trouble.title}</strong>
					<span>{trouble.detail}</span>
				</div>
			</section>
		);
	}
	const leaving = auth.status === "leaving";
	return (
		<section className="account account-out" aria-label="Account">
			<button className="btn" onClick={() => void requestSignIn()} disabled={leaving}>
				{leaving ? <LoaderCircle size={14} className="spin" /> : <LogIn size={14} />} {leaving ? "Opening sign-in…" : "Sign in"}
			</button>
			{auth.notice && <p className="identity-note">{auth.notice}</p>}
		</section>
	);
}
