import { FileKey2, FolderOpen, LoaderCircle, LogIn, Menu, Search } from "lucide-react";
import { authStore, signInHint, type AuthState } from "../auth/signIn";
import { openDrawer } from "../lib/drawer";
import { isMac, useMediaQuery } from "../lib/hooks";
import { MOBILE_QUERY } from "../lib/viewport";
import { shortcutKeys, type ShortcutId } from "../lib/shortcuts";
import { useStore } from "../lib/store";
import { identityStore } from "../ssh/identity";
import { openFilesPalette, openIdentityDialog, openPalette, requestSignIn } from "../ui";
import { Mark } from "./Mark";

const HINTS: [ShortcutId, string][] = [
	["palette", "Jump to a host or tab"],
	["files", "Open a host's files"],
	["copy", "Copy in the terminal"],
	["paste", "Paste in the terminal"],
	["find", "Find in the terminal"],
	["shortcuts", "All keyboard shortcuts"],
];

/** The first screen before sign-in: one button, and why when the person did not choose to be signed out. */
function SignInFirst({ auth }: Readonly<{ auth: AuthState }>) {
	const leaving = auth.status === "leaving";
	const blocked = auth.status === "misconfigured" || auth.status === "unavailable";
	return (
		<div className="empty">
			<div className="empty-inner">
				<Mark size={40} />
				<h2>{blocked ? "Sign-in is not available" : "Sign in to continue"}</h2>
				{auth.status === "misconfigured" && <p>This service is configured incompletely and opens no sessions. Whoever runs it has to finish the configuration.</p>}
				{auth.status === "unavailable" && <p>The sign-in service could not be reached. Reload the page to try again.</p>}
				{!blocked && <p>{signInHint(auth)}</p>}
				{!blocked && (
					<div className="empty-actions">
						<button className="btn primary" onClick={() => void requestSignIn()} disabled={leaving} autoFocus /* NOSONAR: signing in is the only thing the signed-out page offers */>
							{leaving ? <LoaderCircle size={14} className="spin" /> : <LogIn size={14} />} {leaving ? "Opening sign-in…" : "Sign in"}
						</button>
					</div>
				)}
			</div>
		</div>
	);
}

export function EmptyState() {
	const auth = useStore(authStore);
	// With signed certificates there is nothing to import.
	const hasIdentity = useStore(identityStore, state => state.identity !== null) || auth.certificates;
	// On a phone the host list is in the drawer, and there are no keyboard shortcuts to list.
	const mobile = useMediaQuery(MOBILE_QUERY);
	if (auth.status === "loading") return <div className="empty" />;
	if (auth.status !== "off" && auth.status !== "signed_in") return <SignInFirst auth={auth} />;
	return (
		<div className="empty">
			<div className="empty-inner">
				<Mark size={40} />
				<h2>No open tabs</h2>
				{hasIdentity ? (
					<p>Pick a host from the list to open a shell, or the folder button beside it to browse its files.</p>
				) : (
					<p>Import your SSH key and certificate, then pick a host from the list: its name for a shell, the folder button for its files.</p>
				)}
				<div className="empty-actions">
					{mobile && (
						<button className="btn" onClick={openDrawer}>
							<Menu size={14} /> Show hosts
						</button>
					)}
					{!hasIdentity && (
						<button className="btn primary" onClick={() => openIdentityDialog()}>
							<FileKey2 size={14} /> Import identity
						</button>
					)}
					<button className={hasIdentity ? "btn primary" : "btn"} onClick={openPalette}>
						<Search size={14} /> Find a host
					</button>
					<button className="btn" onClick={openFilesPalette}>
						<FolderOpen size={14} /> Open files
					</button>
				</div>
				{!mobile && (
					<ul className="shortcuts" aria-label="Keyboard shortcuts">
						{HINTS.map(([id, label]) => (
							<li key={id}>
								<span>{label}</span>
								<span className="keys">
									{shortcutKeys(id, isMac).map(key => (
										<kbd key={key}>{key}</kbd>
									))}
								</span>
							</li>
						))}
					</ul>
				)}
			</div>
		</div>
	);
}
