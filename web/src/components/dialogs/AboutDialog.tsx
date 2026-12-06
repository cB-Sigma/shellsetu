import { X } from "lucide-react";
import { useId } from "react";
import { authStore } from "../../auth/signIn";
import { config } from "../../config";
import { useStore } from "../../lib/store";
import { engineStore, type EngineState } from "../../ssh/loader";
import { closeDialog, openDialog } from "../../ui";
import { Dialog } from "../Dialog";
import { Mark } from "../Mark";

function clientVersion(engine: EngineState): string {
	if (engine.status === "ready") return `${engine.version}${engine.mock ? " (mock)" : ""}`;
	return engine.status === "error" ? "failed to load" : "loading…";
}

/** What this is, which build is running, and what happens to the user's keys. */
export function AboutDialog() {
	const titleId = useId();
	const engine = useStore(engineStore);
	const signedIn = useStore(authStore, auth => auth.status !== "off" && auth.status !== "loading");
	return (
		<Dialog onClose={closeDialog} labelledBy={titleId} width={500} className="about">
			<div className="dialog-head">
				<Mark size={36} />
				<div className="grow">
					<h2 id={titleId}>{config.appName}</h2>
					<p>An SSH terminal and file browser that runs in this tab.</p>
				</div>
				<button className="icon-btn" onClick={closeDialog} aria-label="Close" data-autofocus>
					<X size={16} />
				</button>
			</div>
			<div className="dialog-body about-body">
				<dl className="facts">
					<dt>Page</dt>
					<dd className="mono" data-version="page">
						{__APP_VERSION__}
					</dd>
					<dt>SSH client</dt>
					<dd className="mono" data-version="client">
						{clientVersion(engine)}
					</dd>
				</dl>

				<h3>How your keys are handled</h3>
				<p>
					Your private key and certificate stay in this tab's memory. They are never sent to this service or stored in the browser: reloading or closing the tab forgets them. The SSH connection is made by code
					running in the page and is encrypted end to end with the server you connect to; this service only relays the encrypted bytes and cannot read your keystrokes, output or files.
				</p>
				<p>
					A password, or an answer to a question the server asks while you log in (a one-time code), is sent to that server inside the same encrypted connection and to nobody else. It is used for that one login
					and then let go: it is not stored, and a reconnect asks for it again.
				</p>
				{signedIn && (
					<p>
						Where this service signs you in, the sign-in is kept in this tab's memory too, and your key is made in the tab: only its public half is sent to be signed, straight from this browser to the certificate
						service. The relay checks your sign-in before it carries a session and sees no more of it than that.
					</p>
				)}

				<h3>What is remembered in this browser</h3>
				<p>
					Host keys you trusted, the user name per host, which tabs were open (and whether each logs in with a key or a password, never the password), your settings and your snippets. None of it is secret, and it never leaves the browser. Do not put passwords or tokens in snippets.
				</p>

				<h3>Getting around</h3>
				<p>
					Pick a host on the left to open a shell, or the folder button beside it to browse its files in a tab of their own.{" "}
					<button className="link" onClick={() => openDialog("shortcuts")}>
						Keyboard shortcuts
					</button>{" "}
					lists every key.
				</p>
			</div>
		</Dialog>
	);
}
