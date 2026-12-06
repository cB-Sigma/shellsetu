import "@fontsource-variable/inter";
import "@fontsource/jetbrains-mono/400.css";
import "@fontsource/jetbrains-mono/400-italic.css";
import "@fontsource/jetbrains-mono/700.css";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import type { Target } from "./api";
import App from "./App";
import { followSignIn } from "./auth/certificate";
import { followKeychain } from "./keychain/store";
import { followConnections } from "./personal/connectionsSync";
import { followPersonal } from "./personal/store";
import { authStore, canUseRelay, startAuth } from "./auth/signIn";
import { config } from "./config";
import { installDebugHook } from "./debug";
import { registerDownloadWorker } from "./sftp/download";
import { preloadWebSSH } from "./ssh/loader";
import { preloadTerminal, restoreTabs } from "./ssh/sessions";
import "./styles/tokens.css";
import "./styles/base.css";
import "./styles/layout.css";
import "./styles/mobile.css";
import { loadTargets, whenTargetsLoad } from "./targets";
import { followTheme } from "./theme";
import { followTitle } from "./title";
import { openFromLink } from "./ui";

/** The tabs of before a reload come back first, so a link to a server that has one focuses it. */
function openTabs(targets: readonly Target[]): void {
	restoreTabs(targets, authStore.get().personal);
	void openFromLink(targets);
}

/** Loads the host list and brings the tabs back once it is known whether someone is signed in. */
function restoreAfterSignIn(): void {
	void startAuth().then(() => {
		// Again: a sign-in that has just come back from the issuer restores the address it left from, ?debug included.
		installDebugHook();
		// Signed out there is no list to load (loadTargets says so), and the tabs wait for the sign-in.
		// A link that names a server (?open=) waits in the address until then: signed out it stays there, the sign-in
		// carries it to the issuer and back (the pending record's returnTo), and it is acted on with the list.
		return canUseRelay() ? whenTargetsLoad(openTabs) : loadTargets();
	});
}

followTheme();
followTitle(config.appName);
installDebugHook();

// Everything the first connect needs starts loading now: the SSH client, the terminal and its font, the host list and
// the download helper. The tabs of before a reload come back as soon as the host list says their hosts still exist.
preloadWebSSH();
preloadTerminal();
// Whether there is a sign-in comes first: the host list needs it, and with signed certificates the certificate is
// asked for the moment the person is signed in.
followSignIn();
// Whether the person has a keychain is asked of Vault once they are signed in; until it says yes, none is shown.
followKeychain();
// A person's own connections are read from the keychain where they have one, from this browser where they do not.
followPersonal();
// Saved connections and chosen ports too: into the keychain where it is Vault's, this browser's otherwise.
followConnections();
restoreAfterSignIn();
void registerDownloadWorker();

createRoot(document.getElementById("root")!).render(
	<StrictMode>
		<App />
	</StrictMode>,
);
