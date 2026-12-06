import "../../styles/dialogs.css";
import type { AppDialog } from "../../ui";
import { AboutDialog } from "./AboutDialog";
import { KeychainDialog } from "./KeychainDialog";
import { NewConnectionDialog } from "./NewConnectionDialog";
import { SettingsDialog } from "./SettingsDialog";
import { ShortcutsDialog } from "./ShortcutsDialog";
import { SnippetsDialog } from "./SnippetsDialog";

/** The dialogs behind the sidebar's buttons, loaded together the first time one opens. */
export default function AppDialogs({ dialog }: Readonly<{ dialog: AppDialog }>) {
	if (dialog === "settings") return <SettingsDialog />;
	if (dialog === "shortcuts") return <ShortcutsDialog />;
	if (dialog === "snippets") return <SnippetsDialog />;
	if (dialog === "keychain") return <KeychainDialog />;
	if (dialog === "newConnection") return <NewConnectionDialog />;
	return <AboutDialog />;
}
