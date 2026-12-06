/**
 * What the page says about where a keychain keeps things, per driver: the true thing for each (who can read it, where
 * it lives, what is lost with it). The Vault sentences are the ones the page has always said.
 */
import type { DriverId } from "./driver";

export interface KeychainWords {
	/** Under the keychain panel's title. */
	panelIntro: string;
	/** Under a password about to be saved from the panel. */
	passwordHint: string;
	/** Under the "Save as an identity" box of "Connect as…". */
	identityHint: string;
	/** Under "Save this key in my keychain"; `encrypted` adds what happens to its passphrase. */
	keyHint(encrypted: boolean): string;
	/** The import dialog's foot when the key is saved too, and when it is only saved. */
	keptAndSaved: string;
	savedOnly: string;
	/** Settings' row hint, the palette's subtitle. */
	settingsHint: string;
	paletteSubtitle: string;
	/** Where leftovers are: "your Vault folder". */
	place: string;
	/** What a deleted password or key does: "is removed from Vault with every earlier version". */
	removed: string;
}

/** What a key saved encrypted keeps: its own passphrase, never saved. */
const STILL_ENCRYPTED = ": still encrypted. Its passphrase is not saved and is asked for each time the key is used";

const VAULT: KeychainWords = {
	panelIntro: "Keys and identities kept in your own folder in Vault, to log in to servers with. This browser stores none of them.",
	passwordHint: "Goes from this tab straight to your folder in Vault. Whoever administers that Vault can read it there.",
	identityHint: "The user name and this password go to your own folder in Vault. Whoever administers that Vault can read them there.",
	keyHint: encrypted => `The key goes to your own folder in Vault exactly as it is here${encrypted ? STILL_ENCRYPTED : ""}. Whoever administers that Vault can read what is stored there.`,
	keptAndSaved: "Kept in this tab's memory, and saved in your Vault folder.",
	savedOnly: "Saved in your Vault folder; not kept in this tab.",
	settingsHint: "Identities and keys kept in your own folder in Vault, to log in to servers with. Not kept in this browser.",
	paletteSubtitle: "your saved keys and identities, in Vault",
	place: "your Vault folder",
	removed: "is removed from Vault with every earlier version",
};

const ONLY_HERE = "Only this browser can open it, after you unlock it; keep a backup.";

const LOCAL: KeychainWords = {
	panelIntro: "Keys and identities kept encrypted in this browser only, opened with your passphrase. Nothing of it leaves this browser.",
	passwordHint: `Encrypted with your keychain's key and stored in this browser. ${ONLY_HERE}`,
	identityHint: `The user name and this password are encrypted and stored in this browser. ${ONLY_HERE}`,
	keyHint: encrypted => `The key is encrypted and stored in this browser exactly as it is here${encrypted ? ", under its own passphrase too, which is not saved and is asked for each time the key is used" : ""}. ${ONLY_HERE}`,
	keptAndSaved: "Kept in this tab's memory, and saved encrypted in this browser's keychain.",
	savedOnly: "Saved encrypted in this browser's keychain; not kept in this tab.",
	settingsHint: "Identities and keys kept encrypted in this browser only, opened with your passphrase.",
	paletteSubtitle: "your saved keys and identities, in this browser",
	place: "this browser's keychain",
	removed: "is removed from this browser's keychain",
};

const AWS_READERS = "AWS administrators of your organisation can read it there.";

const AWS: KeychainWords = {
	panelIntro: "Keys and identities kept in your own secret in your organisation's AWS account, to log in to servers with. This browser stores none of them.",
	passwordHint: `Goes from this tab straight to your secret in your organisation's AWS account. ${AWS_READERS}`,
	identityHint: `The user name and this password go to your own secret in your organisation's AWS account. ${AWS_READERS}`,
	keyHint: encrypted => `The key goes to your own secret in your organisation's AWS account exactly as it is here${encrypted ? STILL_ENCRYPTED : ""}. ${AWS_READERS}`,
	keptAndSaved: "Kept in this tab's memory, and saved in your keychain in AWS.",
	savedOnly: "Saved in your keychain in AWS; not kept in this tab.",
	settingsHint: "Identities and keys kept in your own secret in your organisation's AWS account, to log in to servers with. Not kept in this browser.",
	paletteSubtitle: "your saved keys and identities, in AWS",
	place: "your keychain in AWS",
	removed: "is removed from your keychain in AWS (AWS may keep the secret's earlier versions for a while)",
};

const GCP_READERS = "Google Cloud administrators of your organisation can read it there.";

const GCP: KeychainWords = {
	panelIntro: "Keys and identities kept in your own secret in your organisation's Google Cloud project, to log in to servers with. This browser stores none of them.",
	passwordHint: `Goes from this tab straight to your secret in your organisation's Google Cloud project. ${GCP_READERS}`,
	identityHint: `The user name and this password go to your own secret in your organisation's Google Cloud project. ${GCP_READERS}`,
	keyHint: encrypted => `The key goes to your own secret in your organisation's Google Cloud project exactly as it is here${encrypted ? STILL_ENCRYPTED : ""}. ${GCP_READERS}`,
	keptAndSaved: "Kept in this tab's memory, and saved in your keychain in Google Cloud.",
	savedOnly: "Saved in your keychain in Google Cloud; not kept in this tab.",
	settingsHint: "Identities and keys kept in your own secret in your organisation's Google Cloud project, to log in to servers with. Not kept in this browser.",
	paletteSubtitle: "your saved keys and identities, in Google Cloud",
	place: "your keychain in Google Cloud",
	removed: "is removed from your keychain in Google Cloud (its earlier versions are kept until an administrator prunes them)",
};

const WORDS: Record<DriverId, KeychainWords> = { vault: VAULT, local: LOCAL, aws: AWS, gcp: GCP };

export function keychainWords(driver: DriverId | null | undefined): KeychainWords {
	return driver ? WORDS[driver] : VAULT;
}

/** The browser keychain's limits, said before it is made and on its panel. */
export const LOCAL_WARNINGS: readonly string[] = [
	"There is no recovery: without the passphrase nothing in it can be opened, by you or anyone.",
	"It lives in this browser only: another browser or device has its own, and nothing is synced.",
	"Clearing this site's data deletes it, and Safari may delete it after 7 days without a visit. Export a backup and keep it somewhere safe.",
	"In a private window it lasts only until the window is closed.",
	"Anyone who can change this page (the service, or a malicious extension) can read it while it is unlocked.",
];
