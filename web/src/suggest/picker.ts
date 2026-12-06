/**
 * What the "Provide from Keychain" picker lists: the identities of the keychain that have a password (never a key,
 * never the password itself), those a saved connection to this server uses first, the others after them.
 */
import type { IdentitySummary } from "../keychain/model";

export type PasswordIdentity = Extract<IdentitySummary, { kind: "password" }>;

export interface PickerSections {
	/** Identities a saved connection to this server logs in with (or this tab does), in keychain order. */
	forServer: PasswordIdentity[];
	/** Every other identity with a password: "Other entries". */
	others: PasswordIdentity[];
}

/** True when every word of `query` is in the identity's label or user name, case aside. */
function matches(identity: PasswordIdentity, words: readonly string[]): boolean {
	const text = `${identity.label} ${identity.user}`.toLowerCase();
	return words.every(word => text.includes(word));
}

/**
 * The identities to offer, filtered by `query` (words matched against label and user name). `serverIds` are the IDs
 * of the identities used by saved connections to this server.
 */
export function pickerSections(identities: readonly IdentitySummary[], serverIds: ReadonlySet<string>, query = ""): PickerSections {
	const words = query.toLowerCase().split(/\s+/).filter(Boolean);
	const sections: PickerSections = { forServer: [], others: [] };
	for (const identity of identities) {
		if (identity.kind !== "password" || !matches(identity, words)) continue;
		(serverIds.has(identity.id) ? sections.forServer : sections.others).push(identity);
	}
	return sections;
}

/** The two sections as one list, in the order they are shown: what the arrow keys move through. */
export function pickerOrder(sections: PickerSections): PasswordIdentity[] {
	return [...sections.forServer, ...sections.others];
}

/**
 * The option the picker has chosen: the one the person moved to (`cursor`), else the first one saved for this
 * server; -1 (none) when nothing is saved for it, so Enter alone never sends another server's password.
 */
export function pickerCursor(sections: PickerSections, cursor: number | null): number {
	const count = sections.forServer.length + sections.others.length;
	if (cursor !== null) return Math.min(cursor, count - 1);
	return sections.forServer.length > 0 ? 0 : -1;
}
