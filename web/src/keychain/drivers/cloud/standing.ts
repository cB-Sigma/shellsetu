/**
 * Where a read of a cloud keychain stands against the last save this browser made (written.ts): "current" (it shows
 * that save, or the store has nothing to say about it), "behind" (it does not show it yet: the store's reads lag), or
 * "replaced" (another save took its place: another device's save made on the version before it, or an older version
 * put back by an administrator). Each document lists the last saves that led to it (document.ts `history`), which is
 * how a replaced save is found however often the other device saved since, within those saves.
 */
import type { KeychainDocument } from "./document";
import type { Written } from "./written";

export type Standing = "current" | "behind" | "replaced";

/** What a read found: the keychain, whether the store has any, and the ID of the version read. */
export interface Read {
	document: KeychainDocument;
	exists: boolean;
	/** AWS: its VersionId; GCP: the save ID the document's own history gives it ("" when it gives none). */
	versionId: string;
}

export interface StandingRules {
	/** The store is known to hold a keychain, so "none" is behind. */
	mustExist: boolean;
	/**
	 * How long a save is waited for, in ms: within this, a read older than it is "behind"; past it, or with 0 (a store
	 * whose reads the driver makes current itself), such a read "replaced" it.
	 */
	waitMs: number;
}

/**
 * Where `read` stands against `remembered`, the last save, at `now`. Writes in this browser are one at a time and
 * each stores one more `seq` than the version it read, so a read with a lower `seq` is behind (waited for during
 * `waitMs` only, after which the save was replaced). A remembered save dated in the future (a clock that was ahead)
 * counts for nothing. Otherwise see `kept`.
 */
export function standingOf(read: Read, remembered: Written | null, now: number, rules: StandingRules): Standing {
	const age = remembered ? now - remembered.at : -1;
	const last = remembered && age >= 0 ? remembered : null;
	const waited = last && age < rules.waitMs ? last : null;
	if (!read.exists) return rules.mustExist || waited ? "behind" : "current";
	if (!last) return "current";
	// Behind for longer than any read lags: an older version was put back (by an administrator), which replaced it.
	if (read.document.seq < last.seq) return waited ? "behind" : "replaced";
	return kept(read, last) ? "current" : "replaced";
}

/**
 * Whether a read at least as new as the last write this browser made still holds that write. The read's history lists
 * the saves that led to it: the write is kept when it is listed there, replaced when another save with its `seq` is
 * (another device's save made on the version before it), or when the history reaches back past its `seq` without it.
 * A history that does not reach back that far (more than HISTORY saves since), or none (a version written before
 * histories were kept, or by an administrator), cannot tell: the read is taken as it is, except that the same `seq`
 * with another version ID is still a replacement.
 */
export function kept(read: Read, last: Written): boolean {
	const { seq, history } = read.document;
	if (history.some(([savedSeq, versionId]) => savedSeq === last.seq && sameVersion(versionId, last.versionId))) return true;
	if (seq === last.seq) return sameVersion(read.versionId, last.versionId);
	return history.length === 0 || history[0][0] > last.seq;
}

/** Whether two version IDs name the same version: AWS's answer and the token it came from may differ in case only. */
function sameVersion(a: string, b: string): boolean {
	return a.toLowerCase() === b.toLowerCase();
}

/** The version ID a read's own history gives the save that made it; the store's version ID when it gives none. */
export function savedVersionOf(read: Read): string {
	const { seq, history } = read.document;
	return history.find(([savedSeq]) => savedSeq === seq)?.[1] ?? read.versionId;
}
