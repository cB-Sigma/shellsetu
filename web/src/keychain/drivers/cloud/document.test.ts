import { describe, expect, it } from "vitest";
import { KeychainError } from "../../errors";
import { renamedIn, withIdentity, withKey, withoutEntry } from "../../entries";
import { LIMITS, sanitizeIndex, storedIndex, type EntryKind, type IdentitySummary, type KeychainIndex, type KeySummary } from "../../model";
import { changed, EMPTY_DOCUMENT, orphansOf, savedAs, withChangesOf, type KeychainDocument } from "./document";

const RENAMED = "Kept, renamed";
const KEPT = "kept0000000000000000";
const MINE = "mine0000000000000000";
const THEIRS = "theirs00000000000000";
const ED25519 = "ssh-ed25519";
const summary = (id: string, label: string): IdentitySummary => ({ id, label, user: "root", kind: "password" });

/** withChangesOf where the carry must be made: the merged keychain, never a refusal. */
function carry(onto: KeychainDocument, base: KeychainDocument, theirs: KeychainDocument): KeychainDocument {
	const merged = withChangesOf(onto, base, theirs);
	if (!merged) throw new Error("the carry was refused");
	return merged;
}

/**
 * What keeps `index` from being one the page could have saved (withKey, withIdentity, renamedIn): more entries than
 * the limits, a label twice in a list (in any case), or anything storing would drop or change. Empty when none.
 */
function pageCouldSave(index: KeychainIndex): string[] {
	const problems: string[] = [];
	for (const kind of ["keys", "identities"] as const) {
		if (index[kind].length > LIMITS[kind]) problems.push(`${index[kind].length} ${kind}`);
		const labels = index[kind].map(entry => entry.label.toLowerCase());
		for (const name of labels.filter((name, at) => labels.indexOf(name) !== at)) problems.push(`${kind} label ${name} twice`);
	}
	if (JSON.stringify(sanitizeIndex(storedIndex(index))) !== JSON.stringify(index)) problems.push("changed when stored");
	return problems;
}

/** `document` with exactly these identities (each with a password of its label), saved by `saveId`. */
function withIdentities(document: KeychainDocument, saveId: string, ...identities: IdentitySummary[]): KeychainDocument {
	const listed = new Set(identities.map(entry => entry.id));
	const gone = [...document.identities.keys()].filter(id => !listed.has(id)).map((id): [EntryKind, string] => ["identities", id]);
	const next = changed(document, { ...document.index, identities }, identities.map(entry => ["identities", entry.id, { password: entry.label }] as const), gone);
	return savedAs(next, document.seq + 1, saveId);
}

describe("withChangesOf", () => {
	const base = withIdentities(EMPTY_DOCUMENT, "base", summary(KEPT, "Kept"), summary("gone0000000000000000", "Gone"));

	it("carries what another save added, changed and removed onto a version built without it", () => {
		const theirs = withIdentities(base, "theirs", summary(KEPT, RENAMED), summary(THEIRS, "Theirs"));
		const onto = withIdentities(base, "mine", ...base.index.identities, summary(MINE, "Mine"));
		const merged = carry(onto, base, theirs);
		expect(merged.index.identities.map(entry => entry.label)).toEqual([RENAMED, "Mine", "Theirs"]);
		expect([...merged.identities.keys()].sort((a, b) => a.localeCompare(b))).toEqual([KEPT, MINE, THEIRS]);
		expect(merged.identities.get(KEPT)).toMatchObject({ password: RENAMED });
		expect(merged.history).toEqual([[1, "base"], [2, "mine"], [2, "theirs"]]);
		expect(merged.seq).toBe(onto.seq);
	});

	it("is the version itself when the other save changed nothing it lacks", () => {
		const onto = withIdentities(base, "mine", ...base.index.identities);
		expect(carry(onto, onto, onto)).toBe(onto);
		expect(carry(onto, base, { ...base, history: onto.history })).toBe(onto);
	});

	describe("the order of the saves stays theirs, then this browser's, then the later ones'", () => {
		type Edit = (document: KeychainDocument) => KeychainDocument;
		/** Sets identity `id` (its summary in place, or last) to `label`, with a password of that label. */
		const edit =
			(id: string, label: string): Edit =>
			document => {
				const identities = document.index.identities.some(entry => entry.id === id) ? document.index.identities.map(entry => (entry.id === id ? summary(id, label) : entry)) : [...document.index.identities, summary(id, label)];
				return changed(document, { ...document.index, identities }, [["identities", id, { password: label }]]);
			};
		const drop =
			(id: string): Edit =>
			document =>
				changed(document, { ...document.index, identities: document.index.identities.filter(entry => entry.id !== id) }, [], [["identities", id]]);
		const none: Edit = document => document;
		/** Renames identity `id`, its secret left as it is. */
		const rename =
			(id: string, label: string): Edit =>
			document =>
				changed(document, { ...document.index, identities: document.index.identities.map(entry => (entry.id === id ? summary(id, label) : entry)) });
		/** Changes identity `id`'s password, its summary left as it is. */
		const repassword =
			(id: string, password: string): Edit =>
			document =>
				changed(document, document.index, [["identities", id, { password }]]);
		/** Every summary has its secret and every secret its summary. */
		const whole = (document: KeychainDocument) => {
			expect(orphansOf(document)).toEqual([]);
			for (const entry of document.index.identities) expect(document.identities.has(entry.id)).toBe(true);
		};
		/** What a keychain holds, whatever the order of its index. */
		const held = (document: KeychainDocument) => ({
			index: [...document.index.identities].sort((a, b) => a.id.localeCompare(b.id)),
			identities: Object.fromEntries([...document.identities].sort(([a], [b]) => a.localeCompare(b))),
		});
		/**
		 * B's save on base (v2); this browser's on base too (v3, its answer lost); C's on this browser's (v4). Carried
		 * over, it must hold what saving them in that order, each on the one before, holds.
		 */
		const lostAndAnswered = (theirs: Edit, mine: Edit, later: Edit) => {
			const b = savedAs(theirs(base), base.seq + 1, "bsave");
			const onto = savedAs(later(savedAs(mine(base), base.seq + 1, "mine")), base.seq + 2, "csave");
			return { carried: carry(onto, base, b), answered: later(mine(theirs(base))) };
		};

		it("B and C edit the same entry: C's edit stands", () => {
			const { carried, answered } = lostAndAnswered(edit(KEPT, "B"), none, edit(KEPT, "C"));
			expect(carried.identities.get(KEPT)).toMatchObject({ password: "C" });
			expect(held(carried)).toEqual(held(answered));
		});

		it("B removes an entry C edits: C's edit stands", () => {
			const { carried, answered } = lostAndAnswered(drop(KEPT), none, edit(KEPT, "C"));
			expect(carried.identities.get(KEPT)).toMatchObject({ password: "C" });
			expect(held(carried)).toEqual(held(answered));
		});

		it("B and this browser edit the same entry: this browser's edit stands", () => {
			const { carried, answered } = lostAndAnswered(edit(KEPT, "B"), edit(KEPT, "Mine"), none);
			expect(carried.identities.get(KEPT)).toMatchObject({ password: "Mine" });
			expect(held(carried)).toEqual(held(answered));
		});

		it("B edits an entry C removes: it stays removed, and no secret of it is left behind", () => {
			const { carried, answered } = lostAndAnswered(edit(KEPT, "B"), none, drop(KEPT));
			expect(carried.identities.has(KEPT)).toBe(false);
			expect(orphansOf(carried)).toEqual([]);
			expect(held(carried)).toEqual(held(answered));
		});

		it("B removes an entry C only renamed: it goes, summary and secret, never listed without its secret", () => {
			const { carried, answered } = lostAndAnswered(drop(KEPT), none, rename(KEPT, "Renamed"));
			expect(carried.index.identities.some(entry => entry.id === KEPT)).toBe(false);
			expect(carried.identities.has(KEPT)).toBe(false);
			whole(carried);
			expect(held(carried)).toEqual(held(answered));
		});

		it("B removes an entry whose password C changed: C's change stands, listed with its summary", () => {
			const { carried } = lostAndAnswered(drop(KEPT), none, repassword(KEPT, "C"));
			expect(carried.identities.get(KEPT)).toMatchObject({ password: "C" });
			expect(carried.index.identities.find(entry => entry.id === KEPT)?.label).toBe("Kept");
			whole(carried);
		});

		it("B changes an entry C only renamed: B's secret under C's name, as when answered", () => {
			const { carried, answered } = lostAndAnswered(edit(KEPT, "B"), none, rename(KEPT, "Renamed"));
			expect(carried.identities.get(KEPT)).toMatchObject({ password: "B" });
			expect(held(carried)).toEqual(held(answered));
		});

		it("B renames an entry whose password C changed: B's name with C's secret, as when answered", () => {
			const { carried, answered } = lostAndAnswered(rename(KEPT, "B"), none, repassword(KEPT, "C"));
			expect(carried.index.identities.find(entry => entry.id === KEPT)?.label).toBe("B");
			expect(held(carried)).toEqual(held(answered));
		});
	});
});

describe("withChangesOf, with entries that have no secret of their own", () => {
	const KEY = "key00000000000000000";
	const BY_KEY = "bykey000000000000000";
	const STRAY = "stray000000000000000";
	const keySummary: KeySummary = { id: KEY, label: "Key", type: ED25519, fingerprint: `SHA256:${"a".repeat(43)}`, certificate: false, encrypted: false };
	/** A key, an identity that logs in with it (a summary and no secret), and a stray secret no summary names. */
	const start = changed(EMPTY_DOCUMENT, { keys: [keySummary], identities: [{ id: BY_KEY, label: "By key", user: "root", kind: "key", key: KEY }] }, [
		["keys", KEY, { privateKey: "p" }],
		["identities", STRAY, { password: "stray" }],
	]);
	const added = (document: KeychainDocument, id: string, label: string) => changed(document, withIdentity(document.index, summary(id, label)), [["identities", id, { password: label }]]);

	it("keeps an identity that logs in with a key when nobody removed it", () => {
		const merged = carry(added(start, MINE, "Mine"), start, added(start, THEIRS, "Theirs"));
		expect(merged.index.identities.map(entry => entry.id)).toEqual([BY_KEY, MINE, THEIRS]);
	});

	it("keeps a stray secret nobody removed", () => {
		const merged = carry(added(start, MINE, "Mine"), start, added(start, THEIRS, "Theirs"));
		expect(orphansOf(merged)).toEqual([{ kind: "identities", id: STRAY }]);
	});
});

describe("withChangesOf, where the page could not have saved both", () => {
	const keyOf = (id: string): KeySummary => ({ id, label: id.replace(/0+(?=\d)/, "-"), type: ED25519, fingerprint: `SHA256:${"c".repeat(43)}`, certificate: false, encrypted: false });
	const addKey = (document: KeychainDocument, id: string) => changed(document, withKey(document.index, keyOf(id)), [["keys", id, { privateKey: "p" }]]);

	it("refuses B's key when it and the later versions' together pass the limit, rather than cut one off when stored", () => {
		let start = EMPTY_DOCUMENT;
		for (let n = 0; n < LIMITS.keys - 1; n++) start = addKey(start, `k${String(n).padStart(19, "0")}`);
		const base = savedAs(start, 1, "base");
		const theirs = savedAs(addKey(base, THEIRS), 2, "bsave");
		const onto = savedAs(addKey(base, MINE), 2, "mine");
		expect(withChangesOf(onto, base, theirs)).toBeNull();
		// In order, the page refuses the second: the limit is the page's own.
		expect(() => addKey(theirs, MINE)).toThrow(`${LIMITS.keys} keys at most`);
	});

	it("refuses B's identity when a later version added one under the same label, in any case", () => {
		const base = withIdentities(EMPTY_DOCUMENT, "base", summary(KEPT, "Kept"));
		const theirs = withIdentities(base, "bsave", ...base.index.identities, summary(THEIRS, "new"));
		const onto = withIdentities(base, "mine", ...base.index.identities, summary(MINE, "New"));
		expect(withChangesOf(onto, base, theirs)).toBeNull();
		expect(() => withIdentity(theirs.index, summary(MINE, "New"))).toThrow("already called");
	});

	it("refuses B's rename to a label a later version took, and carries it where the later version let it go", () => {
		const base = withIdentities(EMPTY_DOCUMENT, "base", summary(KEPT, "Kept"), summary(MINE, "Mine"));
		const theirs = withIdentities(base, "bsave", summary(KEPT, "Taken"), summary(MINE, "Mine"));
		expect(withChangesOf(withIdentities(base, "mine", summary(KEPT, "Kept"), summary(MINE, "Taken")), base, theirs)).toBeNull();
		const freed = withIdentities(base, "mine", summary(KEPT, "Gone by"), summary(MINE, "Taken"));
		expect(carry(freed, base, theirs).index.identities.map(entry => entry.label)).toEqual(["Gone by", "Taken"]);
	});

	it("carries B's rename over a rename this browser made and a later version undid: the versions hold no trace of it", () => {
		const base = withIdentities(EMPTY_DOCUMENT, "base", summary(KEPT, "Kept"));
		const theirs = withIdentities(base, "bsave", summary(KEPT, "B's"));
		const undone = withIdentities(withIdentities(base, "mine", summary(KEPT, "Mine")), "csave", summary(KEPT, "Kept"));
		expect(carry(undone, base, theirs).index.identities.map(entry => entry.label)).toEqual(["B's"]);
	});
});

/** A small, fixed-seed pseudo-random generator (mulberry32): the same cases on every run. */
function generator(seed: number) {
	let state = seed;
	const next = () => {
		state = (state + 0x6d2b79f5) | 0;
		let t = Math.imul(state ^ (state >>> 15), 1 | state);
		t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
		return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
	};
	const below = (n: number) => Math.floor(next() * n);
	return { below, pick: <T>(list: readonly T[]): T | undefined => list[below(list.length)] };
}

describe("withChangesOf, on generated saves", () => {
	type Random = ReturnType<typeof generator>;
	/** A change the page makes (driver.ts), and the entries it touches ("<kind>/<id>"). */
	interface Change {
		apply: (document: KeychainDocument) => KeychainDocument;
		touches: string[];
		/** The key an identity it adds logs in with. */
		key?: string;
	}
	const LABELS = ["a", "b", "c", "d", "e", "f"];
	let ids = 0;
	const freshId = () => `gen${String(ids++).padStart(17, "0")}`;
	const keyOf = (id: string, label: string): KeySummary => ({ id, label, type: ED25519, fingerprint: `SHA256:${"b".repeat(43)}`, certificate: false, encrypted: false });
	const kindOf = (random: Random): EntryKind => (random.below(2) === 0 ? "keys" : "identities");
	const label = (random: Random) => random.pick(LABELS) ?? "a";

	/** Adding a key, a password identity, or an identity that logs in with a key (a summary and no secret). */
	const puts: ((random: Random, document: KeychainDocument) => Change)[] = [
		random => {
			const key = keyOf(freshId(), label(random));
			return { apply: document => changed(document, withKey(document.index, key), [["keys", key.id, { privateKey: key.label }]]), touches: [`keys/${key.id}`] };
		},
		random => {
			const identity = summary(freshId(), label(random));
			return { apply: document => changed(document, withIdentity(document.index, identity), [["identities", identity.id, { password: identity.label }]]), touches: [`identities/${identity.id}`] };
		},
		(random, document) => {
			const identity: IdentitySummary = { id: freshId(), label: label(random), user: "root", kind: "key", key: random.pick(document.index.keys)?.id ?? "none" };
			return { apply: current => changed(current, withIdentity(current.index, identity)), touches: [`identities/${identity.id}`], key: identity.key };
		},
	];
	/** Renaming an entry, removing one, and removing stray secrets. */
	const others: ((random: Random, document: KeychainDocument) => Change)[] = [
		(random, document) => {
			const kind = kindOf(random);
			const id = random.pick<{ id: string }>(document.index[kind])?.id ?? "none";
			const name = label(random);
			return { apply: current => changed(current, renamedIn(current.index, kind, id, name)), touches: [`${kind}/${id}`] };
		},
		(random, document) => {
			const kind = kindOf(random);
			const id = random.pick<{ id: string }>(document.index[kind])?.id ?? "none";
			return { apply: current => changed(current, withoutEntry(current.index, kind, id), [], [[kind, id]]), touches: [`${kind}/${id}`] };
		},
		(_random, document) => {
			const chosen = orphansOf(document).map(orphan => [orphan.kind, orphan.id] as [EntryKind, string]);
			const apply = (current: KeychainDocument) => {
				const stray = new Set(orphansOf(current).map(orphan => `${orphan.kind}/${orphan.id}`));
				return changed(current, current.index, [], chosen.filter(([kind, id]) => stray.has(`${kind}/${id}`)));
			};
			return { apply, touches: chosen.map(([kind, id]) => `${kind}/${id}`) };
		},
	];
	const anyChange = (random: Random, document: KeychainDocument): Change => (random.pick([...puts, ...others]) ?? puts[0])(random, document);

	/** A base keychain: a few keys, password identities, key identities and stray secrets. */
	function baseOf(random: Random): KeychainDocument {
		let document = EMPTY_DOCUMENT;
		for (let n = random.below(5); n > 0; n--) {
			try {
				document = (random.pick(puts) ?? puts[0])(random, document).apply(document);
			} catch {
				// A label taken, or no key to log in with: that one is not made.
			}
		}
		for (let n = random.below(3); n > 0; n--) document = changed(document, document.index, [[kindOf(random), freshId(), { password: "stray" }]]);
		return document;
	}

	/**
	 * Up to `most` saves a device makes, each a change of the page's, starting from `document`; null when one is
	 * refused there. A change that leaves the keychain as it was is not made, nor one that touches an entry in
	 * `touched` (which it adds to): this browser's save and the later ones change each entry at most once, since a
	 * version holds what a keychain is, not how it got there, and no merge could tell a change undone from none.
	 */
	function saves(random: Random, document: KeychainDocument, most: number, touched = new Set<string>()): { changes: Change[]; result: KeychainDocument } | null {
		const changes: Change[] = [];
		let result = document;
		for (let n = 1 + random.below(most); n > 0; n--) {
			const change = anyChange(random, result);
			let next: KeychainDocument;
			try {
				next = change.apply(result);
			} catch {
				return null;
			}
			if (sameKeychain(next, result) || change.touches.some(part => touched.has(part))) continue;
			for (const part of change.touches) touched.add(part);
			changes.push(change);
			result = next;
		}
		return { changes, result };
	}

	/** Every part a keychain holds: "<kind> <id> summary" and "<kind> <id> secret". */
	const parts = (document: KeychainDocument) =>
		new Set((["keys", "identities"] as const).flatMap(kind => [...document.index[kind].map(entry => `${kind} ${entry.id} summary`), ...[...document[kind].keys()].map(id => `${kind} ${id} secret`)]));
	const without = (from: Set<string>, to: Set<string>) => [...from].filter(part => !to.has(part));

	/** What a keychain holds, whatever the order of its index. */
	const held = (document: KeychainDocument) => ({
		keys: [...document.index.keys].sort((a, b) => a.id.localeCompare(b.id)),
		identities: [...document.index.identities].sort((a, b) => a.id.localeCompare(b.id)),
		secrets: (["keys", "identities"] as const).map(kind => Object.fromEntries([...document[kind]].sort(([a], [b]) => a.localeCompare(b)))),
	});
	const sameKeychain = (a: KeychainDocument, b: KeychainDocument) => JSON.stringify(held(a)) === JSON.stringify(held(b));

	function answered(base: KeychainDocument, changes: Change[]): KeychainDocument | null {
		try {
			return changes.reduce((document, change) => change.apply(document), base);
		} catch {
			return null;
		}
	}

	/**
	 * Saving in order where the page refuses some: each refused change is left out, as its device is told. One that
	 * adds an identity whose key another save removed stands: the page keeps an identity whose key goes (withoutEntry),
	 * so it is kept as if added before the key went.
	 */
	const kept = (base: KeychainDocument, changes: Change[]) => changes.reduce(keptOne, base);
	function keptOne(document: KeychainDocument, change: Change): KeychainDocument {
		try {
			return change.apply(document);
		} catch (error) {
			if (!(error instanceof KeychainError && error.reason === "key_missing" && change.key)) return document;
			const withKeyBack = change.apply({ ...document, index: { ...document.index, keys: [...document.index.keys, keyOf(change.key, "\u0000")] } });
			return { ...withKeyBack, index: { ...withKeyBack.index, keys: document.index.keys } };
		}
	}

	/** Nothing anyone did not remove is gone; every key and password identity has its secret; no new stray secret. */
	function nothingLost(merged: KeychainDocument, base: KeychainDocument, b: KeychainDocument, mine: KeychainDocument, later: KeychainDocument) {
		const removed = new Set([...without(parts(base), parts(b)), ...without(parts(base), parts(mine)), ...without(parts(mine), parts(later))]);
		const all = new Set([...parts(base), ...parts(b), ...parts(mine), ...parts(later)]);
		expect(without(all, parts(merged)).filter(part => !removed.has(part))).toEqual([]);
		const unsecured = [...merged.index.keys.filter(entry => !merged.keys.has(entry.id)), ...merged.index.identities.filter(entry => entry.kind === "password" && !merged.identities.has(entry.id))];
		expect(unsecured).toEqual([]);
		const strayBefore = new Set(orphansOf(base).map(orphan => `${orphan.kind}/${orphan.id}`));
		expect(orphansOf(merged).filter(orphan => !strayBefore.has(`${orphan.kind}/${orphan.id}`))).toEqual([]);
	}

	/** Counts of the cases, by how the merge and saving in order ended. */
	const outcomes = { matched: 0, refusedBoth: 0, refusedInOrder: 0 };

	/** Checks one generated case; false when a device's own change was refused, or this browser made none (no case). */
	function check(random: Random): boolean {
		const base = baseOf(random);
		const touched = new Set<string>();
		const b = saves(random, base, 3);
		const mine = saves(random, base, 1, touched);
		const later = mine && mine.changes.length > 0 ? saves(random, mine.result, 3, touched) : null;
		if (!b || !mine || !later) return false;
		const merged = withChangesOf(later.result, base, b.result);
		const changes = [...b.changes, ...mine.changes, ...later.changes];
		const inOrder = answered(base, changes);
		if (!merged) {
			// Refused: B's save stays replaced. Only where saving in order would have refused a change too.
			expect(inOrder).toBeNull();
			outcomes.refusedBoth++;
			return true;
		}
		expect(pageCouldSave(merged.index)).toEqual([]);
		nothingLost(merged, base, b.result, mine.result, later.result);
		if (inOrder) {
			// The same as saving them in order, each on the one before.
			expect(held(merged)).toEqual(held(inOrder));
			outcomes.matched++;
			return true;
		}
		// Saving in order would refuse one of them, which is not how they were made: B's save before this browser's
		// (B first) or after the later ones (B last), each refused change left out; the carry keeps what one of them does.
		const firstOrLast = [kept(base, changes), kept(base, [...mine.changes, ...later.changes, ...b.changes])].map(held);
		expect(firstOrLast).toContainEqual(held(merged));
		outcomes.refusedInOrder++;
		return true;
	}

	it("keeps what nobody removed, leaves nothing half there, and matches saving in order (2,000 cases), and refuses what the page could not have saved", () => {
		const random = generator(20261205);
		let cases = 0;
		for (let tries = 0; cases < 2000 && tries < 50000; tries++) if (check(random)) cases++;
		expect(cases).toBe(2000);
		// The refused cases are many enough to mean something.
		expect(outcomes.refusedBoth).toBeGreaterThan(100);
		expect(outcomes.refusedInOrder).toBeGreaterThan(50);
	});
});
