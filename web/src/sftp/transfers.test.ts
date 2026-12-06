import { beforeEach, describe, expect, it } from "vitest";
import type { FileEntry, SFTPClient, Transfer, TransferProgress } from "../ssh/api";
import type { Session } from "../ssh/session";
import { cancelTransfer, clearFinished, enqueueUpload, PartialChangedError, removePartial, retryTransfer, transfersStore, type TransferItem } from "./transfers";

/** A server that holds file sizes, and uploads that go as far as the test tells them to. */
class FakeServer {
	readonly files = new Map<string, number>();
	readonly removed: string[] = [];
	private readonly uploads: { path: string; size: number; sent: number; onProgress?: (progress: TransferProgress) => void; settle(error?: unknown): void }[] = [];

	readonly sftp = {
		stat: async (path: string) => {
			const size = this.files.get(path);
			if (size === undefined) throw { code: "sftp_failed", message: "no such file or directory" };
			return { name: path.slice(path.lastIndexOf("/") + 1), path, kind: "file", size } as FileEntry;
		},
		remove: async (path: string) => {
			this.files.delete(path);
			this.removed.push(path);
		},
		upload: (path: string, _source: ReadableStream<Uint8Array>, size: number, onProgress?: (progress: TransferProgress) => void): Transfer => {
			// Like the real client: the file is created (emptied) at once and grows as data arrives.
			this.files.set(path, 0);
			let settle!: (error?: unknown) => void;
			const done = new Promise<void>((resolve, reject) => (settle = error => (error ? reject(error) : resolve())));
			const upload = { path, size, sent: 0, onProgress, settle };
			this.uploads.push(upload);
			return { done, cancel: () => settle({ code: "cancelled", message: "cancelled" }) };
		},
	} as unknown as SFTPClient;

	/** The newest upload to `path` sends up to `bytes` in all; reaching the size completes it. */
	send(path: string, bytes: number): void {
		const upload = this.uploads.findLast(candidate => candidate.path === path)!;
		upload.sent = bytes;
		this.files.set(path, bytes);
		upload.onProgress?.({ transferred: bytes, total: upload.size });
		if (bytes === upload.size) upload.settle();
	}
}

function fakeSession(id: string, server: FakeServer): Session {
	return { id, target: { name: "box", host: "10.0.0.1" }, sftp: async () => server.sftp } as unknown as Session;
}

const file = (name: string, size: number) => ({ name, size, stream: () => new ReadableStream<Uint8Array>() }) as unknown as File;
const row = (id: string) => transfersStore.get().find(item => item.id === id) as TransferItem;
/** Lets the queue's promise chains run. */
const settle = async () => {
	for (let i = 0; i < 20; i++) await Promise.resolve();
};
async function until(condition: () => boolean): Promise<void> {
	for (let i = 0; i < 200 && !condition(); i++) await settle();
	expect(condition()).toBe(true);
}

/** Uploads `size` bytes to `path`, cancelling after `sent`. Returns the row's id. */
async function cancelledUpload(session: Session, server: FakeServer, path: string, size: number, sent: number): Promise<string> {
	const id = enqueueUpload(session, file("a.iso", size), path);
	await until(() => row(id).status === "active" && server.files.has(path));
	await settle();
	server.send(path, sent);
	cancelTransfer(id);
	await until(() => row(id).status === "cancelled");
	return id;
}

describe("the partial file of a cancelled upload", () => {
	let server: FakeServer;
	let session: Session;
	let sessions = 0;
	const path = "/srv/a.iso";

	beforeEach(() => {
		clearFinished();
		server = new FakeServer();
		session = fakeSession(`s-${++sessions}`, server);
	});

	it("is marked with the exact count sent, and can be deleted while it is still that file", async () => {
		const id = await cancelledUpload(session, server, path, 1000, 400);
		expect(row(id)).toMatchObject({ status: "cancelled", partial: true, transferred: 400 });
		await removePartial(id, session);
		expect(server.removed).toEqual([path]);
		expect(row(id).partial).toBe(false);
	});

	it("is deleted when the server holds less than was sent", async () => {
		const id = await cancelledUpload(session, server, path, 1000, 400);
		server.files.set(path, 300);
		await removePartial(id, session);
		expect(server.removed).toEqual([path]);
	});

	it("is not offered any more once another upload to the same path starts", async () => {
		const first = await cancelledUpload(session, server, path, 1000, 400);
		const second = enqueueUpload(session, file("a.iso", 1000), path);
		await until(() => row(second).status === "active");
		expect(row(first).partial).toBe(false);
		await removePartial(first, session);
		expect(server.removed).toEqual([]);
	});

	it("is not deleted after a second upload to the same path completed: the row no longer offers it", async () => {
		const first = await cancelledUpload(session, server, path, 1000, 400);
		const second = enqueueUpload(session, file("a.iso", 1000), path);
		await until(() => row(second).status === "active" && server.files.get(path) === 0);
		await settle();
		server.send(path, 1000);
		await until(() => row(second).status === "done");
		expect(row(first).partial).toBe(false);
		await removePartial(first, session);
		expect(server.removed).toEqual([]);
		expect(server.files.get(path)).toBe(1000);
	});

	it("leaves the partial of another session or another path alone when an upload starts", async () => {
		const mine = await cancelledUpload(session, server, path, 1000, 400);
		const other = fakeSession("another-session", server);
		const theirs = enqueueUpload(other, file("a.iso", 1000), path);
		const elsewhere = enqueueUpload(session, file("b.iso", 1000), "/srv/b.iso");
		await until(() => row(theirs).status === "active" && row(elsewhere).status === "active");
		expect(row(mine).partial).toBe(true);
		cancelTransfer(theirs);
		cancelTransfer(elsewhere);
		await until(() => row(theirs).status === "cancelled" && row(elsewhere).status === "cancelled");
	});

	it("refuses to delete a file that is longer than what was sent, or complete", async () => {
		for (const now of [401, 1000, 5000]) {
			const id = await cancelledUpload(session, server, path, 1000, 400);
			// Written by other means since: another tab, another program.
			server.files.set(path, now);
			await expect(removePartial(id, session)).rejects.toBeInstanceOf(PartialChangedError);
			await expect(removePartial(id, session)).resolves.toBeUndefined();
			expect(row(id).partial).toBe(false);
		}
		expect(server.removed).toEqual([]);
		expect(new PartialChangedError().message).toBe("That file has changed since the upload was cancelled; not deleted.");
	});

	it("refuses when the path is no longer a file", async () => {
		const id = await cancelledUpload(session, server, path, 1000, 400);
		server.sftp.stat = async () => ({ kind: "directory", size: 0 }) as FileEntry;
		await expect(removePartial(id, session)).rejects.toBeInstanceOf(PartialChangedError);
		expect(server.removed).toEqual([]);
	});

	it("says why when the file cannot be looked at, and deletes nothing", async () => {
		const id = await cancelledUpload(session, server, path, 1000, 400);
		server.files.delete(path);
		await expect(removePartial(id, session)).rejects.toMatchObject({ message: "no such file or directory" });
		expect(server.removed).toEqual([]);
	});

	it("is cleared by retrying the same row, and set again if that stops part-way", async () => {
		const id = await cancelledUpload(session, server, path, 1000, 400);
		retryTransfer(id);
		await until(() => row(id).status === "active" && server.files.get(path) === 0);
		expect(row(id).partial).toBe(false);
		await settle();
		server.send(path, 200);
		cancelTransfer(id);
		await until(() => row(id).status === "cancelled");
		expect(row(id)).toMatchObject({ partial: true, transferred: 200 });
	});
});
