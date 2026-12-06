import { describe, expect, it } from "vitest";
import type { FileEntry, SFTPClient } from "../ssh/api";
import type { BaseSession } from "../ssh/base";
import { FilesController } from "./files";
import { currentPlace, listPlaces, placeKeyTarget, topLevelFolders } from "./places";

const entry = (name: string, extra: Partial<FileEntry> = {}): FileEntry => ({ name, path: `/${name}`, kind: "directory", size: 0, mode: 0o755, modeText: "drwxr-xr-x", modified: 0, uid: 0, gid: 0, ...extra });

/** What a listing of "/" looks like on a server: folders, links to folders, and things that are neither. */
const ROOT = [
	entry("var"),
	entry("etc"),
	entry("home"),
	entry("Users"),
	entry("root"),
	entry("disk10"),
	entry("disk2"),
	entry(".snapshots"),
	entry("bin", { kind: "symlink", linkTarget: "usr/bin", linkIsDirectory: true }),
	entry("vmlinuz", { kind: "symlink", linkTarget: "boot/vmlinuz", linkIsDirectory: false }),
	entry("dangling", { kind: "symlink", linkTarget: "/nowhere" }),
	entry("swapfile", { kind: "file" }),
	entry("initctl", { kind: "other" }),
];

const labels = (home: string, showHidden = false) => listPlaces(home, topLevelFolders(ROOT), showHidden).map(place => place.label);

describe("topLevelFolders", () => {
	it("keeps folders and links to folders, in the order of their names", () => {
		expect(topLevelFolders(ROOT).map(folder => folder.name)).toEqual([".snapshots", "bin", "disk2", "disk10", "etc", "home", "root", "Users", "var"]);
	});

	it("does not change the listing it was given", () => {
		const before = ROOT.map(folder => folder.name);
		topLevelFolders(ROOT);
		expect(ROOT.map(folder => folder.name)).toEqual(before);
	});
});

describe("listPlaces", () => {
	it("starts with Home and “/”, then the top-level folders without the hidden ones", () => {
		expect(labels("/root")).toEqual(["Home", "/", "bin", "disk2", "disk10", "etc", "home", "root", "Users", "var"]);
	});

	it("shows hidden top-level folders with hidden files, and says which they are", () => {
		const places = listPlaces("/root", topLevelFolders(ROOT), true);
		expect(places.map(place => place.label).slice(0, 4)).toEqual(["Home", "/", ".snapshots", "bin"]);
		expect(places.filter(place => place.hidden).map(place => place.label)).toEqual([".snapshots"]);
	});

	it("gives Home the home folder's path, and marks a link to a folder as a link", () => {
		const places = listPlaces("/home/ada", topLevelFolders(ROOT), false);
		expect(places[0]).toMatchObject({ id: "home", kind: "home", path: "/home/ada" });
		expect(places[1]).toMatchObject({ id: "root", kind: "root", path: "/" });
		expect(places.filter(place => place.link).map(place => place.path)).toEqual(["/bin"]);
		expect(new Set(places.map(place => place.id)).size).toBe(places.length);
	});

	it("is Home and “/” alone when “/” could not be listed, and “/” alone before the home folder is known", () => {
		expect(listPlaces("/root", [], false).map(place => place.label)).toEqual(["Home", "/"]);
		expect(listPlaces("", [], false).map(place => place.label)).toEqual(["/"]);
	});

	it("does not list “/” twice when it is the home folder", () => {
		expect(labels("/").slice(0, 2)).toEqual(["Home", "bin"]);
	});
});

describe("currentPlace", () => {
	const at = (path: string, home = "/home/ada", showHidden = false) => currentPlace(listPlaces(home, topLevelFolders(ROOT), showHidden), path)?.label;

	it("is the top-level folder the path is, or is inside", () => {
		expect(at("/var")).toBe("var");
		expect(at("/var/log/nginx")).toBe("var");
		expect(at("/bin")).toBe("bin");
	});

	it("is Home in the home folder and inside it, and the top-level folder beside it", () => {
		expect(at("/home/ada")).toBe("Home");
		expect(at("/home/ada/site/css")).toBe("Home");
		expect(at("/home")).toBe("home");
		expect(at("/home/grace")).toBe("home");
		expect(at("/home/adam")).toBe("home");
	});

	it("is Home when the home folder is itself a top-level folder", () => {
		expect(at("/root", "/root")).toBe("Home");
		expect(at("/root/releases", "/root")).toBe("Home");
		expect(at("/rootfs", "/root")).toBe("/");
	});

	it("is “/” in “/” itself and in a top-level folder that is not listed", () => {
		expect(at("/")).toBe("/");
		expect(at("/.snapshots/daily")).toBe("/");
		expect(at("/.snapshots/daily", "/home/ada", true)).toBe(".snapshots");
		expect(at("/variable")).toBe("/");
	});

	it("is a top-level folder rather than a Home that is “/”, and nothing before the first listing", () => {
		expect(at("/etc/ssh", "/")).toBe("etc");
		expect(at("/", "/")).toBe("Home");
		expect(at("")).toBeUndefined();
	});
});

describe("placeKeyTarget", () => {
	it("moves with the arrows and stops at the ends; Home and End go to them", () => {
		expect(placeKeyTarget("ArrowDown", 0, 3)).toBe(1);
		expect(placeKeyTarget("ArrowDown", 2, 3)).toBe(2);
		expect(placeKeyTarget("ArrowUp", 0, 3)).toBe(0);
		expect(placeKeyTarget("ArrowUp", 2, 3)).toBe(1);
		expect(placeKeyTarget("Home", 2, 3)).toBe(0);
		expect(placeKeyTarget("End", 0, 3)).toBe(2);
		expect(placeKeyTarget("Enter", 0, 3)).toBeNull();
	});
});

describe("the top-level folders of a Files tab", () => {
	/** A server whose listings can be held back and made to fail, counting how often each folder is listed. */
	function server(home = "/home/ada") {
		const listed: string[] = [];
		const gates = new Map<string, Promise<void>>();
		const failing = new Set<string>();
		const client = {
			home: () => Promise.resolve(home),
			async list(path: string) {
				listed.push(path);
				await gates.get(path);
				if (failing.has(path)) throw new Error("permission denied");
				return path === "/" ? ROOT : [entry("site", { path: `${path}/site` })];
			},
		};
		const session = { sftp: () => Promise.resolve(client as unknown as SFTPClient) } as unknown as BaseSession;
		const hold = (path: string) => {
			let release!: () => void;
			gates.set(
				path,
				new Promise<void>(resolve => {
					release = resolve;
				}),
			);
			return () => {
				gates.delete(path);
				release();
			};
		};
		return { controller: new FilesController(session), listed, failing, hold, count: (path: string) => listed.filter(p => p === path).length };
	}
	const settled = () => new Promise(resolve => setTimeout(resolve, 0));
	const names = (controller: FilesController) => controller.state.topLevel.folders.map(folder => folder.name);

	it("are listed once when the tab opens, without the home folder waiting for them", async () => {
		const { controller, hold, count } = server();
		const release = hold("/");
		await controller.start();
		expect(controller.state).toMatchObject({ status: "ready", path: "/home/ada", topLevel: { status: "loading", folders: [] } });
		release();
		await settled();
		expect(controller.state.topLevel.status).toBe("ready");
		expect(names(controller)).toContain("var");
		expect(names(controller)).not.toContain("swapfile");
		expect(count("/")).toBe(1);
	});

	it("are not listed again by moving about, and are by a reconnect and by Refresh", async () => {
		const { controller, count } = server();
		await controller.start();
		await controller.navigate("/var");
		await controller.goBack();
		await controller.refresh();
		await settled();
		expect(count("/")).toBe(1);
		// A reconnect starts the browser again where it was.
		await controller.start();
		await settled();
		expect(count("/")).toBe(2);
		await controller.reload();
		await settled();
		expect(count("/")).toBe(3);
		expect(controller.state.path).toBe("/home/ada");
	});

	it("come from the listing of “/” itself when that is the folder shown", async () => {
		const { controller, count } = server();
		await controller.start();
		await settled();
		await controller.navigate("/");
		expect(count("/")).toBe(2);
		await controller.reload();
		await settled();
		expect(count("/")).toBe(3);
		expect(controller.state.topLevel.status).toBe("ready");
	});

	it("are none, quietly, when “/” cannot be listed; the home folder is listed all the same", async () => {
		const { controller, failing } = server();
		failing.add("/");
		await controller.start();
		await settled();
		expect(controller.state).toMatchObject({ status: "ready", path: "/home/ada", error: undefined, topLevel: { status: "error", folders: [] } });
		expect(listPlaces(controller.state.home, controller.state.topLevel.folders, true).map(place => place.label)).toEqual(["Home", "/"]);
	});

	it("stay as they were when a later listing fails", async () => {
		const { controller, failing } = server();
		await controller.start();
		await settled();
		failing.add("/");
		await controller.reload();
		await settled();
		expect(controller.state.topLevel.status).toBe("error");
		expect(names(controller)).toContain("etc");
	});
});
