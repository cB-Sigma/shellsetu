import { describe, expect, it } from "vitest";
import { closeDrawer, closeDrawerOnNavigation, drawerStore, openDrawer, toggleDrawer, type DrawerState } from "./drawer";
import { createStore } from "./store";

describe("drawer", () => {
	it("opens and closes, giving the keyboard back to the menu button by default", () => {
		openDrawer();
		expect(drawerStore.get()).toEqual({ open: true, returnTo: "toggle" });
		closeDrawer();
		expect(drawerStore.get()).toEqual({ open: false, returnTo: "toggle" });
		toggleDrawer();
		expect(drawerStore.get().open).toBe(true);
		toggleDrawer();
		expect(drawerStore.get().open).toBe(false);
	});

	it("leaves a closed drawer as it is", () => {
		closeDrawer("content");
		expect(drawerStore.get().returnTo).toBe("toggle");
	});

	it("closes when a tab is opened, closed or chosen, and gives the keyboard to the tab", () => {
		const tabs = createStore<{ sessions: string[]; activeId: string | null }>({ sessions: [], activeId: null });
		const drawer = createStore<DrawerState>({ open: true, returnTo: "toggle" });
		const stop = closeDrawerOnNavigation(tabs, drawer);

		tabs.set({ sessions: ["a"], activeId: "a" });
		expect(drawer.get()).toEqual({ open: false, returnTo: "content" });

		drawer.set({ open: true, returnTo: "toggle" });
		tabs.set({ sessions: ["a", "b"], activeId: "a" });
		expect(drawer.get().open).toBe(false);

		drawer.set({ open: true, returnTo: "toggle" });
		tabs.set({ sessions: ["a", "b"], activeId: "b" });
		expect(drawer.get().open).toBe(false);

		// A change that is not a move (the same tabs, re-sorted state) leaves it open.
		drawer.set({ open: true, returnTo: "toggle" });
		tabs.set({ sessions: ["b", "a"], activeId: "b" });
		expect(drawer.get().open).toBe(true);

		stop();
		tabs.set({ sessions: [], activeId: null });
		expect(drawer.get().open).toBe(true);
	});
});
