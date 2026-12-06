/**
 * The phone layout's drawer (components/Drawer.tsx): the sidebar, shown over the page from the menu button. It closes
 * by itself when the person gets somewhere: a tab opened, closed or brought to the front.
 */
import { createStore, type Store } from "./store";

export interface DrawerState {
	open: boolean;
	/**
	 * Where the keyboard goes when it closes: back to the menu button (Esc, the close button, the backdrop) or to the
	 * tab in front (it closed because a tab was opened or chosen).
	 */
	returnTo: "toggle" | "content";
}

const TO_TOGGLE: DrawerState["returnTo"] = "toggle";

export const drawerStore = createStore<DrawerState>({ open: false, returnTo: TO_TOGGLE });

export function openDrawer(): void {
	drawerStore.set({ open: true, returnTo: TO_TOGGLE });
}

export function closeDrawer(returnTo: DrawerState["returnTo"] = TO_TOGGLE): void {
	if (drawerStore.get().open) drawerStore.set({ open: false, returnTo });
}

export function toggleDrawer(): void {
	if (drawerStore.get().open) closeDrawer();
	else openDrawer();
}

interface TabsLike {
	sessions: readonly unknown[];
	activeId: string | null;
}

/** Closes the drawer whenever the tabs change: the person got where they were going. Returns the unsubscribe. */
export function closeDrawerOnNavigation(tabs: Pick<Store<TabsLike>, "get" | "subscribe">, drawer: Store<DrawerState> = drawerStore): () => void {
	let { sessions, activeId } = tabs.get();
	return tabs.subscribe(() => {
		const next = tabs.get();
		const moved = next.activeId !== activeId || next.sessions.length !== sessions.length;
		sessions = next.sessions;
		activeId = next.activeId;
		if (moved && drawer.get().open) drawer.set({ open: false, returnTo: "content" });
	});
}
