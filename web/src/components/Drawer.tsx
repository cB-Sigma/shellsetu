import { Menu } from "lucide-react";
import { useEffect, useRef } from "react";
import { config } from "../config";
import { closeDrawer, drawerStore, toggleDrawer } from "../lib/drawer";
import { useOwnEvent } from "../lib/hooks";
import { useStore } from "../lib/store";
import { activeSession } from "../ssh/sessions";
import { Sidebar } from "./Sidebar";
import { TabStrip } from "./TabStrip";

const DRAWER_ID = "app-drawer";
const TOGGLE_ID = "drawer-toggle";
/** The menu button and the drawer it opens go by one name. */
const DRAWER_LABEL = "Hosts and settings";

/** The menu button of the phone layout: shows and hides the drawer with the hosts and the identity. */
export function DrawerToggle() {
	const open = useStore(drawerStore, state => state.open);
	return (
		<button type="button" id={TOGGLE_ID} className="icon-btn drawer-toggle" aria-label={DRAWER_LABEL} aria-expanded={open} aria-controls={DRAWER_ID} onClick={toggleDrawer}>
			<Menu size={20} />
		</button>
	);
}

/**
 * The sidebar of the phone layout, over the page from the left. A modal <dialog>: the browser keeps the keyboard in
 * it (the page behind is inert), Esc closes it, and so do its close button and a press beside it. When it closes the
 * keyboard goes back to the menu button, or to the tab in front when it closed because a tab was opened or chosen.
 */
export function MobileDrawer() {
	const { open, returnTo } = useStore(drawerStore);
	const ref = useRef<HTMLDialogElement>(null);

	useEffect(() => {
		const dialog = ref.current!;
		if (open && !dialog.open) dialog.showModal();
		if (open || !dialog.open) return;
		dialog.close();
		if (returnTo === "content") activeSession()?.focus();
		else document.getElementById(TOGGLE_ID)?.focus();
	}, [open, returnTo]);

	// Closed with the layout (a phone turned to a wider screen): nothing is left open behind the desktop sidebar.
	useEffect(() => () => closeDrawer(), []);

	// A press on the backdrop reaches the dialog element itself; one in the sidebar reaches what is in it.
	useOwnEvent(ref, "mousedown", () => closeDrawer());

	return (
		<dialog
			ref={ref}
			id={DRAWER_ID}
			className="drawer"
			aria-label={DRAWER_LABEL}
			// Closed by the browser itself (Esc that skips cancel, a close request): the state follows. Idempotent.
			onClose={() => closeDrawer()}
			onCancel={event => {
				event.preventDefault();
				closeDrawer();
			}}
		>
			<Sidebar onClose={() => closeDrawer()} />
		</dialog>
	);
}

/** The phone layout's top row: the menu button, and the tabs (or the app's name while there are none). */
export function TopBar({ tabs }: Readonly<{ tabs: boolean }>) {
	return (
		<header className="topbar">
			<DrawerToggle />
			{tabs ? <TabStrip /> : <span className="topbar-title truncate">{config.appName}</span>}
		</header>
	);
}
