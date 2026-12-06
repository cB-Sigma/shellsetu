import { lazy, Suspense, useEffect } from "react";
import { MobileDrawer, TopBar } from "./components/Drawer";
import { EmptyState } from "./components/EmptyState";
import { FilesPane } from "./components/FilesPane";
import { IdentityDialog } from "./components/IdentityDialog";
import { Requests, Toasts } from "./components/Overlays";
import { SessionPane } from "./components/SessionPane";
import { NothingLoaded, StaleBuildNotice } from "./components/StaleBuildNotice";
import { Sidebar } from "./components/Sidebar";
import { StatusBar } from "./components/StatusBar";
import { TabStrip } from "./components/TabStrip";
import { closeDrawerOnNavigation } from "./lib/drawer";
import { isMac, useMediaQuery } from "./lib/hooks";
import { matchShortcut, type ShortcutId } from "./lib/shortcuts";
import { orStale, watchForStaleBuild } from "./lib/staleBuild";
import { useStore } from "./lib/store";
import { keyBarShown, settingsStore } from "./lib/settings";
import { followViewport, MOBILE_QUERY, TOUCH_QUERY } from "./lib/viewport";
import { activeSession, closeAll, cycleTab, reconnectWaiting, sessionsStore, type AnySession } from "./ssh/sessions";
import { closeDialog, closePalette, modalOpen, openDialog, openFilesForActive, openPalette, uiStore } from "./ui";

// Not part of the first screen, so they are separate files: fetched once the page is idle, so that when one is opened
// (often by a shortcut, with typing right behind it) it is there at once.
const loadPalette = () => import("./components/CommandPalette");
const loadDialogs = () => import("./components/dialogs/AppDialogs");
// A file of the build before a deploy may be gone: the notice offers a reload (lib/staleBuild.ts).
const CommandPalette = lazy(orStale(loadPalette, NothingLoaded));
const AppDialogs = lazy(orStale(loadDialogs, NothingLoaded));

/** Find works on a terminal's scrollback; a Files tab has none. */
function findInTerminal(session: AnySession | null): void {
	if (session?.kind === "terminal") session.setFindOpen(true);
}

/** Runs an app-wide shortcut. The terminal-only ones (copy, text size) are handled by the session that has focus. */
function runShortcut(id: ShortcutId): void {
	const { palette, dialog } = uiStore.get();
	// The key that opens something also closes it.
	if (id === "palette" && palette) return closePalette();
	if ((id === "settings" || id === "shortcuts") && dialog === id) return closeDialog();
	if (modalOpen()) return;
	const session = activeSession();
	if (id === "palette") openPalette();
	else if (id === "settings" || id === "shortcuts") openDialog(id);
	else if (id === "find") findInTerminal(session);
	else if (id === "files") openFilesForActive(session);
	else if (id === "nextTab") cycleTab(1);
	else if (id === "previousTab") cycleTab(-1);
}

export default function App() {
	const { sessions, activeId } = useStore(sessionsStore);
	const palette = useStore(uiStore, state => state.palette);
	const dialog = useStore(uiStore, state => state.dialog);
	const identityDialog = useStore(uiStore, state => state.identityDialog);
	const active = sessions.find(session => session.id === activeId) ?? null;
	// The phone layout: the sidebar is a drawer behind a menu button (styles/mobile.css has the same query).
	const mobile = useMediaQuery(MOBILE_QUERY);
	// Wherever an on-screen keyboard can come up (a touch screen, a tablet in the desktop layout too) or the key bar is
	// shown, the page is sized to what is visible, so the key bar and the terminal stay above that keyboard.
	const touch = useMediaQuery(TOUCH_QUERY);
	const keyBar = useStore(settingsStore, settings => keyBarShown(settings.keyBar, touch));
	const fitVisible = mobile || touch || keyBar;

	useEffect(() => {
		const stopViewport = followViewport(window);
		const stopDrawer = closeDrawerOnNavigation(sessionsStore);
		return () => {
			stopViewport();
			stopDrawer();
		};
	}, []);

	useEffect(() => {
		const onKey = (event: KeyboardEvent) => {
			const inTerminal = event.target instanceof Element && event.target.closest(".terminal-host") !== null;
			// Outside a terminal there is no shell to keep Ctrl+/ for, so the plain form works there too.
			if (!isMac && !inTerminal && event.ctrlKey && !event.shiftKey && !event.altKey && !event.metaKey && event.key === "/") {
				event.preventDefault();
				return runShortcut("shortcuts");
			}
			const shortcut = matchShortcut(event, isMac);
			if (!shortcut || shortcut.native || shortcut.terminalOnly) return;
			// "Find" in a text field or the file viewer stays the browser's own.
			if (shortcut.id === "find" && !inTerminal && !event.shiftKey) return;
			event.preventDefault();
			runShortcut(shortcut.id);
		};
		// The network or the tab coming back is the best moment to retry: don't sit out the rest of a backoff.
		const onBack = () => {
			if (document.visibilityState === "visible" && navigator.onLine) reconnectWaiting();
		};
		// Closing or reloading the tab ends live shells and transfers; ask first (this also catches a stray Ctrl+W).
		const onBeforeUnload = (event: BeforeUnloadEvent) => {
			if (sessionsStore.get().sessions.some(session => session.state.status === "connected")) event.preventDefault();
		};
		// pagehide, not unload: it fires reliably and keeps the page eligible for nothing it shouldn't be.
		const onPageHide = (event: PageTransitionEvent) => {
			if (!event.persisted) closeAll();
		};
		const preload = setTimeout(() => {
			void loadPalette().catch(() => undefined);
			void loadDialogs().catch(() => undefined);
		}, 1500);
		const stopWatching = watchForStaleBuild(window);
		window.addEventListener("keydown", onKey, true);
		window.addEventListener("online", onBack);
		document.addEventListener("visibilitychange", onBack);
		window.addEventListener("beforeunload", onBeforeUnload);
		window.addEventListener("pagehide", onPageHide);
		return () => {
			clearTimeout(preload);
			stopWatching();
			window.removeEventListener("keydown", onKey, true);
			window.removeEventListener("online", onBack);
			document.removeEventListener("visibilitychange", onBack);
			window.removeEventListener("beforeunload", onBeforeUnload);
			window.removeEventListener("pagehide", onPageHide);
		};
	}, []);

	return (
		<div className="app" data-layout={mobile ? "mobile" : undefined} data-viewport={fitVisible ? "visible" : undefined}>
			{mobile ? <MobileDrawer /> : <Sidebar />}
			<main className="main">
				{mobile && <TopBar tabs={sessions.length > 0} />}
				{!mobile && sessions.length > 0 && <TabStrip />}
				<div className="workspace">
					{sessions.length === 0 && <EmptyState />}
					{sessions.map(session =>
						session.kind === "files" ? (
							<FilesPane key={session.id} session={session} active={session.id === activeId} />
						) : (
							<SessionPane key={session.id} session={session} active={session.id === activeId} />
						),
					)}
				</div>
				{active && <StatusBar session={active} />}
			</main>
			<Suspense fallback={null}>
				{palette && <CommandPalette />}
				{dialog && <AppDialogs dialog={dialog} />}
			</Suspense>
			{identityDialog && <IdentityDialog state={identityDialog} />}
			<Requests />
			<Toasts />
			<StaleBuildNotice />
		</div>
	);
}
