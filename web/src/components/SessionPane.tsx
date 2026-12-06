import { useEffect, useRef } from "react";
import { useMediaQuery } from "../lib/hooks";
import { keyBarShown, settingsStore } from "../lib/settings";
import { useStore } from "../lib/store";
import { TOUCH_QUERY } from "../lib/viewport";
import type { Session } from "../ssh/session";
import { useAiOn } from "../suggest/ai";
import { AiExplainButton, AiPanel } from "./AiPanel";
import { AuthPromptDialog } from "./AuthPromptDialog";
import { ConnectOverlay } from "./ConnectOverlay";
import { FindBar } from "./FindBar";
import { HostKeyDialog } from "./HostKeyDialog";
import { KeyBar } from "./KeyBar";
import { KeychainPicker } from "./KeychainPicker";
import { TerminalAssist } from "./TerminalAssist";
import { SessionBanner } from "./SessionBanner";

/** A terminal tab's content: the terminal and what is shown over it. */
export function SessionPane({ session, active }: Readonly<{ session: Session; active: boolean }>) {
	const state = useStore(session.store);
	const mount = useRef<HTMLDivElement>(null);
	const picker = useStore(session.assist.store, assist => assist.picker);
	const aiPanel = useStore(session.ai.store, ai => ai.open);
	const ai = useAiOn();
	const touch = useMediaQuery(TOUCH_QUERY);
	const keyBar = useStore(settingsStore, settings => keyBarShown(settings.keyBar, touch));

	useEffect(() => {
		void session.mount(mount.current!);
	}, [session]);

	// Focus the terminal when its tab is shown and whenever its shell comes (back) up.
	useEffect(() => {
		if (!active) return;
		session.fitNow();
		if (!state.findOpen) session.focus();
	}, [active, session, state.status, state.findOpen]);

	const showOverlay = state.status === "connecting" || (state.status === "ended" && !state.everConnected);
	const showBanner = state.status === "reconnecting" || (state.status === "ended" && state.everConnected);

	return (
		<div className="pane" id={`pane-${session.id}`} role="tabpanel" aria-labelledby={`tab-${session.id}`} hidden={!active} data-keybar={keyBar || undefined}>
			<div className="term-area" data-dim={state.status !== "connected" || undefined} data-bell={state.bell || undefined}>
				<div ref={mount} className="term-mount" />
				{active && state.status === "connected" && !state.findOpen && <TerminalAssist session={session} />}
				{active && ai && state.status === "connected" && <AiExplainButton session={session} />}
				{active && ai && aiPanel && <AiPanel session={session} />}
				{showBanner && <SessionBanner session={session} state={state} />}
				{showOverlay && <ConnectOverlay session={session} state={state} />}
				{state.findOpen && <FindBar session={session} />}
			</div>
			{keyBar && <KeyBar session={session} />}
			{active && state.hostKey && <HostKeyDialog key={state.hostKey.info.fingerprint} session={session} prompt={state.hostKey} />}
			{active && !state.hostKey && state.authPrompt && <AuthPromptDialog session={session} prompt={state.authPrompt} user={state.user} />}
			{active && picker && <KeychainPicker key={picker.token} session={session} prompt={picker.prompt} token={picker.token} />}
		</div>
	);
}
