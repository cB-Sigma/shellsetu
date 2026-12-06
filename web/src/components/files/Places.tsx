import { Folder, FolderRoot, FolderSymlink, House } from "lucide-react";
import { useEffect, useMemo, useRef } from "react";
import { useDismiss } from "../../lib/hooks";
import type { FilesController, FilesState } from "../../sftp/files";
import { currentPlace, listPlaces, placeKeyTarget, type Place } from "../../sftp/places";
import { errorLine } from "../../ssh/errors";
import { toast } from "../../ui";

/** The widths of the lines drawn while "/" is listed for the first time. */
const SKELETON_WIDTHS = [46, 62, 38, 54];

function PlaceIcon({ place }: Readonly<{ place: Place }>) {
	if (place.kind === "home") return <House size={15} />;
	if (place.kind === "root") return <FolderRoot size={15} />;
	return place.link ? <FolderSymlink size={15} /> : <Folder size={15} />;
}

export interface PlacesProps {
	controller: FilesController;
	state: FilesState;
	disabled: boolean;
	/** Where the panel is too narrow for a column of places they come up over the list: whether they are up now. */
	open: boolean;
	/** The button that brings them up, which gets the keyboard back when they go. */
	opener: React.RefObject<HTMLButtonElement | null>;
	onClose(): void;
}

/**
 * The places beside the file list: Home, "/" and the folders directly under it. A click goes there; the one the
 * folder shown belongs to is marked. One Tab stop, the arrow keys move within it, Enter opens.
 */
export function Places({ controller, state, disabled, open, opener, onClose }: Readonly<PlacesProps>) {
	const nav = useRef<HTMLElement>(null);
	const { folders, status } = state.topLevel;
	const places = useMemo(() => listPlaces(state.home, folders, state.showHidden), [state.home, folders, state.showHidden]);
	const current = currentPlace(places, state.path);
	const tabStop = current ?? places.at(0);

	const close = () => {
		// The keyboard goes back to the button only when it would otherwise be left in what is going away.
		if (nav.current?.contains(document.activeElement)) opener.current?.focus();
		onClose();
	};
	useDismiss(nav, open, close, opener);

	// Brought up by the button: the keyboard starts on the current place.
	useEffect(() => {
		if (open) nav.current?.querySelector<HTMLButtonElement>("button[tabindex='0']")?.focus();
	}, [open]);

	const go = (place: Place, byKeyboard: boolean) => {
		controller.navigate(place.path).catch((error: unknown) => toast(errorLine(error), "error"));
		// A click hands the keyboard on to the list it changed; Enter leaves it here, for the next place.
		if (open || !byKeyboard) controller.session.focus();
		if (open) onClose();
	};

	const onKeyDown = (event: React.KeyboardEvent, index: number) => {
		const target = placeKeyTarget(event.key, index, places.length);
		if (target === null) return;
		event.preventDefault();
		nav.current?.querySelectorAll<HTMLButtonElement>(".place").item(target)?.focus();
	};

	return (
		<nav ref={nav} className="places" id={`places-${controller.session.id}`} aria-label="Places" data-open={open || undefined}>
			<ul>
				{places.map((place, index) => (
					<li key={place.id} data-kind={place.kind}>
						<button
							className="place"
							disabled={disabled}
							tabIndex={place === tabStop ? 0 : -1}
							aria-current={place === current ? "true" : undefined}
							data-hidden-file={place.hidden || undefined}
							title={place.path}
							onClick={event => go(place, event.detail === 0)}
							onKeyDown={event => onKeyDown(event, index)}
						>
							<PlaceIcon place={place} />
							<span className={place.kind === "root" ? "place-name mono" : "place-name truncate"}>{place.label}</span>
							{place.kind === "home" && <span className="place-hint mono truncate">{place.path}</span>}
						</button>
					</li>
				))}
			</ul>
			{status === "loading" && folders.length === 0 && (
				<div className="places-skeleton" aria-hidden="true">
					{SKELETON_WIDTHS.map(width => (
						<span key={width} style={{ width: `${width}%` }} />
					))}
				</div>
			)}
		</nav>
	);
}
