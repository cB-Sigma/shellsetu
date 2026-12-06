import { useEffect, useRef, type ReactNode } from "react";
import { useOwnEvent } from "../lib/hooks";

interface DialogProps {
	/** Called when the user dismisses the dialog (Esc, or a click on the backdrop when `dismissable`). */
	onClose(): void;
	labelledBy: string;
	describedBy?: string;
	width?: number;
	tone?: "danger";
	/** False for dialogs that need an explicit answer: a backdrop click does nothing. */
	dismissable?: boolean;
	className?: string;
	/** Called on every input in the dialog (typing, a choice): the keychain counts it as use. */
	onInput?(): void;
	children: ReactNode;
}

/**
 * A modal on the native <dialog> element: the browser provides the focus trap, makes the rest of the page inert,
 * closes on Esc and returns focus to where it was.
 */
export function Dialog({ onClose, labelledBy, describedBy, width, tone, dismissable = true, className, onInput, children }: Readonly<DialogProps>) {
	const ref = useRef<HTMLDialogElement>(null);
	const close = useRef(onClose);
	useEffect(() => {
		close.current = onClose;
	});

	useEffect(() => {
		const dialog = ref.current!;
		const previous = document.activeElement as HTMLElement | null;
		if (!dialog.open) dialog.showModal();
		// React does not render the autofocus attribute, so the initial focus is chosen here.
		dialog.querySelector<HTMLElement>("[data-autofocus]")?.focus();
		return () => {
			dialog.close();
			if (previous?.isConnected) previous.focus();
		};
	}, []);

	// A press on the backdrop reaches the dialog element itself; one inside the dialog reaches what is in it.
	useOwnEvent(ref, "mousedown", () => {
		if (dismissable) close.current();
	});

	return (
		<dialog
			ref={ref}
			className={`dialog ${className ?? ""}`}
			aria-labelledby={labelledBy}
			aria-describedby={describedBy}
			data-tone={tone}
			onInput={onInput}
			style={width ? ({ "--dialog-w": `${width}px` } as React.CSSProperties) : undefined}
			onCancel={event => {
				event.preventDefault();
				close.current();
			}}
		>
			{children}
		</dialog>
	);
}
