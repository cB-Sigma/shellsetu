/**
 * The widgets HTML has no element for. Everything else in the app is a native element; these carry their meaning in
 * ARIA, each after the pattern of the WAI-ARIA Authoring Practices that it names, and the keyboard handling comes
 * from whoever uses them.
 */
import type { AriaRole, ComponentProps } from "react";

const LISTBOX: AriaRole = "listbox";
const OPTION: AriaRole = "option";
const IN_TAB_ORDER = 0;

/**
 * A listbox whose options are rows of several parts (an icon, a name, columns). HTML's own listboxes, <select> and
 * <datalist>, hold plain text only. Pattern "Listbox": the list, or the field that owns it, keeps the keyboard focus
 * and names the current option with aria-activedescendant; an option is never focused itself.
 */
export function Listbox(props: Readonly<ComponentProps<"div">>) {
	return <div {...props} role={LISTBOX} />;
}

/** One option of a Listbox: chosen with the pointer here, and with the keyboard through the list that owns it. */
export function ListboxOption({ selected, ...props }: Readonly<ComponentProps<"div"> & { selected: boolean }>) {
	return <div {...props} role={OPTION} aria-selected={selected} />;
}

/** A box of text that scrolls. It is in the Tab order so that the arrow and Page keys can scroll it. */
export function ScrollRegion(props: Readonly<ComponentProps<"div">>) {
	return <div {...props} tabIndex={props.tabIndex ?? IN_TAB_ORDER} />;
}
