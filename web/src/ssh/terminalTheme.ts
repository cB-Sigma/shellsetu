import type { ITheme } from "@xterm/xterm";
import type { Theme } from "../lib/settings";

export const TERMINAL_FONT = '"JetBrains Mono", ui-monospace, "SF Mono", Menlo, Consolas, "Liberation Mono", monospace';

const dark: ITheme = {
	background: "#0b0d10",
	foreground: "#d5dae2",
	cursor: "#8ab4ff",
	cursorAccent: "#0b0d10",
	selectionBackground: "#2b4a7a",
	selectionInactiveBackground: "#243247",
	scrollbarSliderBackground: "rgba(148, 163, 184, 0.16)",
	scrollbarSliderHoverBackground: "rgba(148, 163, 184, 0.28)",
	scrollbarSliderActiveBackground: "rgba(148, 163, 184, 0.38)",
	black: "#20252d",
	red: "#f0736b",
	green: "#62c27c",
	yellow: "#dcab4f",
	blue: "#6ea8fe",
	magenta: "#b98df2",
	cyan: "#4ec3cf",
	white: "#c3cad4",
	brightBlack: "#5f6977",
	brightRed: "#ff938b",
	brightGreen: "#86dc9c",
	brightYellow: "#f0c674",
	brightBlue: "#94c0ff",
	brightMagenta: "#d0b0ff",
	brightCyan: "#7bdbe5",
	brightWhite: "#f2f4f7",
};

const light: ITheme = {
	background: "#ffffff",
	foreground: "#1f2530",
	cursor: "#2563eb",
	cursorAccent: "#ffffff",
	selectionBackground: "#c7dcff",
	selectionInactiveBackground: "#e3e8ef",
	scrollbarSliderBackground: "rgba(71, 85, 105, 0.18)",
	scrollbarSliderHoverBackground: "rgba(71, 85, 105, 0.3)",
	scrollbarSliderActiveBackground: "rgba(71, 85, 105, 0.42)",
	black: "#1f2530",
	red: "#c9302c",
	green: "#18794e",
	yellow: "#946800",
	blue: "#1d5fd1",
	magenta: "#7c3aed",
	cyan: "#0e7490",
	white: "#6b7480",
	brightBlack: "#535c69",
	brightRed: "#a4201c",
	brightGreen: "#116140",
	brightYellow: "#7a5600",
	brightBlue: "#174ea6",
	brightMagenta: "#6025c0",
	brightCyan: "#0b5c73",
	brightWhite: "#8a93a0",
};

export const terminalTheme = (theme: Theme): ITheme => (theme === "light" ? light : dark);

/** Colours for the find bar's match highlights, per theme. */
export function searchDecorations(theme: Theme) {
	const match = theme === "light" ? { background: "#fde68a", active: "#f59e0b" } : { background: "#5a4a1e", active: "#b8862b" };
	return {
		matchBackground: match.background,
		matchBorder: "transparent",
		matchOverviewRuler: match.active,
		activeMatchBackground: match.active,
		activeMatchBorder: "transparent",
		activeMatchColorOverviewRuler: match.active,
	};
}
