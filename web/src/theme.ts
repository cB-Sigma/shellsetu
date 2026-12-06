/** Keeps the page's colour scheme in step with the theme setting and, for "system", with the operating system. */
import { currentTheme, onSystemThemeChange, settingsStore } from "./lib/settings";

function apply(): void {
	document.documentElement.dataset.theme = currentTheme();
}

/** Applies the theme now and whenever the setting or the system preference changes. */
export function followTheme(): void {
	apply();
	settingsStore.subscribe(apply);
	onSystemThemeChange(apply);
}
