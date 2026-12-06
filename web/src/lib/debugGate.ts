/**
 * Whether `?debug` may install window.shellSetuDebug. The hook hands out the live Session objects, which can type into
 * open shells, so a link with ?debug must do nothing on a deployed page: it works in development builds, and in any
 * build opened on this machine (localhost, 127.0.0.1, [::1]), which is where the end-to-end suite runs.
 */
export function debugAllowed(search: string, hostname: string, development: boolean): boolean {
	if (!new URLSearchParams(search).has("debug")) return false;
	return development || hostname === "localhost" || hostname === "127.0.0.1" || hostname === "[::1]";
}
