/** Human formatting helpers shared by the status bar, the file browser and the transfers tray. */

const UNITS = ["B", "KB", "MB", "GB", "TB"];

/** 1536 → "1.5 KB" (binary multiples, the way `ls -h` counts). */
export function formatBytes(bytes: number): string {
	if (!Number.isFinite(bytes) || bytes < 0) return "—";
	let value = bytes;
	let unit = 0;
	while (value >= 1024 && unit < UNITS.length - 1) {
		value /= 1024;
		unit++;
	}
	if (unit === 0) return `${Math.round(value)} B`;
	return `${value.toFixed(decimals(value))} ${UNITS[unit]}`;
}

/** Three significant digits: 123, 12.3, 1.23. */
function decimals(value: number): number {
	if (value >= 100) return 0;
	return value >= 10 ? 1 : 2;
}

export function formatSpeed(bytesPerSecond: number): string {
	return `${formatBytes(bytesPerSecond)}/s`;
}

/** Seconds → "42s", "3m 05s", "1h 02m". */
export function formatDuration(seconds: number): string {
	const total = Math.max(0, Math.round(seconds));
	if (total < 60) return `${total}s`;
	const minutes = Math.floor(total / 60);
	if (minutes < 60) return `${minutes}m ${String(total % 60).padStart(2, "0")}s`;
	return `${Math.floor(minutes / 60)}h ${String(minutes % 60).padStart(2, "0")}m`;
}

/** A file's modification time the way a file manager shows it: time for today, date otherwise. */
export function formatModified(unixSeconds: number, now = Date.now()): string {
	if (!unixSeconds) return "—";
	const date = new Date(unixSeconds * 1000);
	const today = new Date(now);
	const sameDay = date.toDateString() === today.toDateString();
	if (sameDay) return date.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
	const sameYear = date.getFullYear() === today.getFullYear();
	return date.toLocaleDateString(undefined, sameYear ? { month: "short", day: "numeric" } : { year: "numeric", month: "short", day: "numeric" });
}

export function formatClock(date = new Date()): string {
	const two = (n: number) => String(n).padStart(2, "0");
	return `${two(date.getHours())}:${two(date.getMinutes())}:${two(date.getSeconds())}`;
}

/** Latency in words and bars: under 80 ms is good, under 200 ms fair, beyond that poor. */
export function latencyQuality(milliseconds: number): { level: 1 | 2 | 3; label: string } {
	if (milliseconds < 80) return { level: 3, label: "good" };
	if (milliseconds < 200) return { level: 2, label: "fair" };
	return { level: 1, label: "poor" };
}
