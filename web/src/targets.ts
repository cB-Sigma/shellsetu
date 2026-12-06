import { APIError, getJSON, type Target } from "./api";
import { canUseRelay } from "./auth/signIn";
import { refusalText } from "./ssh/errors";
import { createStore } from "./lib/store";
import { isMock } from "./ssh/loader";

export interface TargetsState {
	status: "loading" | "ready" | "error";
	targets: Target[];
	error?: string;
}

export const targetsStore = createStore<TargetsState>({ status: "loading", targets: [] });

let request = 0;

/** Loads the host list from GET /api/v1/targets, keeping the current list on screen while refreshing. */
export async function loadTargets(): Promise<void> {
	const id = ++request;
	// Before sign-in there is no list to ask for; the sidebar says so itself.
	if (!canUseRelay()) return targetsStore.set({ status: "ready", targets: [] });
	targetsStore.set(state => ({ ...state, status: state.targets.length ? state.status : "loading", error: undefined }));
	try {
		const targets = await fetchTargets();
		if (id !== request) return;
		targetsStore.set({ status: "ready", targets: [...targets].sort((a, b) => a.name.localeCompare(b.name, undefined, { numeric: true })) });
	} catch (error) {
		if (id !== request) return;
		targetsStore.set(state => ({ ...state, status: "error", error: listError(error) }));
	}
}

/** Why the list could not be loaded, as a sentence: the access service's reason when it gave one. */
function listError(error: unknown): string {
	if (error instanceof APIError && error.code === "access_refused") return refusalText(error.reason);
	if (error instanceof APIError && error.code === "sign_in_required") return "Your sign-in has expired. Sign in again.";
	return error instanceof Error ? error.message : String(error);
}

/** Loads the host list and, if that worked, hands it to `then`. */
export async function whenTargetsLoad(then: (targets: readonly Target[]) => void): Promise<void> {
	await loadTargets();
	const { status, targets } = targetsStore.get();
	if (status === "ready") then(targets);
}

async function fetchTargets(): Promise<Target[]> {
	if (import.meta.env.DEV && isMock) {
		return (await import("./ssh/mock")).mockTargets();
	}
	const body = await getJSON<{ success?: boolean; targets?: unknown }>("/api/v1/targets");
	if (!Array.isArray(body?.targets)) throw new Error("The server's host list could not be read.");
	return body.targets
		.filter((t): t is Target => !!t && typeof t.name === "string" && typeof t.host === "string")
		.map(t => ({ name: t.name, host: t.host, id: typeof t.id === "string" && t.id ? t.id : undefined, port: portOf(t.port) }));
}

/** The port the relay says it dials a server on: absent (22) unless it is another port of 1 to 65535. */
function portOf(port: unknown): number | undefined {
	return typeof port === "number" && Number.isInteger(port) && port >= 1 && port <= 65535 && port !== 22 ? port : undefined;
}
