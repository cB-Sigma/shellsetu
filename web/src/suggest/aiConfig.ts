/** What the server says of its AI suggestions (GET /api/v1/config), kept apart so that sign-in can set it. */
import type { AssistConfig } from "../config";
import { createStore } from "../lib/store";

/** What the server offers; null where AI suggestions are off there (then nothing of them shows, or is sent). */
export const assistConfigStore = createStore<AssistConfig | null>(null);
