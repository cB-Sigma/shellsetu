/// <reference types="vite/client" />

// The VITE_* variables the app reads (src/config.ts), so a typo is a compile error. Keep in sync with .env.example.
interface ImportMetaEnv {
	readonly VITE_APP_NAME?: string;
	readonly VITE_API_BASE?: string;
}

/** Just the app's own variables (not Vite's MODE, DEV, ...): what the runtime file holds. */
type AppEnv = Pick<ImportMetaEnv, "VITE_APP_NAME" | "VITE_API_BASE">;

interface ImportMeta {
	readonly env: ImportMetaEnv;
}

// Written at container start by the Go server's /__import_meta_env__.js (internal/runtimeenv). `var` is what makes it
// a property of globalThis.
// eslint-disable-next-line no-var
declare var import_meta_env: AppEnv | undefined;

/** The build's version (VERSION in the environment at build time, else `git describe`): shown in the About dialog. */
declare const __APP_VERSION__: string;
