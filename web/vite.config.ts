import react from "@vitejs/plugin-react";
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import type { Plugin } from "vite";
import { defineConfig } from "vitest/config";

// The Go server (go run ./cmd/server, port 8080) answers these; `npm run dev` proxies them so the dev server behaves
// like the container, where one Go binary serves both.
const goServer = "http://localhost:8080";

// dist/ is committed holding only .gitkeep, so the Go package that embeds it (web/web.go) compiles before the first
// web build. Vite empties dist/ on every build; this puts the placeholder back.
const keepDist: Plugin = {
	name: "keep-dist-placeholder",
	generateBundle() {
		this.emitFile({ type: "asset", fileName: ".gitkeep", source: "" });
	},
};

// The two fonts the first paint needs (UI text and the terminal). Their file names carry a hash, so the hints are
// written at build time; with them the browser fetches the fonts alongside the stylesheet instead of after it, and
// text does not reflow when they arrive.
const FIRST_PAINT_FONTS = /(inter-latin-wght-normal|jetbrains-mono-latin-400-normal)-[^./]+\.woff2$/;
const preloadFonts: Plugin = {
	name: "preload-first-paint-fonts",
	transformIndexHtml: {
		order: "post",
		handler(_html, context) {
			return Object.keys(context.bundle ?? {})
				.filter(file => FIRST_PAINT_FONTS.test(file))
				.map(file => ({ tag: "link", attrs: { rel: "preload", href: `/${file}`, as: "font", type: "font/woff2", crossorigin: "" }, injectTo: "head" as const }));
		},
	},
};

// git is run from one of the directories a system installs it to, never from wherever PATH happens to point.
const GIT_PLACES = ["/usr/bin/git", "/usr/local/bin/git", "/opt/homebrew/bin/git", "/bin/git"];

// The page's own version, for the About dialog: VERSION when the build sets it (make, Docker), else what git says.
function appVersion(): string {
	if (process.env.VERSION) return process.env.VERSION;
	const git = GIT_PLACES.find(place => existsSync(place));
	if (!git) return "dev";
	try {
		return execFileSync(git, ["describe", "--tags", "--always", "--dirty"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim() || "dev";
	} catch {
		return "dev";
	}
}

export default defineConfig({
	plugins: [react(), keepDist, preloadFonts],
	define: { __APP_VERSION__: JSON.stringify(appVersion()) },
	build: {
		// The server's Content-Security-Policy has font-src 'self' and img-src 'self' data:, so nothing may be inlined as
		// a data: font; every asset is emitted as a file.
		assetsInlineLimit: 0,
	},
	server: {
		proxy: {
			// ws: the SSH relay is a WebSocket under /api (GET /api/v1/relay?target=...).
			"/api": { target: goServer, ws: true },
			"/health": goServer,
			"/__import_meta_env__.js": goServer,
		},
	},
	test: {
		environment: "node",
	},
});
