// Downloads the binary assets listed in assets.manifest.json (images, fonts, media), which the repository doesn't hold.
//
// Each entry: { "url": "https://...", "path": "public/downloaded/logo.png", "sha256": "<hex>", "auth": false }
//   path    where to write it, relative to web/, inside a "downloaded" directory (git-ignored: **/downloaded/)
//   sha256  required; the build fails if the download doesn't match
//   auth    optional; when true the request carries "Authorization: Bearer $ASSETS_TOKEN". The token is sent only to
//           entries that ask for it, never to every URL.
// ASSETS_TOKEN comes from the environment or, in the Docker build, the build secret file /run/secrets/ASSETS_TOKEN
// (ASSETS_TOKEN_FILE overrides the path). Files already present with the right hash are kept. An empty manifest does
// nothing.
import { createHash } from "node:crypto";
import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const webDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const manifestPath = path.join(webDir, "assets.manifest.json");

const sha256 = data => createHash("sha256").update(data).digest("hex");

async function token() {
	if (process.env.ASSETS_TOKEN) {
		return process.env.ASSETS_TOKEN.trim();
	}
	try {
		return (await readFile(process.env.ASSETS_TOKEN_FILE || "/run/secrets/ASSETS_TOKEN", "utf8")).trim();
	} catch {
		return "";
	}
}

function validate(entry, index) {
	const where = `assets.manifest.json[${index}]`;
	if (!entry || typeof entry.url !== "string" || !/^https:\/\//.test(entry.url)) {
		throw new Error(`${where}: "url" must be an https:// URL`);
	}
	if (typeof entry.sha256 !== "string" || !/^[a-f0-9]{64}$/i.test(entry.sha256)) {
		throw new Error(`${where}: "sha256" must be 64 hex characters`);
	}
	if (typeof entry.path !== "string") {
		throw new Error(`${where}: "path" is required`);
	}
	const target = path.resolve(webDir, entry.path);
	const relative = path.relative(webDir, target);
	if (relative.startsWith("..") || path.isAbsolute(relative) || !relative.split(path.sep).includes("downloaded")) {
		throw new Error(`${where}: "path" must be inside web/ and inside a "downloaded" directory (git-ignored)`);
	}
	return { ...entry, target, relative };
}

async function fetchOne(entry, bearer) {
	try {
		if (sha256(await readFile(entry.target)) === entry.sha256.toLowerCase()) {
			console.log(`✔ ${entry.relative} (already present)`);
			return;
		}
	} catch {
		// not downloaded yet
	}
	const headers = {};
	if (entry.auth) {
		if (!bearer) {
			throw new Error(`${entry.relative}: needs ASSETS_TOKEN, which isn't set`);
		}
		headers.Authorization = `Bearer ${bearer}`;
	}
	const response = await fetch(entry.url, { headers, redirect: "follow" });
	if (!response.ok) {
		throw new Error(`${entry.relative}: GET ${entry.url} answered ${response.status}`);
	}
	const data = Buffer.from(await response.arrayBuffer());
	const actual = sha256(data);
	if (actual !== entry.sha256.toLowerCase()) {
		throw new Error(`${entry.relative}: sha256 mismatch (expected ${entry.sha256}, got ${actual})`);
	}
	await mkdir(path.dirname(entry.target), { recursive: true });
	const temporary = `${entry.target}.part`;
	await writeFile(temporary, data);
	await rename(temporary, entry.target);
	console.log(`✔ ${entry.relative} (${data.length} bytes)`);
}

async function main() {
	const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
	if (!Array.isArray(manifest)) {
		throw new Error("assets.manifest.json must be a JSON array");
	}
	if (manifest.length === 0) {
		console.log("fetch-assets: assets.manifest.json is empty, nothing to download");
		return;
	}
	const entries = manifest.map(validate);
	const bearer = entries.some(entry => entry.auth) ? await token() : "";
	for (const entry of entries) {
		await fetchOne(entry, bearer);
	}
}

main().catch(error => {
	console.error(`✖ fetch-assets: ${error.message}`);
	process.exit(1);
});
