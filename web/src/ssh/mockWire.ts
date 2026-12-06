/**
 * Development and tests only (imported by mock.ts): just enough of the SSH wire format to read OpenSSH private key
 * containers and user certificates, and to build realistic demo ones, so the mock's inspectIdentity behaves like the
 * real client on real files.
 */
import type { IdentityInfo, SSHError } from "./api";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export const fail = (code: SSHError["code"], message: string): SSHError => ({ code, message });

export function base64Decode(text: string): Uint8Array {
	const binary = atob(text.replace(/\s+/g, ""));
	const bytes = new Uint8Array(binary.length);
	for (let i = 0; i < binary.length; i++) bytes[i] = binary.codePointAt(i) ?? 0;
	return bytes;
}

export function base64Encode(bytes: Uint8Array): string {
	let binary = "";
	for (let i = 0; i < bytes.length; i += 0x8000) binary += String.fromCodePoint(...bytes.subarray(i, i + 0x8000));
	return btoa(binary);
}

export class WireReader {
	private offset = 0;
	private readonly view: DataView;
	constructor(private readonly bytes: Uint8Array) {
		this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
	}
	get done(): boolean {
		return this.offset >= this.bytes.length;
	}
	raw(length: number): Uint8Array {
		if (length < 0 || this.offset + length > this.bytes.length) throw new Error("short read");
		const out = this.bytes.subarray(this.offset, this.offset + length);
		this.offset += length;
		return out;
	}
	uint32(): number {
		const value = this.view.getUint32(this.need(4));
		return value;
	}
	uint64(): bigint {
		return this.view.getBigUint64(this.need(8));
	}
	bytesField(): Uint8Array {
		return this.raw(this.uint32());
	}
	string(): string {
		return decoder.decode(this.bytesField());
	}
	private need(length: number): number {
		if (this.offset + length > this.bytes.length) throw new Error("short read");
		const at = this.offset;
		this.offset += length;
		return at;
	}
}

export class WireWriter {
	private readonly parts: Uint8Array[] = [];
	raw(bytes: Uint8Array): this {
		this.parts.push(bytes);
		return this;
	}
	uint32(value: number): this {
		const out = new Uint8Array(4);
		new DataView(out.buffer).setUint32(0, value);
		return this.raw(out);
	}
	uint64(value: bigint | number): this {
		const out = new Uint8Array(8);
		new DataView(out.buffer).setBigUint64(0, BigInt(value));
		return this.raw(out);
	}
	bytesField(bytes: Uint8Array): this {
		return this.uint32(bytes.length).raw(bytes);
	}
	string(text: string): this {
		return this.bytesField(encoder.encode(text));
	}
	finish(): Uint8Array {
		const out = new Uint8Array(this.parts.reduce((sum, part) => sum + part.length, 0));
		let offset = 0;
		for (const part of this.parts) {
			out.set(part, offset);
			offset += part.length;
		}
		return out;
	}
}

export async function fingerprint(blob: Uint8Array): Promise<string> {
	const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", blob as BufferSource));
	// Without the padding, as ssh-keygen prints it.
	const encoded = base64Encode(digest);
	let end = encoded.length;
	while (encoded[end - 1] === "=") end--;
	return "SHA256:" + encoded.slice(0, end);
}

/** How many wire fields make up the public key of each key type. */
const KEY_FIELDS: Record<string, number> = {
	"ssh-ed25519": 1,
	"ssh-rsa": 2,
	"ecdsa-sha2-nistp256": 2,
	"ecdsa-sha2-nistp384": 2,
	"ecdsa-sha2-nistp521": 2,
	"sk-ssh-ed25519@openssh.com": 2,
	"sk-ecdsa-sha2-nistp256@openssh.com": 3,
};

const OPENSSH_MAGIC = "openssh-key-v1\0";

export interface ParsedPrivateKey {
	keyType: string;
	publicBlob: Uint8Array | null;
	encrypted: boolean;
}

/** The key type of a PEM key that is not in OpenSSH's own format, from its label. */
function pemKeyType(label: string): string {
	if (label === "RSA") return "ssh-rsa";
	return label === "EC" ? "ecdsa-sha2-nistp256" : "ssh-ed25519";
}

export function parsePrivateKey(text: string): ParsedPrivateKey {
	const match = /-----BEGIN ([A-Z0-9 ]*)PRIVATE KEY-----([\s\S]*?)-----END \1PRIVATE KEY-----/.exec(text);
	if (!match) throw fail("bad_identity", "ssh: no key found");
	const label = match[1].trim();
	if (label !== "OPENSSH") {
		const encrypted = label === "ENCRYPTED" || /Proc-Type:\s*4,ENCRYPTED/.test(match[2]);
		return { keyType: pemKeyType(label), publicBlob: null, encrypted };
	}
	try {
		const reader = new WireReader(base64Decode(match[2]));
		if (decoder.decode(reader.raw(OPENSSH_MAGIC.length)) !== OPENSSH_MAGIC) throw new Error("bad magic");
		const cipher = reader.string();
		reader.string(); // kdf name
		reader.bytesField(); // kdf options
		if (reader.uint32() !== 1) throw new Error("expected one key");
		const publicBlob = reader.bytesField();
		const keyType = new WireReader(publicBlob).string();
		return { keyType, publicBlob, encrypted: cipher !== "none" };
	} catch {
		throw fail("bad_identity", "ssh: malformed OpenSSH private key");
	}
}

export interface ParsedCertificate {
	publicBlob: Uint8Array;
	certificate: NonNullable<IdentityInfo["certificate"]>;
}

export async function parseCertificate(text: string): Promise<ParsedCertificate> {
	const [type, body] = text.trim().split(/\s+/);
	const plainType = /^(.+)-cert-v01@openssh\.com$/.exec(type ?? "")?.[1];
	const fields = plainType ? KEY_FIELDS[plainType] : undefined;
	if (!plainType || !fields || !body) throw fail("bad_identity", "ssh: not an OpenSSH user certificate");
	try {
		const reader = new WireReader(base64Decode(body));
		if (reader.string() !== type) throw new Error("type mismatch");
		reader.bytesField(); // nonce
		const publicKey = new WireWriter().string(plainType);
		for (let i = 0; i < fields; i++) publicKey.bytesField(reader.bytesField());
		const serial = reader.uint64();
		if (reader.uint32() !== 1) throw fail("bad_identity", "ssh: this is a host certificate, not a user certificate");
		const keyId = reader.string();
		const principals = readStrings(reader.bytesField());
		const validAfter = reader.uint64();
		const validBefore = reader.uint64();
		reader.bytesField(); // critical options
		const extensions = readStrings(reader.bytesField(), true);
		reader.bytesField(); // reserved
		const caFingerprint = await fingerprint(reader.bytesField());
		const forever = 0xffffffffffffffffn;
		return {
			publicBlob: publicKey.finish(),
			certificate: {
				keyId,
				serial: serial.toString(),
				principals,
				validAfter: Number(validAfter),
				validBefore: validBefore === forever ? 0 : Number(validBefore),
				caFingerprint,
				extensions,
			},
		};
	} catch (error) {
		if (error && typeof error === "object" && "code" in error) throw error;
		throw fail("bad_identity", "ssh: malformed certificate");
	}
}

function readStrings(packed: Uint8Array, pairs = false): string[] {
	const reader = new WireReader(packed);
	const out: string[] = [];
	while (!reader.done) {
		out.push(reader.string());
		if (pairs) reader.bytesField();
	}
	return out;
}

export function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
	return a.length === b.length && a.every((value, index) => value === b[index]);
}

export interface DemoIdentityOptions {
	/** Seconds until the certificate expires (negative: already expired). Default 1 hour, Vault's maximum here. */
	ttlSeconds?: number;
	encrypted?: boolean;
	keyId?: string;
	principals?: string[];
	/** Leave the certificate out. */
	bare?: boolean;
}

function randomBytes(length: number): Uint8Array {
	return crypto.getRandomValues(new Uint8Array(length));
}

function pem(label: string, bytes: Uint8Array): string {
	const body = base64Encode(bytes).replace(/(.{70})/g, "$1\n");
	return `-----BEGIN ${label}-----\n${body}\n-----END ${label}-----\n`;
}

/** The fixed "CA" the demo certificates and the demo host certificate are signed by. */
export const DEMO_CA_BLOB = new WireWriter().string("ssh-ed25519").bytesField(new Uint8Array(32).map((_, i) => (i * 37 + 11) & 0xff)).finish();

/** Builds a well-formed (but cryptographically meaningless) key file and certificate, like `id_ed25519` and `id_ed25519-cert.pub`. */
export function demoIdentityFiles(options: DemoIdentityOptions = {}): { privateKey: string; certificate?: string } {
	const now = Math.floor(Date.now() / 1000);
	const ttl = options.ttlSeconds ?? 3600;
	const publicKey = randomBytes(32);
	const publicBlob = new WireWriter().string("ssh-ed25519").bytesField(publicKey).finish();
	const container = new WireWriter()
		.raw(encoder.encode(OPENSSH_MAGIC))
		.string(options.encrypted ? "aes256-ctr" : "none")
		.string(options.encrypted ? "bcrypt" : "none")
		.bytesField(options.encrypted ? randomBytes(24) : new Uint8Array(0))
		.uint32(1)
		.bytesField(publicBlob)
		.bytesField(randomBytes(136))
		.finish();
	const privateKey = pem("OPENSSH PRIVATE KEY", container);
	if (options.bare) return { privateKey };

	const pack = (values: string[], pairs = false) => {
		const writer = new WireWriter();
		for (const value of values) {
			writer.string(value);
			if (pairs) writer.string("");
		}
		return writer.finish();
	};
	const type = "ssh-ed25519-cert-v01@openssh.com";
	const blob = new WireWriter()
		.string(type)
		.bytesField(randomBytes(32))
		.bytesField(publicKey)
		.uint64(BigInt("0x" + [...randomBytes(8)].map(b => b.toString(16).padStart(2, "0")).join("")))
		.uint32(1)
		.string(options.keyId ?? "vault-oidc-alice.meyer@example.com")
		.bytesField(pack(options.principals ?? ["root", "deploy"]))
		.uint64(Math.min(now - 30, now + ttl - 3600))
		.uint64(now + ttl)
		.bytesField(new Uint8Array(0))
		.bytesField(pack(["permit-agent-forwarding", "permit-port-forwarding", "permit-pty"], true))
		.bytesField(new Uint8Array(0))
		.bytesField(DEMO_CA_BLOB)
		.bytesField(new WireWriter().string("ssh-ed25519").bytesField(randomBytes(64)).finish())
		.finish();
	return { privateKey, certificate: `${type} ${base64Encode(blob)} alice@laptop\n` };
}
