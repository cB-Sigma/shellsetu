import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { foldASCII, redact, REDACTED } from "./redact";

interface Case {
	name: string;
	text: string;
	secrets: string[];
	keep: string[];
	/** The exact text after redaction, the same on the page and on the relay. */
	out?: string;
}

/** The corpus the relay's backstop (internal/assist/redact.go) is tested against too. */
const corpus = JSON.parse(readFileSync(new URL("../../../testdata/assist/redaction.json", import.meta.url), "utf8")) as { cases: Case[] };

describe("redact", () => {
	it.each(corpus.cases.map(item => [item.name, item] as const))("%s", (_name, item) => {
		const { text, count } = redact(item.text);
		for (const secret of item.secrets) expect(text).not.toContain(secret);
		for (const kept of item.keep) expect(text).toContain(kept);
		if (item.out !== undefined) expect(text).toBe(item.out);
		const redacts = item.secrets.length > 0 || (item.out !== undefined && item.out !== item.text);
		expect(count > 0).toBe(redacts);
		if (redacts) expect(text).toContain(REDACTED);
	});

	it("leaves text without secrets alone, and says so", () => {
		expect(redact("ls -la /var/log | grep nginx")).toEqual({ text: "ls -la /var/log | grep nginx", count: 0 });
	});

	it("takes linear time on text built to make a pattern backtrack (twice the largest request, 128 KiB)", () => {
		const size = 131072;
		const inputs: Record<string, string> = {
			jwt: "-eyJ".repeat(size / 4),
			jwtPayload: `eyJaaaaa.${"a".repeat(size)}`,
			url: "a://".repeat(size / 4),
			urlPassword: `ab://x:${"y".repeat(500)}`.repeat(size / 507),
			name: "pass".repeat(size / 4),
			longName: `secret${"a".repeat(58)}`.repeat(size / 64),
			gap: `token${"\u200b".repeat(60)}`.repeat(size / 65),
			mysql: `mysql${" -".repeat(128)}`.repeat(size / 261),
			flagArgs: `redis-cli${" a".repeat(127)}`.repeat(size / 263),
			curl: `curl${" x".repeat(127)}`.repeat(size / 258),
			flags: "--a-b-c-".repeat(size / 8),
			pem: "-----BEGIN A-----".repeat(size / 17),
			sshpass: `sshpass ${"-a ".repeat(size / 3)}`,
			sshpassOptions: "sshpass -a.".repeat(size / 11),
			nameKey: "_key-".repeat(size / 5),
			nameDot: "pass.".repeat(size / 5),
			nameAuth: "auth".repeat(size / 4),
			hereString: "sudo <<<".repeat(size / 8),
			htpasswd: `htpasswd -b${" x".repeat(size / 2 - 6)}`,
			xml: "<password>".repeat(size / 10),
			user: " -u".repeat(size / 3),
			samba: `${" -U ".repeat(size / 4)}${"a".repeat(200)}`,
			echo: "echo x ".repeat(size / 7),
			yaml: "password: |".repeat(size / 11),
			base32: `${"A2".repeat(size / 2)}a`,
			mixed: `${"Aa1".repeat(13)}@`.repeat(size / 40),
			hereDocSudo: "sudo -S x <<".repeat(size / 12),
			hereDocPipe: "<<EOF x | sudo -S ".repeat(size / 18),
			sudoStdin: `echo x | sudo${" -kS".repeat(size / 4 - 4)}`,
			userAttached: ` -u"a"'b'`.repeat(size / 9),
			httpAuth: `http${" x".repeat(127)}`.repeat(size / 258),
			camelKey: "aKey".repeat(size / 4),
			camelKeyColon: "xKey: ".repeat(size / 6),
			sql: "identified by with password ".repeat(size / 28),
			sqlSet: "set password for x".repeat(size / 18),
			redisAuth: "> AUTH x ".repeat(size / 9),
			netrc: "machine x login y ".repeat(size / 18),
			secretComma: `password=${"a,".repeat(size / 2 - 5)}`,
			secretDollar: `password=$'${"\\x".repeat(size / 2 - 6)}`,
			secretTriple: `password="""${"a".repeat(size - 12)}`,
			commaName: "'password',".repeat(size / 11),
			flagPasswords: `ssh-keygen${" -N".repeat(size / 3 - 4)}`,
			sqlplus: `sqlplus ${"-a ".repeat(size / 3 - 3)}`,
			xfreerdp: `xfreerdp${" /x".repeat(127)}`.repeat(size / 390),
			userinfoToken: `a://${"b".repeat(255)}`.repeat(size / 259),
			dsn: `a:${"b".repeat(255)}@`.repeat(size / 258),
			npmConfig: `npm config set ${"auth".repeat(80)}`.repeat(size / 335),
			kubectlLiteral: `kubectl create secret ${"--from-literal=a".repeat(16)}`.repeat(size / 278),
			discord: "discord.com/api/webhooks/1/".repeat(size / 27),
			pgpass: "a:1:b:c:".repeat(size / 8),
			opensslPasswd: `openssl passwd${" -a".repeat(8)}`.repeat(size / 38),
			netUser: "net user a ".repeat(size / 11),
			bindpw: "bindpw ".repeat(size / 7),
			escapedJson: `"password\\":\\"${"a".repeat(600)}`.repeat(size / 616),
			sqlPasswordCall: "set password for x = password(".repeat(size / 30),
			redisPrompt: `${"a".repeat(64)}:6379> `.repeat(size / 71),
			hereDocBlank: "sudo -S x <<EOF\n\n\n\n\n\n\n\n\n".repeat(size / 25),
			hereDocSubshell: "(sudo -S id) <<EOF ".repeat(size / 19),
			echoTwice: "(echo a; echo a".repeat(size / 15),
			xmlProperty: `<property name="password"${" ".repeat(200)}`.repeat(size / 225),
			temporaryPassword: "temporary password is generated for ".repeat(size / 37),
			printedSecret: "vault kv get -field\n".repeat(size / 20),
			printedKubectl: `kubectl jsonpath password ${"| base64 ".repeat(100)}\nx\n`.repeat(size / 940),
		};
		for (const [name, text] of Object.entries(inputs)) {
			const started = performance.now();
			redact(text);
			// A quadratic pattern takes seconds here; every one of these takes a few tens of milliseconds.
			const took = performance.now() - started;
			if (process.env.ZZ_TIMES) console.log(name, took.toFixed(1));
			expect(took, name).toBeLessThan(1000);
		}
	});

	it("reads white space as Go does: no-break and other spaces are not \\s, but may stand around = and :", () => {
		expect(redact("API_TOKEN\u00a0=\u00a0hunter2").text).toBe("API_TOKEN\u00a0=\u00a0«redacted»");
		// After a flag, only ASCII white space separates the value, as on the relay.
		expect(redact("--password\u00a0hunter2").count).toBe(0);
	});

	it("folds the case of ASCII letters only, as the relay does: ſ is no s, the Kelvin sign no k, and neither is a word character", () => {
		expect(foldASCII(String.raw`(?:ab|[a-c_]\p{Zs}\s)`)).toBe(String.raw`(?:[aA][bB]|[a-cA-C_]\p{Zs}\s)`);
		expect(redact("\u017fecret=hunter2xyz").count).toBe(0);
		expect(redact("\u017fBearer abcdefghijkl").text).toBe("\u017fBearer «redacted»");
		expect(redact("\u212aEY_x=1 \u017fCookie: x").text).toBe("\u212aEY_x=1 \u017fCookie: «redacted»");
	});

	it("counts each replacement", () => {
		expect(redact("TOKEN=a1 PASSWORD=b2").count).toBe(2);
	});
});
