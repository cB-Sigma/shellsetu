/**
 * Takes what looks like a secret out of text before it is sent to the AI service (docs/GUIDE.md, "AI suggestions"). The
 * relay applies the same patterns again (internal/assist/redact.go) as a backstop; both are tested against the same
 * corpus, testdata/assist/redaction.json, so the two cannot drift. Keep the patterns and their order in step.
 */

/** What a secret is replaced with, here and on the relay. */
export const REDACTED = "«redacted»";

/** One match's replacement, from its groups (0 is the whole match); the match itself leaves it. */
type Replace = (groups: readonly string[]) => string;

const whole: Replace = () => REDACTED;
const keepFirst: Replace = groups => groups[1] + REDACTED;
/** Keeps the first group, and replaces the second only when it holds `sep` (user:password, name=value). */
const keepFirstIf =
	(sep: string): Replace =>
	groups =>
		groups[2].includes(sep) ? groups[1] + REDACTED : groups[0];
/** keepFirst, unless `kept` says the second group is not a secret after all. */
const keepFirstUnless =
	(kept: (groups: readonly string[]) => boolean): Replace =>
	groups =>
		kept(groups) ? groups[0] : groups[1] + REDACTED;
const NON_PASSWORDS = new Set(["failed", "failure", "login", "plain", "cram-md5", "xoauth2", "ok", "required", "error", "successful", "succeeded"]);
const ENGLISH_WORDS = new Set(["the", "a", "an", "its", "their", "his", "her", "our", "your", "my", "this", "that", "these", "those", "default", "name", "id", "system", "user"]);
/**
 * sudo, in the first group, is not told to read the password from its input (no -S, -kS or --stdin before the
 * redirection). A check in code rather than in the pattern, which could not run in linear time here.
 */
const withoutSudoStdinFlag = (groups: readonly string[]) => !groups[1].split(/[\t\n\v\f\r ]+/u).some(word => SUDO_STDIN_FLAG.test(word));
/** identified by followed by an English word (identified by the system), not a password. */
const englishWord = (groups: readonly string[]) => ENGLISH_WORDS.has(groups[2].replace(/[A-Z]/gu, letter => letter.toLowerCase()));
/** AUTH followed by a word that is not a password (AUTH failed, SMTP's AUTH LOGIN and PLAIN). */
const notAuthPassword = (groups: readonly string[]) => NON_PASSWORDS.has(groups[2].replace(/[A-Z]/gu, letter => letter.toLowerCase()));
/**
 * A secret's name with a value that is none: nsswitch's passwd: files, a placeholder (${NAME}, <none>), true, false and
 * the like, a number after a name that goes on past its secret word (password_min_length: 8, token_ttl: 3600; not
 * MYSQL_ROOT_PASSWORD=12345678 or pin: 1234), and the name of a Kubernetes secret (existingSecret: db) or a tokenizer.
 */
const PLAIN_VALUES = new Set(["true", "false", "True", "False", "TRUE", "FALSE", "yes", "no", "on", "off", "null", "~"]);
const notASecret = (groups: readonly string[]) => {
	const value = groups[2].replace(/^"/u, "").replace(/"$/u, "");
	if (/^-?\d{1,18}(?:\.\d{1,18})?$/u.test(groups[2])) return !endsInSecretWord(groups[1]);
	return (
		nsswitchSource(groups) ||
		/^(?:\$\{[A-Za-z_]\w{0,127}\}|<none>)$/u.test(value) ||
		PLAIN_VALUES.has(groups[2]) ||
		/(?:^|[^A-Za-z0-9_.-])(?:[eE]xisting[sS]ecret|[tT]okenizer)["']?[ \t]*[:=][ \t]*$/u.test(groups[1])
	);
};
/** The name at the end of `prefix` (before its quote, gap and separator) ends in its secret word. */
function endsInSecretWord(prefix: string): boolean {
	const isNameChar = (char: string) => /[A-Za-z0-9_.-]/u.test(char);
	let end = prefix.length;
	while (end > 0 && !isNameChar(prefix[end - 1])) end--;
	let start = end;
	while (start > 0 && isNameChar(prefix[start - 1])) start--;
	const name = prefix.slice(start, end).replace(/[A-Z]/gu, letter => letter.toLowerCase());
	return /(?:password|passwd|passphrase|pass|pwd|pw|secret|token|key|private|credentials?|auth|cookie|session|psk|pin)$/u.test(name);
}
/** nsswitch.conf's passwd: files (or compat, systemd, sss…) names where accounts come from. */
const nsswitchSource = (groups: readonly string[]) =>
	/(?:^|[\r\n])passwd:[ \t]*$/u.test(groups[1]) && /^(?:files|compat|db|nis|nisplus|ldap|sss|systemd|winbind|altfiles|cache|extrausers)$/u.test(groups[2]);
/** Keeps the first, third and fifth group and replaces the second and the fourth. */
const keepTwo: Replace = groups => groups[1] + REDACTED + groups[3] + REDACTED + groups[5];
/** Keeps the first and the third group and replaces the second. */
const keepAround: Replace = groups => groups[1] + REDACTED + groups[3];

/**
 * 20 characters or more, or 8 or more mixing upper-case and lower-case letters and digits; not a user name such as git,
 * bob or ec2-user.
 */
const tokenLike = (word: string) => word.length >= 20 || (word.length >= 8 && /[A-Z]/u.test(word) && /[a-z]/u.test(word) && /\d/u.test(word));

/** Replaces a URL's user information, keeping the scheme: user:password always, a user alone (the second group) only when it looks like a token. */
const userinfo: Replace = groups => (groups[2] !== undefined && groups[2] !== "" && !tokenLike(groups[2]) ? groups[0] : `${groups[1]}${REDACTED}@`);
/** Replaces the whole match when `ok` says it is a secret. */
const wholeIf =
	(ok: (text: string) => boolean): Replace =>
	groups =>
		ok(groups[0]) ? REDACTED : groups[0];

/** A value: in double or single quotes, or up to the next white space. */
const QUOTED_OR_WORD = String.raw`«redacted»|"[^"\r\n]*"|'[^'\r\n]*'|\S+`;
/** The value after a flag: quoted, or a word that is not the next flag, a redirection or a pipe. */
const FLAG_VALUE = String.raw`"[^"\r\n]*"|'[^'\r\n]*'|[^\s"'<>|;&-]\S*`;
/** What may come between a program and one of its flags on the same command. */
const ARGS = String.raw`(?:\s[^\r\n|;&]{0,256}?)?\s`;
/** FLAG_VALUE that is not already «redacted»: the rule that takes it runs twice, for a second flag (ssh-keygen -P x -N y). */
const PASSWORD_VALUE = String.raw`"[^"\r\n]*"|'[^'\r\n]*'|[^\s"'<>|;&«-]\S*`;
/**
 * The value of a name that says it is a secret: $'…' and $"…" (with \' inside), """…""", quoted with escaped quotes as
 * in a log of JSON (\"…\"), quoted, or a word, commas inside it included; «redacted» alone, so that redacting again
 * changes nothing.
 */
const SECRET_VALUE = String.raw`«redacted»|\$'(?:[^'\\\r\n]|\\[^\r\n]){0,512}'|\$"[^"\r\n]*"|"""[^\r\n]{0,512}?"""|\\"[^"\\\r\n]{0,512}\\"|"[^"\r\n]*"|'[^'\r\n]*'|[^\s"',;&\\]+(?:,[^\s"',;&]+){0,16}`;
/** sudo told to read the password from its input: -S, bundled (-kS, -Sk) or --stdin. */
const SUDO_STDIN = String.raw`sudo${ARGS}(?:-[A-Za-z]{0,8}S[A-Za-z]{0,8}|--stdin)\b`;
/**
 * A command that reads a password from its input: sudo -S (also by its path), chpasswd, passwd, smbpasswd -s, kinit,
 * vncpasswd and cryptsetup (with sudo or not), gh secret set, and any --password-stdin (docker, podman, helm, oras,
 * skopeo, crane login…), --with-token (gh auth login) or --stdin.
 */
const READS_PASSWORD = String.raw`(?:(?:/[\w.-]{1,64}){1,8}/)?(?:${SUDO_STDIN}|(?:sudo\s+(?:-\S{1,32}\s+){0,4})?(?:chpasswd|passwd|smbpasswd|kinit|vncpasswd|cryptsetup)\b|gh\s+secret\s+set\b|[^\r\n|;&]{0,256}?(?:--password-stdin|--with-token|--stdin)\b)`;
/**
 * What may stand around a name's = or :, invisible format characters included, never a line break: a value does not
 * span lines, and a name with nothing after it on its line (a YAML parent such as auth:) leaves the next line alone.
 */
const GAP = String.raw`[\t\v\f\p{Zs}\p{Cf}]*`;

/** Go's \s: ASCII white space without \v. */
const GO_SPACE = String.raw`\t\n\f\r `;

/**
 * A regular expression whose \s and \S mean what they mean in Go (ASCII white space, no \v), not JavaScript's Unicode
 * white space, so that the page and the relay agree on every text. With the u flag, as Go reads text as code points,
 * and never the i flag: "i" folds ASCII letters only (foldASCII), as the relay's patterns do, since with i JavaScript
 * would also match ſ for s and the Kelvin sign for k, and count both as word characters for \b.
 */
export function goRegExp(pattern: string, flags = ""): RegExp {
	const source = flags.includes("i") ? foldASCII(pattern) : pattern;
	let out = "";
	let inClass = false;
	for (let i = 0; i < source.length; i++) {
		const char = source[i];
		if (char === "\\") {
			out += goEscape(source[++i], inClass, source);
			continue;
		}
		if (char === "[") inClass = true;
		else if (char === "]") inClass = false;
		out += char;
	}
	return new RegExp(out, "gu");
}

/** Each ASCII letter of a pattern as both its cases: a as [aA], and in a class a as aA and a-z as a-zA-Z. */
export function foldASCII(pattern: string): string {
	let out = "";
	let inClass = false;
	for (let i = 0; i < pattern.length; i++) {
		const char = pattern[i];
		let taken = char;
		if (char === "\\") taken = escapeAt(pattern, i);
		else if (pattern.startsWith("(?", i)) taken = pattern.slice(i, pattern.slice(i).search(/[:)]/) + i + 1);
		else if (char === "[" || char === "]") inClass = char === "[";
		else if (/[A-Za-z]/.test(char)) taken = inClass ? letterOrRangeAt(pattern, i) : char;
		if (!/[A-Za-z]/.test(char) || char !== taken[0]) out += taken;
		else if (inClass) out += bothCases(taken);
		else out += `[${bothCases(taken)}]`;
		i += taken.length - 1;
	}
	return out;
}

/** The escape at i: \x, or \p{…}. */
function escapeAt(pattern: string, i: number): string {
	const next = pattern[i + 1];
	return next === "p" || next === "P" ? pattern.slice(i, pattern.indexOf("}", i) + 1) : pattern.slice(i, i + 2);
}

/** In a class, the letter at i, or the range of letters a-z that starts there. */
function letterOrRangeAt(pattern: string, i: number): string {
	return pattern[i + 1] === "-" && /[A-Za-z]/.test(pattern[i + 2] ?? "") ? pattern.slice(i, i + 3) : pattern[i];
}

/** A letter or a range of letters in both cases: aA, a-zA-Z. */
function bothCases(taken: string): string {
	return taken.toLowerCase() + taken.toUpperCase();
}

/** A backslash, written so that nothing needs escaping. */
const BACKSLASH = String.fromCodePoint(0x5c);

/** One escape of a pattern in Go's syntax, as JavaScript reads it: \s and \S become Go's ASCII white space. */
function goEscape(escaped: string, inClass: boolean, source: string): string {
	if (escaped === "s") return inClass ? GO_SPACE : `[${GO_SPACE}]`;
	if (escaped !== "S") return BACKSLASH + escaped;
	if (inClass) throw new Error(String.raw`\S in a class: ${source}`);
	return `[^${GO_SPACE}]`;
}

/** pathLike: an absolute path such as /Users/Ada/Projects2/app, which looks like base64 only by its length. */
function pathLike(text: string): boolean {
	if (!text.startsWith("/") || text.split("/").length - 1 < 2) return false;
	return text.split("/").every(segment => segment.length < 32);
}

/** mixed: upper case, lower case and a digit. */
function mixed(text: string): boolean {
	return /\p{Lu}/u.test(text) && /\p{Ll}/u.test(text) && /\p{Nd}/u.test(text);
}

/** base32Like: a digit and at least four letters, as base32 has and upper-case words do not. */
function base32Like(text: string): boolean {
	return /[2-7]/.test(text) && (text.match(/[A-Z]/g)?.length ?? 0) >= 4;
}

const raw = String.raw;

/**
 * A password after its flag: redis-cli -a, the MongoDB tools' -p, the LDAP tools' -w, docker login -p (and podman's,
 * nerdctl's; also written -pPASSWORD), zip and unzip -P, sqlcmd and bcp -P, az login -p, openssl -k, keytool's and
 * jarsigner's -storepass and -keypass, ssh-keygen -N and -P, ipmitool, isql and tsql -P, cqlsh -p, influx -password,
 * rdesktop -p, x11vnc -passwd, gh secret set -b, the SNMP tools' -A, -X and -c, mysqladmin and nmcli password,
 * wpa_passphrase, rabbitmqctl add_user and change_password, useradd and usermod -p, twine -p, doctl auth init -t,
 * vault login, kubectl create secret --from-literal=key=, npm, yarn and pnpm config set of an auth, token or password
 * setting, and poetry config http-basic and pypi-token.
 */
const FLAG_PASSWORDS = goRegExp(
	raw`(\b(?:redis-cli${ARGS}-a\s+|(?:mongosh|mongo|mongodump|mongorestore|mongoexport|mongoimport|mongostat|mongotop)${ARGS}-p\s+|ldap(?:search|add|modify|delete|modrdn|passwd|whoami|compare|exop)${ARGS}-w\s+|(?:docker|podman|nerdctl|buildah)\s+login${ARGS}-p\s*|(?:un)?zip${ARGS}-P\s+|(?:sqlcmd|bcp)${ARGS}-P\s+|az\s+login${ARGS}-p\s+|openssl${ARGS}-k\s+|keytool${ARGS}-(?:src|dest)?(?:store|key)pass\s+|ssh-keygen${ARGS}-[NP]\s+|ipmitool${ARGS}-P\s*|(?:isql|tsql)${ARGS}-P\s+|cqlsh${ARGS}-p\s+|influx${ARGS}-password\s+|rdesktop${ARGS}-p\s+|x11vnc${ARGS}-passwd\s+|jarsigner${ARGS}-(?:store|key)pass\s+|gh\s+secret\s+set${ARGS}(?:-b\s*|--body(?:\s+|=))|snmp\w{0,16}${ARGS}-[AXc]\s+|mysqladmin${ARGS}password\s+|nmcli${ARGS}password\s+|wpa_passphrase\s+\S{1,128}\s+|rabbitmqctl\s+(?:add_user|change_password)\s+\S{1,128}\s+|(?:useradd|usermod)${ARGS}-p\s+|twine${ARGS}-p\s+|doctl\s+auth\s+init${ARGS}-t\s+|vault\s+login\s+|kubectl\s+create\s+secret${ARGS}--from-literal[=\s][^\s=]{1,128}=|(?:npm|yarn|pnpm)\s+config\s+set\s+[^\s=]{0,256}(?:[aA]uth|[tT]oken|[pP]assword)[^\s=]{0,64}\s+|rclone\s+config\s+(?:create|update)\s[^\r\n|;&]{0,256}?\s(?:secret_access_key|access_key_id|pass|password|token|client_secret|account_key|key)\s+|poetry\s+config\s+(?:http-basic\.\S{1,64}\s+\S{1,128}|pypi-token\.\S{1,64})\s+))(${PASSWORD_VALUE})`,
);

/**
 * The patterns, in Go's syntax and order (internal/assist/redact.go). Every quantifier that can run over the whole text
 * is bounded or matches at once: these regular expressions backtrack, unlike Go's.
 */
const REDACTIONS: ReadonlyArray<{ pattern: RegExp; replace: Replace }> = [
	// PEM blocks, whole; one without its end, to the end of the text.
	{ pattern: goRegExp(raw`-----BEGIN [A-Z0-9 ]{1,64}-----[^]*?(?:-----END [A-Z0-9 ]{1,64}-----|$)`), replace: whole },
	// JSON Web Tokens.
	{ pattern: goRegExp(raw`\beyJ[A-Za-z0-9_-]{5,512}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}`), replace: whole },
	// Well-known key prefixes: AWS, GitHub, GitLab (glpat-, glrt-, gldt-, glcbt- and the others), Slack, Anthropic,
	// OpenAI and others (sk-), Stripe and its webhook secrets, Google (keys, OAuth client secrets, access tokens),
	// Hugging Face, DigitalOcean, Vault, npm, PyPI, Databricks, SendGrid, Shopify, Atlassian.
	{
		pattern: goRegExp(
			raw`\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\bgh[pousr]_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}|\bglpat-[A-Za-z0-9_-]{20,}|\bxox[abprs]-[A-Za-z0-9-]{10,}|\bsk-[A-Za-z0-9_-]{16,}|\b[rs]k_(?:live|test)_[A-Za-z0-9]{10,}|\bAIza[0-9A-Za-z_-]{30,}|\bhf_[A-Za-z0-9]{30,}|\bdo[por]_v1_[a-f0-9]{40,}|\bhv[sbr]\.[A-Za-z0-9_-]{20,}|\bnpm_[A-Za-z0-9]{30,}|\bpypi-[A-Za-z0-9_-]{50,}|\bgl(?:oas|dt|rt|rtr|cbt|ptt|ft|imt|agent|soat|ffct)-[A-Za-z0-9_-]{16,}|\bwhsec_[A-Za-z0-9+/=_-]{16,}|\bGOCSPX-[A-Za-z0-9_-]{20,}|\bdapi[a-f0-9]{32}(?:-\d)?\b|\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|\bxapp-\d-[A-Za-z0-9-]{10,}|\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b|\bATATT[A-Za-z0-9_=-]{20,}|\bya29\.[A-Za-z0-9_-]{20,}`,
		),
		replace: whole,
	},
	// Vault's older tokens, s. and b. with 20 or more letters and digits of mixed case.
	{ pattern: goRegExp(raw`\b[sb]\.[A-Za-z0-9]{20,}\b`), replace: wholeIf(mixed) },
	// Authorization, cookie and API key headers (Azure's Ocp-Apim-Subscription-Key, x-functions-key): everything after
	// the colon (every cookie, not only the first).
	{ pattern: goRegExp(raw`(\b(?:authorization|cookie|set-cookie|ocp-apim-subscription-key|x-functions-key)\s*:\s*)[^\r\n]+`, "i"), replace: keepFirst },
	// Bearer and Basic credentials elsewhere.
	{ pattern: goRegExp(raw`(\b(?:bearer|basic)\s+)[A-Za-z0-9._~+/=-]{8,}`, "i"), replace: keepFirst },
	// The user information of a URL: scheme://user:password@host, and scheme://token@host (a git remote with a token
	// that looks like one and no password; a user name alone is kept), keeps the scheme; the user may be empty. The password runs to the last @ of the URL, so one
	// holding / or @ goes whole. A Go MySQL DSN, user:password@tcp(…), has no scheme.
	{ pattern: goRegExp(raw`(\b[a-z][a-z0-9+.-]{0,30}:\/\/)(?:[^\s:@/"'<>]{0,256}:[^\s"'<>]{0,512}|([^\s:@/"'<>]{1,256}))@`, "i"), replace: userinfo },
	{ pattern: goRegExp(raw`(\b[\w.-]{1,64}:)([^\s@"'/:]{1,256})(@(?:tcp|udp|unix)\()`), replace: keepAround },
	// A Discord webhook's token: discord.com/api/webhooks/<id>/<token>.
	{ pattern: goRegExp(raw`(\bdiscord(?:app)?\.com\/api\/webhooks\/\d{1,32}\/)([\w-]{8,256})`, "i"), replace: keepFirst },
	// The signature and the credentials of a signed URL (Azure SAS, AWS and Google presigned URLs), and an API key=.
	{
		pattern: goRegExp(raw`([?&](?:sig|signature|x-amz-signature|x-amz-security-token|x-amz-credential|x-goog-signature|x-goog-credential|key)=)([^&\s"'#<>]+)`, "i"),
		replace: keepFirst,
	},
	// curl -u user:password, -uuser:password, --user user:password, and the proxy's -U and --proxy-user, quoted in parts
	// or not (a user name alone is kept);
	// HTTPie's -a and --auth user:password.
	{ pattern: goRegExp(raw`((?:^|\s)(?:-[uU]|--(?:proxy-)?user)(?:\s+|=)?)((?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s"']){1,512})`), replace: keepFirstIf(":") },
	{ pattern: goRegExp(raw`(\bhttps?${ARGS}(?:-a|--auth)(?:\s+|=)?)((?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s"']){1,512})`), replace: keepFirstIf(":") },
	// curl's cookies: -b and --cookie name=value (a file name is kept).
	{ pattern: goRegExp(raw`(\bcurl${ARGS}(?:-b|--cookie)(?:\s+|=))(${QUOTED_OR_WORD})`), replace: keepFirstIf("=") },
	// Samba's -U user%password.
	{ pattern: goRegExp(raw`((?:^|\s)-U\s*["']?[^\s%"']{1,128}%)([^\s"']+)`), replace: keepFirst },
	// The MySQL and MariaDB tools', 7-Zip's and RAR's -p<password>, written right after -p (-p alone asks for it).
	{
		pattern: goRegExp(raw`(\b(?:mysql|mysqldump|mysqladmin|mysqlimport|mysqlshow|mysqlcheck|mariadb|mariadb-dump|7z|7za|7zr|rar|unrar)${ARGS}-p)("[^"\r\n]*"|'[^'\r\n]*'|[^\s"']\S*)`),
		replace: keepFirst,
	},
	// A password after its flag (FLAG_PASSWORDS), twice: a second flag of the same command (keytool -storepass x
	// -keypass y, ssh-keygen -P old -N new) is taken the second time.
	{ pattern: FLAG_PASSWORDS, replace: keepFirst },
	{ pattern: FLAG_PASSWORDS, replace: keepFirst },
	// lftp -u user,password.
	{ pattern: goRegExp(raw`(\blftp${ARGS}-u\s+[^\s,"']{1,128},)("[^"\r\n]*"|'[^'\r\n]*'|[^\s"']+)`), replace: keepFirst },
	// FreeRDP's /p:password (xfreerdp, xfreerdp3, wlfreerdp, sdl-freerdp), and user/password (@database or not) of
	// sqlplus, rman, expdp, impdp and sqlldr (userid=).
	{ pattern: goRegExp(raw`(\b(?:xfreerdp|wlfreerdp|sdl-freerdp)3?${ARGS}/p:)("[^"\r\n]*"|'[^'\r\n]*'|[^\s"']+)`), replace: keepFirst },
	{ pattern: goRegExp(raw`(\b(?:sqlplus|rman|expdp|impdp|sqlldr|exp|imp)\s+(?:(?:-\S{1,32}|target|auxiliary|catalog)\s+){0,4}(?:userid=)?["']?[^\s/"'@=]{1,128}/)("[^"\r\n]*"|[^\s@"'«]+)`), replace: keepFirst },
	// htpasswd -b: the password is the last word of the command.
	{ pattern: goRegExp(raw`(\bhtpasswd\s+-[A-Za-z]{0,8}b[^\r\n|;&]{0,256}?\s)(${FLAG_VALUE})(\s*(?:$|[|;&\r\n]))`), replace: keepAround },
	// openssl's -pass, -passin and -passout pass:password.
	{ pattern: goRegExp(raw`(\s-pass(?:in|out)?\s+pass:)([^\s"']+)`), replace: keepFirst },
	// sshpass -p password, or -ppassword.
	{ pattern: goRegExp(raw`(\bsshpass\s+(?:-[^p\s]\S{0,32}\s+){0,16}-p\s*)(${QUOTED_OR_WORD})`), replace: keepFirst },
	// echo password | sudo -S (-kS, --stdin), | sudo chpasswd, | passwd, | docker login --password-stdin and the other
	// readers of READS_PASSWORD, with up to three pipes between (| tee x |); also echo -n, printf 'password\n',
	// printf '%s\n' password and yes password.
	// A password typed twice to passwd and the like: (echo password; echo password) | passwd.
	{ pattern: goRegExp(raw`(\(\s*echo\s+(?:-[neE]{1,3}\s+){0,3})("[^"\r\n]*"|'[^'\r\n]*'|[^\s"'|;&)]+)(\s*;\s*echo\s+(?:-[neE]{1,3}\s+){0,3})("[^"\r\n]*"|'[^'\r\n]*'|[^\s"'|;&)]+)(\s*\)\s*\|\s*${READS_PASSWORD})`), replace: keepTwo },
	{ pattern: goRegExp(raw`(\b(?:echo\s+(?:-[neE]{1,3}\s+){0,3}|printf\s+(?:(?:'[^'\r\n]{0,64}'|"[^"\r\n]{0,64}")\s+)?|yes\s+))("[^"\r\n]*"|'[^'\r\n]*'|[^\s"'|;&)]+)((?:\s*\|[^\r\n|;&]{0,256}){0,3}?\s*\|\s*${READS_PASSWORD})`), replace: keepAround },
	// sudo -S fed by a process substitution: sudo -S id < <(echo password).
	{ pattern: goRegExp(raw`(\bsudo\s[^\r\n|;&<]{0,512}<\s*<\(\s*(?:echo|printf)\s+(?:-\S{1,8}\s+){0,3})("[^"\r\n]*"|'[^'\r\n]*'|[^\s"'|;&)]+)`), replace: keepFirstUnless(withoutSudoStdinFlag) },
	// --password password, --http-password, --token, --api-key, --secret and the like, separated by a space (with = the
	// next pattern has it).
	{ pattern: goRegExp(raw`(--(?:[a-z0-9]+-){0,3}(?:pass(?:word|wd|phrase)?|pw|token|api-?key|secret|secret-access-key|access-key|account-key|private-key)\s+)(${FLAG_VALUE})`), replace: keepFirst },
	// A here-string fed to sudo, --password-stdin, chpasswd, vncpasswd or cryptsetup: sudo -S <<< password. (A
	// here-document fed to sudo -S is redactHereDocs'.)
	{ pattern: goRegExp(raw`((?:\bsudo\s|--password-stdin\b|--with-token\b|\b(?:chpasswd|vncpasswd|cryptsetup)\b)[^\r\n|;&]{0,256}?<<<[ \t]*)(${QUOTED_OR_WORD})`), replace: keepFirst },
	// XML: <password>…</password>, key="Password" value="…" (.NET configuration), name="…password" value="…" and
	// <property name="password">…</property> (Spring and other Java configuration).
	{ pattern: goRegExp(raw`(<(?:password|passwd|pwd|secret|token|api[_-]?key|client[_-]?secret)>)([^<\r\n]{1,512})(</)`, "i"), replace: keepAround },
	{
		pattern: goRegExp(
			raw`(\b(?:key|name)\s*=\s*["'][A-Za-z0-9_.:-]{0,64}(?:password|passwd|pwd|secret|token|api[_-]?key|connectionstring)[A-Za-z0-9_.:-]{0,64}["']\s+value\s*=\s*)("[^"\r\n]*"|'[^'\r\n]*')`,
			"i",
		),
		replace: keepFirst,
	},
	// .netrc: machine host login user password password.
	{ pattern: goRegExp(raw`(<(?:property|entry|add|param|parameter|setting|item)\s+(?:name|key)\s*=\s*["'][A-Za-z0-9_.:-]{0,64}(?:password|passwd|pwd|secret|token|api[_-]?key)[A-Za-z0-9_.:-]{0,64}["']\s*>)([^<\r\n]{1,512})(</)`, "i"), replace: keepAround },
	// MySQL's first start: A temporary password is generated for root@localhost: password.
	{ pattern: goRegExp(raw`(\btemporary password is generated for [^\s:]{1,256}:[ \t]*)(\S+)`, "i"), replace: keepFirst },
	{ pattern: goRegExp(raw`(\bmachine\s+[^\s"']{1,256}\s+(?:login\s+[^\s"']{1,256}\s+)?password\s+)(${QUOTED_OR_WORD})`), replace: keepFirst },
	// Redis: requirepass and masterauth (a configuration file, CONFIG SET), and AUTH [user] password (either case) at
	// redis-cli, at its prompt (127.0.0.1:6379>, >) or as a line of its own; not AUTH failed or SMTP's AUTH LOGIN.
	{ pattern: goRegExp(raw`(\b(?:requirepass|masterauth)\s+)(${QUOTED_OR_WORD})`, "i"), replace: keepFirst },
	{ pattern: goRegExp(raw`((?:\bredis-cli${ARGS}|[\w.:-]{0,64}:\d{1,5}(?:\[\d{1,2}\])?>[ \t]*|(?:^|[\r\n])>?[ \t]*)auth\s+(?:[^\s"'«]{1,64}\s+)?)(«redacted»|${PASSWORD_VALUE})`, "i"), replace: keepFirstUnless(notAuthPassword) },
	// SQL: IDENTIFIED BY password (quoted or not), SET PASSWORD [FOR user] = 'password' or = PASSWORD('password');
	// and WITH PASSWORD, ALTER ROLE name PASSWORD and ALTER USER name PASSWORD with a quoted password only (WITH
	// password_hash AS (…) is a query).
	{ pattern: goRegExp(raw`(\b(?:identified(?:\s+with\s+\S{1,64})?\s+by|set\s+password(?:\s+for\s+\S{1,128})?\s*=\s*(?:(?:old_)?password\s*\(\s*)?)[ \t]*)(«redacted»|"[^"\r\n]*"|'[^'\r\n]*'|[^\s"';,):=«][^\s"';,)]*)`, "i"), replace: keepFirstUnless(englishWord) },
	{ pattern: goRegExp(raw`(\b(?:with|role\s+\S{1,64}|user\s+\S{1,64})(?:\s+(?:login|encrypted|unencrypted))?\s+password\b[ \t]*)("[^"\r\n]*"|'[^'\r\n]*')`, "i"), replace: keepFirst },
	// A camelCase name that ends in a key that is a credential: "encryptionKey": "…", apiKey: …, accessKey, privateKey,
	// clientKey, signingKey… (case-sensitive; partitionKey, primaryKey, routingKey and cacheKey are not credentials).
	{ pattern: goRegExp(raw`((?:^|[^A-Za-z0-9_.-])[A-Za-z0-9_.-]{0,64}(?:[aA]pi|[sS]ecret|[aA]ccess|[pP]rivate|[cC]lient|[sS]igning|[eE]ncryption|[dD]ecryption|[mM]aster|[aA]uth|[aA]ccount|[sS]ubscription|[sS]torage|[sS]ession|[wW]ebhook|[cC]onsumer|[aA]pp|[sS]hared|[hH]mac|[aA]dmin|[dD]eploy|[lL]icense|[sS]ervice|[jJ]wt|[cC]rypto)Key\\?["']?${GAP}(?:=>|[:?+]?=|:)${GAP})(${SECRET_VALUE})`), replace: keepFirstUnless(notASecret) },
	// A name that says it is a secret, then a comma and a quoted value: define('DB_PASSWORD', 'x'); and
	// aws configure set aws_secret_access_key x.
	{ pattern: goRegExp(raw`((?:^|[^A-Za-z0-9_.-])[A-Za-z0-9_.-]{0,64}(?:secret|token|passw|pwd|_key\b|api[_-]?key)[A-Za-z0-9_.-]{0,64}["']?[ \t]*,[ \t]*)("[^"\r\n]*"|'[^'\r\n]*')`, "i"), replace: keepFirst },
	{ pattern: goRegExp(raw`(\baws\s+configure\s+set\s+\S{0,64}(?:secret_access_key|session_token)\s+)(${QUOTED_OR_WORD})`), replace: keepFirst },
	// LDAP: bindpw and rootpw (ldap.conf, slapd.conf).
	{ pattern: goRegExp(raw`(\b(?:bindpw|rootpw)[ \t]+)(${QUOTED_OR_WORD})`, "i"), replace: keepFirst },
	// The interactive aws configure: AWS Secret Access Key [None]: secret.
	{ pattern: goRegExp(raw`(\bAWS Secret Access Key \[[^\]\r\n]{0,64}\]:[ \t]*)(\S+)`), replace: keepFirst },
	// A .pgpass line: host:port:database:user:password.
	{ pattern: goRegExp(raw`((?:^|[\r\n])[^\s:#]{1,256}:(?:\d{1,5}|\*):[^\s:]{1,256}:[^\s:]{1,256}:)([^\s:«]\S*)`), replace: keepFirst },
	// openssl passwd [-6] [-salt salt] password.
	{ pattern: goRegExp(raw`(\bopenssl\s+passwd(?:\s+(?:-salt\s+\S{1,64}|-\S{1,32})){0,6}\s+)(${PASSWORD_VALUE})`), replace: keepFirst },
	// Windows: net user name password /add.
	{ pattern: goRegExp(raw`(\bnet\s+user\s+[^\s/"']{1,128}\s+)("[^"\r\n]*"|'[^'\r\n]*'|[^\s/*"'«]\S*)`, "i"), replace: keepFirst },
	// git's echo of an askpass answer: Password for 'https://...': password.
	{ pattern: goRegExp(raw`(\bpassword for '[^'\r\n]{0,256}':[ \t]*)(\S+)`, "i"), replace: keepFirst },
	// NAME=value and NAME: value where the name says it is a secret, quoted or not (also --password=x, "token": "x",
	// DB_PASS=x, SIGNING_KEY=x, NAME := x, NAME ?= x, NAME += x, 'name' => x, a YAML block (name: | or >-) and a line
	// continued with \; $'…' and $"…" values, values with commas, name=\"value\" in a log of JSON, and password%3Dvalue
	// in a URL-encoded body). nsswitch.conf's passwd: files is not a password.
	{
		pattern: goRegExp(
			raw`((?:^|[^A-Za-z0-9_.-])[A-Za-z0-9_.-]{0,64}(?:secret|token|passw|passphrase|pass\b|pwd|pw\b|_key\b|api[_-]?key|private|credential|auth|cookie|session|psk\b|key-data\b|(?:[_.-]|\b)pin\b)[A-Za-z0-9_.-]{0,64}\\?["']?\]?${GAP}(?:=>|[:?+]?=|:|%3d)${GAP}(?:[|>][-+]?\d?[ \t]*\r?\n\s*|\\\r?\n\s*)?)(${SECRET_VALUE})`,
			"i",
		),
		replace: keepFirstUnless(notASecret),
	},
	// Base32 runs of 16 or more upper-case letters and digits 2 to 7, such as TOTP seeds.
	{ pattern: goRegExp(raw`\b[A-Z2-7]{16,}\b`), replace: wholeIf(base32Like) },
	// Base64-like runs of 40 or more characters with upper case, lower case and digits (hex alone is kept: commit IDs
	// and checksums help an explanation and are not secrets).
	{ pattern: goRegExp(raw`[A-Za-z0-9+/_-]{40,}={0,2}`), replace: wholeIf(text => mixed(text) && !pathLike(text)) },
];

/** How many capturing groups a pattern has. */
function groupCount(pattern: RegExp): number {
	return (new RegExp(`${pattern.source}|`, pattern.flags.replace("g", "")).exec("")?.length ?? 1) - 1;
}

const COMPILED = REDACTIONS.map(redaction => ({ ...redaction, groups: groupCount(redaction.pattern) }));

/** Replaces what looks like a secret in `text` with «redacted»; `count` is how many were replaced. */
export function redact(text: string): { text: string; count: number } {
	let count = 0;
	for (const { pattern, replace, groups: size } of COMPILED) {
		text = text.replace(pattern, (...args: unknown[]) => {
			const groups = args.slice(0, size + 1).map(group => (typeof group === "string" ? group : ""));
			const replaced = replace(groups);
			if (replaced !== groups[0]) count++;
			return replaced;
		});
	}
	const hereDocs = redactHereDocs(text);
	const printed = redactPrintedSecrets(hereDocs.text);
	return { text: printed.text, count: count + hereDocs.count + printed.count };
}

/**
 * Commands that print a secret on a line of its own (in lower case): aws configure get …secret…, vault kv get -field=…,
 * cat /run/secrets/…, npm config get …_authToken. printenv and echo of a variable named as a secret, and kubectl …
 * jsonpath … | base64 -d, are checked in code (printsSecret).
 */
const PRINTS_SECRET = [
	/\baws[ \t]+configure[ \t]+get[ \t]+[^ \t]*secret/u,
	/\bvault[ \t]+kv[ \t]+get[ \t][^\r\n]{0,512}-field[= ]/u,
	/\bcat[ \t]+\/run\/secrets\/[^ \t]+[ \t]*$/u,
	/\bnpm[ \t]+config[ \t]+get[ \t]+[^ \t]*_(?:authtoken|auth|password)/u,
];

/** The line runs a command that prints a secret on a line of its own (PRINTS_SECRET, or kubectl's jsonpath decoded). */
function printsSecret(line: string): boolean {
	const lower = line.replace(/[A-Z]/gu, letter => letter.toLowerCase());
	if (PRINTS_SECRET.some(pattern => pattern.test(lower))) return true;
	for (const pattern of [/\bprintenv[ \t]+([a-z_][a-z0-9_]*)[ \t]*$/u, /\becho[ \t]+(?:-n[ \t]+)?"?\$\{?(\w+)\}?"?[ \t]*$/u]) {
		const name = pattern.exec(lower);
		if (name !== null && /pass|pwd|token|secret|key|auth|credential/u.test(name[1])) return true;
	}
	return lower.includes("kubectl") && lower.includes("jsonpath") && /\|[ \t]*base64[ \t]+(?:-d|--decode)\b/u.test(lower) && /password|token|secret|key/u.test(lower);
}

/** The first word of a line, and what is before it. */
const FIRST_WORD = /^([ \t]*)([^ \t\r]+)/u;

/**
 * Replaces the first word of the line after a command that prints a secret (printsSecret): the secret, printed. A
 * prompt glued to it (a value printed without a line break: Hunter2bob@h:~$) goes with it. Line by line, as the relay
 * does (redactPrintedSecrets in internal/assist/redact.go).
 */
function redactPrintedSecrets(text: string): { text: string; count: number } {
	const lines = text.split("\n");
	let count = 0;
	for (let i = 0; i + 1 < lines.length; i++) {
		const word = FIRST_WORD.exec(lines[i + 1]);
		if (word === null || word[2].includes(REDACTED) || !printsSecret(withoutCR(lines[i]))) continue;
		lines[i + 1] = word[1] + REDACTED + lines[i + 1].slice(word[0].length);
		count++;
	}
	return count === 0 ? { text, count } : { text: lines.join("\n"), count };
}

/** A here-document's start (<<EOF, <<-'EOF'), not a here-string (<<<), with its delimiter. */
const HERE_DOC = /(?:^|[^<])<<-?[ \t]*["']?(\w+)/u;
/** The flag that has sudo read the password from its input: -S, bundled (-kS, -Sk), or --stdin. */
const SUDO_STDIN_FLAG = /^(?:-[A-Za-z]{0,8}S[A-Za-z]{0,8}|--stdin)$/u;

/** A line without its \r. */
const withoutCR = (line: string) => (line.endsWith("\r") ? line.slice(0, -1) : line);

/**
 * Replaces the first line of a here-document fed to sudo -S (sudo -S x <<EOF, sudo -S<<EOF, cat <<EOF |sudo -S x,
 * (sudo -S x) <<EOF): the password. Blank lines before it are stepped over, up to eight, but not the delimiter. Line
 * by line, in code rather than one pattern, which these backtracking regular expressions could not run in linear time;
 * the relay does the same (redactHereDocs in internal/assist/redact.go).
 */
function redactHereDocs(text: string): { text: string; count: number } {
	const lines = text.split("\n");
	let count = 0;
	for (let i = 0; i + 1 < lines.length; i++) {
		const delimiter = sudoReadsHereDoc(lines[i]);
		if (delimiter === null) continue;
		let j = i + 1;
		while (j < lines.length && j <= i + 8 && withoutCR(lines[j]) === "") j++;
		if (j >= lines.length) continue;
		const next = withoutCR(lines[j]);
		if (next === "" || next === REDACTED || next.replace(/^\t+/u, "") === delimiter) continue;
		lines[j] = REDACTED + lines[j].slice(next.length);
		count++;
	}
	return count === 0 ? { text, count } : { text: lines.join("\n"), count };
}

/** The here-document's delimiter when the line starts one and runs sudo with -S after it; null otherwise. */
function sudoReadsHereDoc(line: string): string | null {
	const start = HERE_DOC.exec(line);
	if (start === null) return null;
	let sudo = false;
	for (const word of line.split(/[ \t|;&()<>]+/u)) {
		if (sudo && SUDO_STDIN_FLAG.test(word)) return start[1];
		sudo ||= word === "sudo" || word.endsWith("/sudo");
	}
	return null;
}
