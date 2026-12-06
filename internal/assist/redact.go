package assist

import (
	"regexp"
	"strings"
	"unicode"
)

// Redacted is what a secret is replaced with, on the page and here.
const Redacted = "«redacted»"

// redaction is one pattern: what matches is replaced by keep(match) + Redacted + tail(match).
type redaction struct {
	pattern matcher
	// replace returns the replacement of one match, or the match itself to leave it.
	replace func(match []string) string
}

// matcher finds the matches of a pattern: a *regexp.Regexp, or one behind a guard.
type matcher interface {
	FindAllStringSubmatchIndex(text string, n int) [][]int
	String() string
}

// guarded is a pattern that cannot match without a word: a text without it, in any case of its ASCII letters, is not
// searched. It only saves time on the relay (a request of AI_MAX_INPUT_BYTES, up to 64 KiB, goes through every
// pattern); what matches is the same, so the page does without.
type guarded struct {
	*regexp.Regexp
	word string
}

func guard(word string, pattern *regexp.Regexp) matcher { return guarded{pattern, word} }

func (g guarded) FindAllStringSubmatchIndex(text string, n int) [][]int {
	if !containsFold(text, g.word) {
		return nil
	}
	return g.Regexp.FindAllStringSubmatchIndex(text, n)
}

// containsFold: text holds word (lower-case), in any case of its ASCII letters.
func containsFold(text, word string) bool {
	for i := 0; i+len(word) <= len(text); i++ {
		j := 0
		for j < len(word) && asciiLowerByte(text[i+j]) == word[j] {
			j++
		}
		if j == len(word) {
			return true
		}
	}
	return false
}

func asciiLowerByte(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + 'a' - 'A'
	}
	return b
}

// whole replaces the whole match.
func whole([]string) string { return Redacted }

// keepFirst keeps the first group (a name, a scheme) and replaces the rest.
func keepFirst(match []string) string { return match[1] + Redacted }

// keepFirstIf keeps the first group, and replaces the second only when it holds sep (user:password, name=value).
func keepFirstIf(sep string) func([]string) string {
	return func(match []string) string {
		if !strings.Contains(match[2], sep) {
			return match[0]
		}
		return match[1] + Redacted
	}
}

// keepFirstUnless is keepFirst, unless kept says the second group is not a secret after all.
func keepFirstUnless(kept func(match []string) bool) func([]string) string {
	return func(match []string) string {
		if kept(match) {
			return match[0]
		}
		return match[1] + Redacted
	}
}

// notAuthPassword: AUTH followed by a word that is not a password (AUTH failed, SMTP's AUTH LOGIN and PLAIN).
func notAuthPassword(match []string) bool {
	return nonPasswords[asciiLower(match[2])]
}

// withoutSudoStdinFlag: sudo, in the first group, is not told to read the password from its input (no -S, -kS or
// --stdin before the redirection). A check in code rather than in the pattern, which the page could not run in linear
// time.
func withoutSudoStdinFlag(match []string) bool {
	for _, word := range blanks.Split(match[1], -1) {
		if sudoStdinFlag.MatchString(word) {
			return false
		}
	}
	return true
}

var blanks = regexp.MustCompile(`[\t\n\v\f\r ]+`)

// englishWord: identified by followed by an English word (identified by the system), not a password.
func englishWord(match []string) bool {
	return englishWords[asciiLower(match[2])]
}

var englishWords = map[string]bool{"the": true, "a": true, "an": true, "its": true, "their": true, "his": true, "her": true, "our": true, "your": true, "my": true, "this": true, "that": true, "these": true, "those": true, "default": true, "name": true, "id": true, "system": true, "user": true}

// asciiLower lowers ASCII letters only, as the page does.
func asciiLower(word string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, word)
}

var nonPasswords = map[string]bool{"failed": true, "failure": true, "login": true, "plain": true, "cram-md5": true, "xoauth2": true, "ok": true, "required": true, "error": true, "successful": true, "succeeded": true}

// notASecret: a secret's name with a value that is none: nsswitch's passwd: files, a placeholder (${NAME}, <none>),
// true, false and the like, a number after a name that goes on past its secret word (password_min_length: 8,
// token_ttl: 3600; not MYSQL_ROOT_PASSWORD=12345678 or pin: 1234), and the name of a Kubernetes secret
// (existingSecret: db) or a tokenizer.
func notASecret(match []string) bool {
	value := strings.TrimSuffix(strings.TrimPrefix(match[2], `"`), `"`)
	if number.MatchString(match[2]) {
		return !endsInSecretWord(match[1])
	}
	return nsswitchSource(match) || placeholder.MatchString(value) || plainValue.MatchString(match[2]) || notSecretName.MatchString(match[1])
}

// endsInSecretWord: the name at the end of prefix (before its quote, gap and separator) ends in its secret word.
func endsInSecretWord(prefix string) bool {
	isNameChar := func(b byte) bool {
		return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_' || b == '.' || b == '-'
	}
	end := len(prefix)
	for end > 0 && !isNameChar(prefix[end-1]) {
		end--
	}
	start := end
	for start > 0 && isNameChar(prefix[start-1]) {
		start--
	}
	return secretEnd.MatchString(asciiLower(prefix[start:end]))
}

var (
	placeholder   = regexp.MustCompile(`^(?:\$\{[A-Za-z_][A-Za-z0-9_]{0,127}\}|<none>)$`)
	plainValue    = regexp.MustCompile(`^(?:true|false|True|False|TRUE|FALSE|yes|no|on|off|null|~)$`)
	number        = regexp.MustCompile(`^-?\d{1,18}(?:\.\d{1,18})?$`)
	secretEnd     = regexp.MustCompile(`(?:password|passwd|passphrase|pass|pwd|pw|secret|token|key|private|credentials?|auth|cookie|session|psk|pin)$`)
	notSecretName = regexp.MustCompile(`(?:^|[^A-Za-z0-9_.-])(?:[eE]xisting[sS]ecret|[tT]okenizer)["']?[ \t]*[:=][ \t]*$`)
)

// nsswitchSource: nsswitch.conf's passwd: files (or compat, systemd, sss…) names where accounts come from.
func nsswitchSource(match []string) bool {
	return nsswitchName.MatchString(match[1]) && nsswitchValue.MatchString(match[2])
}

var (
	nsswitchName  = regexp.MustCompile(`(?:^|[\r\n])passwd:[ \t]*$`)
	nsswitchValue = regexp.MustCompile(`^(?:files|compat|db|nis|nisplus|ldap|sss|systemd|winbind|altfiles|cache|extrausers)$`)
)

// userinfo replaces a URL's user information, keeping the scheme: user:password always, a user alone (the second
// group) only when it looks like a token.
func userinfo(match []string) string {
	if match[2] != "" && !tokenLike(match[2]) {
		return match[0]
	}
	return match[1] + Redacted + "@"
}

// tokenLike: 20 characters or more, or 8 or more mixing upper-case and lower-case letters and digits; not a user
// name such as git, bob or ec2-user.
func tokenLike(word string) bool {
	if len(word) >= 20 {
		return true
	}
	return len(word) >= 8 && strings.ContainsAny(word, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") && strings.ContainsAny(word, "abcdefghijklmnopqrstuvwxyz") && strings.ContainsAny(word, "0123456789")
}

// keepTwo keeps the first, third and fifth group and replaces the second and the fourth.
func keepTwo(match []string) string { return match[1] + Redacted + match[3] + Redacted + match[5] }

// keepAround keeps the first and the third group and replaces the second.
func keepAround(match []string) string { return match[1] + Redacted + match[3] }

// wholeIf replaces the whole match when ok says it is a secret.
func wholeIf(ok func(string) bool) func([]string) string {
	return func(match []string) string {
		if ok(match[0]) {
			return Redacted
		}
		return match[0]
	}
}

const (
	// quotedOrWord is a value: in double or single quotes, or up to the next white space.
	quotedOrWord = `«redacted»|"[^"\r\n]*"|'[^'\r\n]*'|\S+`
	// flagValue is the value after a flag: quoted, or a word that is not the next flag, a redirection or a pipe.
	flagValue = `"[^"\r\n]*"|'[^'\r\n]*'|[^\s"'<>|;&-]\S*`
	// passwordValue is flagValue that is not already «redacted»: the rule that takes it runs twice, for a second flag
	// of the same command (ssh-keygen -P old -N new).
	passwordValue = `"[^"\r\n]*"|'[^'\r\n]*'|[^\s"'<>|;&«-]\S*`
	// secretValue is the value of a name that says it is a secret: $'…' and $"…" (with \' inside), """…""", quoted
	// with escaped quotes as in a log of JSON (\"…\"), quoted, or a word, commas inside it included; «redacted» alone,
	// so that redacting again changes nothing.
	secretValue = `«redacted»|\$'(?:[^'\\\r\n]|\\[^\r\n]){0,512}'|\$"[^"\r\n]*"|"""[^\r\n]{0,512}?"""|\\"[^"\\\r\n]{0,512}\\"|"[^"\r\n]*"|'[^'\r\n]*'|[^\s"',;&\\]+(?:,[^\s"',;&]+){0,16}`
	// sudoStdin is sudo told to read the password from its input: -S, bundled (-kS, -Sk) or --stdin.
	sudoStdin = `sudo` + args + `(?:-[A-Za-z]{0,8}S[A-Za-z]{0,8}|--stdin)\b`
	// readsPassword is a command that reads a password from its input: sudo -S (also by its path), chpasswd, passwd,
	// smbpasswd -s, kinit, vncpasswd and cryptsetup (with sudo or not), gh secret set, and any --password-stdin
	// (docker, podman, helm, oras, skopeo, crane login…), --with-token (gh auth login) or --stdin.
	readsPassword = `(?:(?:/[\w.-]{1,64}){1,8}/)?(?:` + sudoStdin + `|(?:sudo\s+(?:-\S{1,32}\s+){0,4})?(?:chpasswd|passwd|smbpasswd|kinit|vncpasswd|cryptsetup)\b|gh\s+secret\s+set\b|[^\r\n|;&]{0,256}?(?:--password-stdin|--with-token|--stdin)\b)`
	// args is what may come between a program and one of its flags, on the same command: nothing, or up to 256
	// characters ending in white space.
	args = `(?:\s[^\r\n|;&]{0,256}?)?\s`
	// gap is what may stand between a name and its = or :, and after it: blanks, other spaces and invisible format
	// characters (a zero-width space must not hide a password), never a line break: a value does not span lines, and
	// a name with nothing after it on its line (a YAML parent such as auth:) leaves the next line to its own rules.
	gap = `[\t\v\f\p{Zs}\p{Cf}]*`
)

// insensitive compiles a pattern that matches either case of each ASCII letter and nothing else: Go's (?i) would
// also match ſ for s and the Kelvin sign for k, which the page's patterns cannot, so the two would not agree.
func insensitive(pattern string) *regexp.Regexp {
	return regexp.MustCompile(foldASCII(pattern))
}

// foldASCII writes each ASCII letter of a pattern as both its cases: a as [aA], and in a class a as aA and a-z as
// a-zA-Z. Escapes (\p{Zs} included) and group flags are left as they are.
func foldASCII(pattern string) string {
	var out strings.Builder
	inClass := false
	for i := 0; i < len(pattern); i++ {
		switch c := pattern[i]; {
		case c == '\\':
			i = copyEscape(&out, pattern, i)
		case c == '(' && strings.HasPrefix(pattern[i:], "(?"):
			end := strings.IndexAny(pattern[i:], ":)")
			out.WriteString(pattern[i : i+end+1])
			i += end
		case c == '[' || c == ']':
			inClass = c == '['
			out.WriteByte(c)
		case isASCIILetter(c):
			i = writeBothCases(&out, pattern, i, inClass)
		default:
			out.WriteByte(c)
		}
	}
	return out.String()
}

// copyEscape copies the escape at i (\x, or \p{...}) and returns the index of its last byte.
func copyEscape(out *strings.Builder, pattern string, i int) int {
	end := i + 1
	if pattern[end] == 'p' || pattern[end] == 'P' {
		end += strings.IndexByte(pattern[end:], '}')
	}
	out.WriteString(pattern[i : end+1])
	return end
}

// writeBothCases writes the letter at i in both cases, a range of letters (in a class) as both ranges, and returns
// the index of the last byte it took.
func writeBothCases(out *strings.Builder, pattern string, i int, inClass bool) int {
	c := pattern[i]
	if !inClass {
		out.WriteString("[" + string(lower(c)) + string(upper(c)) + "]")
		return i
	}
	if i+2 < len(pattern) && pattern[i+1] == '-' && isASCIILetter(pattern[i+2]) {
		to := pattern[i+2]
		out.WriteString(string(lower(c)) + "-" + string(lower(to)) + string(upper(c)) + "-" + string(upper(to)))
		return i + 2
	}
	out.WriteString(string(lower(c)) + string(upper(c)))
	return i
}

func isASCIILetter(c byte) bool { return lower(c) >= 'a' && lower(c) <= 'z' }
func lower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}
func upper(c byte) byte {
	if c >= 'a' && c <= 'z' {
		return c - ('a' - 'A')
	}
	return c
}

// flagPasswords is a password after its flag: redis-cli -a, the MongoDB tools' -p, the LDAP tools' -w, docker login
// -p (and podman's, nerdctl's; also written -pPASSWORD), zip and unzip -P, sqlcmd and bcp -P, az login -p, openssl
// -k, keytool's and jarsigner's -storepass and -keypass, ssh-keygen -N and -P, ipmitool, isql and tsql -P, cqlsh -p,
// influx -password, rdesktop -p, x11vnc -passwd, gh secret set -b, the SNMP tools' -A, -X and -c, mysqladmin and
// nmcli password, wpa_passphrase, rabbitmqctl add_user and change_password, useradd and usermod -p, twine -p,
// doctl auth init -t, vault login, kubectl create secret --from-literal=key=, npm, yarn and pnpm config set of an
// auth, token or password setting, and poetry config http-basic and pypi-token.
var flagPasswords = regexp.MustCompile(`(\b(?:redis-cli` + args + `-a\s+|(?:mongosh|mongo|mongodump|mongorestore|mongoexport|mongoimport|mongostat|mongotop)` + args + `-p\s+|ldap(?:search|add|modify|delete|modrdn|passwd|whoami|compare|exop)` + args + `-w\s+|(?:docker|podman|nerdctl|buildah)\s+login` + args + `-p\s*|(?:un)?zip` + args + `-P\s+|(?:sqlcmd|bcp)` + args + `-P\s+|az\s+login` + args + `-p\s+|openssl` + args + `-k\s+|keytool` + args + `-(?:src|dest)?(?:store|key)pass\s+|ssh-keygen` + args + `-[NP]\s+|ipmitool` + args + `-P\s*|(?:isql|tsql)` + args + `-P\s+|cqlsh` + args + `-p\s+|influx` + args + `-password\s+|rdesktop` + args + `-p\s+|x11vnc` + args + `-passwd\s+|jarsigner` + args + `-(?:store|key)pass\s+|gh\s+secret\s+set` + args + `(?:-b\s*|--body(?:\s+|=))|snmp\w{0,16}` + args + `-[AXc]\s+|mysqladmin` + args + `password\s+|nmcli` + args + `password\s+|wpa_passphrase\s+\S{1,128}\s+|rabbitmqctl\s+(?:add_user|change_password)\s+\S{1,128}\s+|(?:useradd|usermod)` + args + `-p\s+|twine` + args + `-p\s+|doctl\s+auth\s+init` + args + `-t\s+|vault\s+login\s+|kubectl\s+create\s+secret` + args + `--from-literal[=\s][^\s=]{1,128}=|(?:npm|yarn|pnpm)\s+config\s+set\s+[^\s=]{0,256}(?:[aA]uth|[tT]oken|[pP]assword)[^\s=]{0,64}\s+|rclone\s+config\s+(?:create|update)\s[^\r\n|;&]{0,256}?\s(?:secret_access_key|access_key_id|pass|password|token|client_secret|account_key|key)\s+|poetry\s+config\s+(?:http-basic\.\S{1,64}\s+\S{1,128}|pypi-token\.\S{1,64})\s+))(` + passwordValue + `)`)

// redactions are the backstop to the page's own redaction (web/src/suggest/redact.ts), the same patterns in the
// same order, tested against the same corpus (testdata/assist/redaction.json). The page redacts first; whatever it
// missed (an old page, a page that was changed) is redacted here before anything leaves the relay. Every quantifier
// that can run over the whole text is bounded or matches at once, so that the page (whose regular expressions
// backtrack, unlike these) stays fast on any text.
var redactions = []redaction{
	// PEM blocks, whole; one without its end, to the end of the text.
	{regexp.MustCompile(`-----BEGIN [A-Z0-9 ]{1,64}-----(?s:.)*?(?:-----END [A-Z0-9 ]{1,64}-----|$)`), whole},
	// JSON Web Tokens.
	{regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{5,512}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}`), whole},
	// Well-known key prefixes: AWS, GitHub, GitLab (glpat-, glrt-, gldt-, glcbt- and the others), Slack, Anthropic,
	// OpenAI and others (sk-), Stripe and its webhook secrets, Google (keys, OAuth client secrets, access tokens),
	// Hugging Face, DigitalOcean, Vault, npm, PyPI, Databricks, SendGrid, Shopify, Atlassian.
	{regexp.MustCompile(`\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\bgh[pousr]_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}|\bglpat-[A-Za-z0-9_-]{20,}|\bxox[abprs]-[A-Za-z0-9-]{10,}|\bsk-[A-Za-z0-9_-]{16,}|\b[rs]k_(?:live|test)_[A-Za-z0-9]{10,}|\bAIza[0-9A-Za-z_-]{30,}|\bhf_[A-Za-z0-9]{30,}|\bdo[por]_v1_[a-f0-9]{40,}|\bhv[sbr]\.[A-Za-z0-9_-]{20,}|\bnpm_[A-Za-z0-9]{30,}|\bpypi-[A-Za-z0-9_-]{50,}|\bgl(?:oas|dt|rt|rtr|cbt|ptt|ft|imt|agent|soat|ffct)-[A-Za-z0-9_-]{16,}|\bwhsec_[A-Za-z0-9+/=_-]{16,}|\bGOCSPX-[A-Za-z0-9_-]{20,}|\bdapi[a-f0-9]{32}(?:-\d)?\b|\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|\bxapp-\d-[A-Za-z0-9-]{10,}|\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b|\bATATT[A-Za-z0-9_=-]{20,}|\bya29\.[A-Za-z0-9_-]{20,}`), whole},
	// Vault's older tokens, s. and b. with 20 or more letters and digits of mixed case.
	{regexp.MustCompile(`\b[sb]\.[A-Za-z0-9]{20,}\b`), wholeIf(mixed)},
	// Authorization, cookie and API key headers (Azure's Ocp-Apim-Subscription-Key, x-functions-key): everything after
	// the colon (every cookie, not only the first).
	{insensitive(`(\b(?:authorization|cookie|set-cookie|ocp-apim-subscription-key|x-functions-key)\s*:\s*)[^\r\n]+`), keepFirst},
	// Bearer and Basic credentials elsewhere.
	{insensitive(`(\b(?:bearer|basic)\s+)[A-Za-z0-9._~+/=-]{8,}`), keepFirst},
	// The user information of a URL: scheme://user:password@host, and scheme://token@host (a git remote with a token
	// that looks like one and no password; a user name alone is kept), keeps the scheme; the user may be empty. The password runs to the last @ of the URL, so one
	// holding / or @ goes whole. A Go MySQL DSN, user:password@tcp(…), has no scheme.
	{insensitive(`(\b[a-z][a-z0-9+.-]{0,30}://)(?:[^\s:@/"'<>]{0,256}:[^\s"'<>]{0,512}|([^\s:@/"'<>]{1,256}))@`), userinfo},
	{guard("@", regexp.MustCompile(`(\b[\w.-]{1,64}:)([^\s@"'/:]{1,256})(@(?:tcp|udp|unix)\()`)), keepAround},
	// A Discord webhook's token: discord.com/api/webhooks/<id>/<token>.
	{insensitive(`(\bdiscord(?:app)?\.com/api/webhooks/\d{1,32}/)([\w-]{8,256})`), keepFirst},
	// The signature and the credentials of a signed URL (Azure SAS, AWS and Google presigned URLs), and an API key=.
	{insensitive(`([?&](?:sig|signature|x-amz-signature|x-amz-security-token|x-amz-credential|x-goog-signature|x-goog-credential|key)=)([^&\s"'#<>]+)`), keepFirst},
	// curl -u user:password, -uuser:password, --user user:password, and the proxy's -U and --proxy-user, quoted in parts
	// or not (a user name alone is kept);
	// HTTPie's -a and --auth user:password.
	{regexp.MustCompile(`((?:^|\s)(?:-[uU]|--(?:proxy-)?user)(?:\s+|=)?)((?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s"']){1,512})`), keepFirstIf(":")},
	{regexp.MustCompile(`(\bhttps?` + args + `(?:-a|--auth)(?:\s+|=)?)((?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s"']){1,512})`), keepFirstIf(":")},
	// curl's cookies: -b and --cookie name=value (a file name is kept).
	{regexp.MustCompile(`(\bcurl` + args + `(?:-b|--cookie)(?:\s+|=))(` + quotedOrWord + `)`), keepFirstIf("=")},
	// Samba's -U user%password.
	{regexp.MustCompile(`((?:^|\s)-U\s*["']?[^\s%"']{1,128}%)([^\s"']+)`), keepFirst},
	// The MySQL and MariaDB tools', 7-Zip's and RAR's -p<password>, written right after -p (-p alone asks for it).
	{regexp.MustCompile(`(\b(?:mysql|mysqldump|mysqladmin|mysqlimport|mysqlshow|mysqlcheck|mariadb|mariadb-dump|7z|7za|7zr|rar|unrar)` + args + `-p)("[^"\r\n]*"|'[^'\r\n]*'|[^\s"']\S*)`), keepFirst},
	// A password after its flag (see flagPasswords), twice: a second flag of the same command (keytool -storepass
	// x -keypass y, ssh-keygen -P old -N new) is taken the second time.
	{flagPasswords, keepFirst},
	{flagPasswords, keepFirst},
	// lftp -u user,password.
	{regexp.MustCompile(`(\blftp` + args + `-u\s+[^\s,"']{1,128},)("[^"\r\n]*"|'[^'\r\n]*'|[^\s"']+)`), keepFirst},
	// FreeRDP's /p:password (xfreerdp, xfreerdp3, wlfreerdp, sdl-freerdp), and user/password (@database or not) of
	// sqlplus, rman, expdp, impdp and sqlldr (userid=).
	{regexp.MustCompile(`(\b(?:xfreerdp|wlfreerdp|sdl-freerdp)3?` + args + `/p:)("[^"\r\n]*"|'[^'\r\n]*'|[^\s"']+)`), keepFirst},
	{regexp.MustCompile(`(\b(?:sqlplus|rman|expdp|impdp|sqlldr|exp|imp)\s+(?:(?:-\S{1,32}|target|auxiliary|catalog)\s+){0,4}(?:userid=)?["']?[^\s/"'@=]{1,128}/)("[^"\r\n]*"|[^\s@"'«]+)`), keepFirst},
	// htpasswd -b: the password is the last word of the command.
	{regexp.MustCompile(`(\bhtpasswd\s+-[A-Za-z]{0,8}b[^\r\n|;&]{0,256}?\s)(` + flagValue + `)(\s*(?:$|[|;&\r\n]))`), keepAround},
	// openssl's -pass, -passin and -passout pass:password.
	{regexp.MustCompile(`(\s-pass(?:in|out)?\s+pass:)([^\s"']+)`), keepFirst},
	// sshpass -p password, or -ppassword.
	{regexp.MustCompile(`(\bsshpass\s+(?:-[^p\s]\S{0,32}\s+){0,16}-p\s*)(` + quotedOrWord + `)`), keepFirst},
	// echo password | sudo -S (-kS, --stdin), | sudo chpasswd, | passwd, | docker login --password-stdin and the other
	// readers of readsPassword, with up to three pipes between (| tee x |); also echo -n, printf 'password\n',
	// printf '%s\n' password and yes password.
	// A password typed twice to passwd and the like: (echo password; echo password) | passwd.
	{guard("|", regexp.MustCompile(`(\(\s*echo\s+(?:-[neE]{1,3}\s+){0,3})("[^"\r\n]*"|'[^'\r\n]*'|[^\s"'|;&)]+)(\s*;\s*echo\s+(?:-[neE]{1,3}\s+){0,3})("[^"\r\n]*"|'[^'\r\n]*'|[^\s"'|;&)]+)(\s*\)\s*\|\s*`+readsPassword+`)`)), keepTwo},
	{guard("|", regexp.MustCompile(`(\b(?:echo\s+(?:-[neE]{1,3}\s+){0,3}|printf\s+(?:(?:'[^'\r\n]{0,64}'|"[^"\r\n]{0,64}")\s+)?|yes\s+))("[^"\r\n]*"|'[^'\r\n]*'|[^\s"'|;&)]+)((?:\s*\|[^\r\n|;&]{0,256}){0,3}?\s*\|\s*`+readsPassword+`)`)), keepAround},
	// sudo -S fed by a process substitution: sudo -S id < <(echo password).
	{guard("<(", regexp.MustCompile(`(\bsudo\s[^\r\n|;&<]{0,512}<\s*<\(\s*(?:echo|printf)\s+(?:-\S{1,8}\s+){0,3})("[^"\r\n]*"|'[^'\r\n]*'|[^\s"'|;&)]+)`)), keepFirstUnless(withoutSudoStdinFlag)},
	// --password password, --http-password, --token, --api-key, --secret and the like, separated by a space (with = the
	// next pattern has it).
	{regexp.MustCompile(`(--(?:[a-z0-9]+-){0,3}(?:pass(?:word|wd|phrase)?|pw|token|api-?key|secret|secret-access-key|access-key|account-key|private-key)\s+)(` + flagValue + `)`), keepFirst},
	// A here-string fed to sudo, --password-stdin, chpasswd, vncpasswd or cryptsetup: sudo -S <<< password. (A
	// here-document fed to sudo -S is redactHereDocs'.)
	{guard("<<<", regexp.MustCompile(`((?:\bsudo\s|--password-stdin\b|--with-token\b|\b(?:chpasswd|vncpasswd|cryptsetup)\b)[^\r\n|;&]{0,256}?<<<[ \t]*)(`+quotedOrWord+`)`)), keepFirst},
	// XML: <password>…</password>, key="Password" value="…" (.NET configuration), name="…password" value="…" and
	// <property name="password">…</property> (Spring and other Java configuration).
	{insensitive(`(<(?:password|passwd|pwd|secret|token|api[_-]?key|client[_-]?secret)>)([^<\r\n]{1,512})(</)`), keepAround},
	{insensitive(`(\b(?:key|name)\s*=\s*["'][A-Za-z0-9_.:-]{0,64}(?:password|passwd|pwd|secret|token|api[_-]?key|connectionstring)[A-Za-z0-9_.:-]{0,64}["']\s+value\s*=\s*)("[^"\r\n]*"|'[^'\r\n]*')`), keepFirst},
	{insensitive(`(<(?:property|entry|add|param|parameter|setting|item)\s+(?:name|key)\s*=\s*["'][A-Za-z0-9_.:-]{0,64}(?:password|passwd|pwd|secret|token|api[_-]?key)[A-Za-z0-9_.:-]{0,64}["']\s*>)([^<\r\n]{1,512})(</)`), keepAround},
	// MySQL's first start: A temporary password is generated for root@localhost: password.
	{insensitive(`(\btemporary password is generated for [^\s:]{1,256}:[ \t]*)(\S+)`), keepFirst},
	// .netrc: machine host login user password password.
	{regexp.MustCompile(`(\bmachine\s+[^\s"']{1,256}\s+(?:login\s+[^\s"']{1,256}\s+)?password\s+)(` + quotedOrWord + `)`), keepFirst},
	// Redis: requirepass and masterauth (a configuration file, CONFIG SET), and AUTH [user] password (either case) at
	// redis-cli, at its prompt (127.0.0.1:6379>, >) or as a line of its own; not AUTH failed or SMTP's AUTH LOGIN.
	{insensitive(`(\b(?:requirepass|masterauth)\s+)(` + quotedOrWord + `)`), keepFirst},
	{guard("auth", insensitive(`((?:\bredis-cli`+args+`|[\w.:-]{0,64}:\d{1,5}(?:\[\d{1,2}\])?>[ \t]*|(?:^|[\r\n])>?[ \t]*)auth\s+(?:[^\s"'«]{1,64}\s+)?)(«redacted»|`+passwordValue+`)`)), keepFirstUnless(notAuthPassword)},
	// SQL: IDENTIFIED BY password (quoted or not), SET PASSWORD [FOR user] = 'password' or = PASSWORD('password');
	// and WITH PASSWORD, ALTER ROLE name PASSWORD and ALTER USER name PASSWORD with a quoted password only (WITH
	// password_hash AS (…) is a query).
	{insensitive(`(\b(?:identified(?:\s+with\s+\S{1,64})?\s+by|set\s+password(?:\s+for\s+\S{1,128})?\s*=\s*(?:(?:old_)?password\s*\(\s*)?)[ \t]*)(«redacted»|"[^"\r\n]*"|'[^'\r\n]*'|[^\s"';,):=«][^\s"';,)]*)`), keepFirstUnless(englishWord)},
	{insensitive(`(\b(?:with|role\s+\S{1,64}|user\s+\S{1,64})(?:\s+(?:login|encrypted|unencrypted))?\s+password\b[ \t]*)("[^"\r\n]*"|'[^'\r\n]*')`), keepFirst},
	// A camelCase name that ends in a key that is a credential: "encryptionKey": "…", apiKey: …, accessKey, privateKey,
	// clientKey, signingKey… (case-sensitive; partitionKey, primaryKey, routingKey and cacheKey are not credentials).
	{regexp.MustCompile(`((?:^|[^A-Za-z0-9_.-])[A-Za-z0-9_.-]{0,64}(?:[aA]pi|[sS]ecret|[aA]ccess|[pP]rivate|[cC]lient|[sS]igning|[eE]ncryption|[dD]ecryption|[mM]aster|[aA]uth|[aA]ccount|[sS]ubscription|[sS]torage|[sS]ession|[wW]ebhook|[cC]onsumer|[aA]pp|[sS]hared|[hH]mac|[aA]dmin|[dD]eploy|[lL]icense|[sS]ervice|[jJ]wt|[cC]rypto)Key\\?["']?` + gap + `(?:=>|[:?+]?=|:)` + gap + `)(` + secretValue + `)`), keepFirstUnless(notASecret)},
	// A name that says it is a secret, then a comma and a quoted value: define('DB_PASSWORD', 'x'); and
	// aws configure set aws_secret_access_key x.
	{insensitive(`((?:^|[^A-Za-z0-9_.-])[A-Za-z0-9_.-]{0,64}(?:secret|token|passw|pwd|_key\b|api[_-]?key)[A-Za-z0-9_.-]{0,64}["']?[ \t]*,[ \t]*)("[^"\r\n]*"|'[^'\r\n]*')`), keepFirst},
	{regexp.MustCompile(`(\baws\s+configure\s+set\s+\S{0,64}(?:secret_access_key|session_token)\s+)(` + quotedOrWord + `)`), keepFirst},
	// LDAP: bindpw and rootpw (ldap.conf, slapd.conf).
	{insensitive(`(\b(?:bindpw|rootpw)[ \t]+)(` + quotedOrWord + `)`), keepFirst},
	// The interactive aws configure: AWS Secret Access Key [None]: secret.
	{regexp.MustCompile(`(\bAWS Secret Access Key \[[^\]\r\n]{0,64}\]:[ \t]*)(\S+)`), keepFirst},
	// A .pgpass line: host:port:database:user:password.
	{regexp.MustCompile(`((?:^|[\r\n])[^\s:#]{1,256}:(?:\d{1,5}|\*):[^\s:]{1,256}:[^\s:]{1,256}:)([^\s:«]\S*)`), keepFirst},
	// openssl passwd [-6] [-salt salt] password.
	{regexp.MustCompile(`(\bopenssl\s+passwd(?:\s+(?:-salt\s+\S{1,64}|-\S{1,32})){0,6}\s+)(` + passwordValue + `)`), keepFirst},
	// Windows: net user name password /add.
	{insensitive(`(\bnet\s+user\s+[^\s/"']{1,128}\s+)("[^"\r\n]*"|'[^'\r\n]*'|[^\s/*"'«]\S*)`), keepFirst},
	// git's echo of an askpass answer: Password for 'https://...': password.
	{insensitive(`(\bpassword for '[^'\r\n]{0,256}':[ \t]*)(\S+)`), keepFirst},
	// NAME=value and NAME: value where the name says it is a secret, quoted or not (also --password=x, "token": "x",
	// DB_PASS=x, SIGNING_KEY=x, NAME := x, NAME ?= x, NAME += x, 'name' => x, a YAML block (name: | or >-) and a line
	// continued with \; $'…' and $"…" values, values with commas, name=\"value\" in a log of JSON, and password%3Dvalue
	// in a URL-encoded body). nsswitch.conf's passwd: files is not a password.
	{insensitive(`((?:^|[^A-Za-z0-9_.-])[A-Za-z0-9_.-]{0,64}(?:secret|token|passw|passphrase|pass\b|pwd|pw\b|_key\b|api[_-]?key|private|credential|auth|cookie|session|psk\b|key-data\b|(?:[_.-]|\b)pin\b)[A-Za-z0-9_.-]{0,64}\\?["']?\]?` + gap + `(?:=>|[:?+]?=|:|%3d)` + gap + `(?:[|>][-+]?\d?[ \t]*\r?\n\s*|\\\r?\n\s*)?)(` + secretValue + `)`), keepFirstUnless(notASecret)},
	// Base32 runs of 16 or more upper-case letters and digits 2 to 7, such as TOTP seeds.
	{regexp.MustCompile(`\b[A-Z2-7]{16,}\b`), wholeIf(base32Like)},
	// Base64-like runs of 40 or more characters with upper case, lower case and digits (hex alone is kept: commit
	// IDs and checksums help an explanation and are not secrets).
	{regexp.MustCompile(`[A-Za-z0-9+/_-]{40,}={0,2}`), wholeIf(func(text string) bool { return mixed(text) && !pathLike(text) })},
}

// base32Like: a digit and at least four letters, as base32 has and upper-case words do not.
func base32Like(text string) bool {
	letters := 0
	for _, r := range text {
		if r >= 'A' && r <= 'Z' {
			letters++
		}
	}
	return strings.ContainsAny(text, "234567") && letters >= 4
}

// pathLike: an absolute path such as /Users/Ada/Projects2/app, which looks like base64 only by its length.
func pathLike(text string) bool {
	if !strings.HasPrefix(text, "/") || strings.Count(text, "/") < 2 {
		return false
	}
	for _, segment := range strings.Split(text, "/") {
		if len(segment) >= 32 {
			return false
		}
	}
	return true
}

// mixed: upper case, lower case and a digit.
func mixed(text string) bool {
	return strings.ContainsFunc(text, unicode.IsUpper) && strings.ContainsFunc(text, unicode.IsLower) && strings.ContainsFunc(text, unicode.IsDigit)
}

// Redact replaces what looks like a secret in text with «redacted», and says how many it replaced.
func Redact(text string) (string, int) {
	count := 0
	for _, r := range redactions {
		var n int
		text, n = r.apply(text)
		count += n
	}
	text, n := redactHereDocs(text)
	text, printed := redactPrintedSecrets(text)
	return text, count + n + printed
}

// printsSecretPatterns are commands that print a secret on a line of its own (in lower case): aws configure get
// …secret…, vault kv get -field=…, cat /run/secrets/…, npm config get …_authToken. printenv and echo of a variable
// named as a secret, and kubectl … jsonpath … | base64 -d, are checked in code (printsSecret).
var printsSecretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`\baws[ \t]+configure[ \t]+get[ \t]+[^ \t]*secret`),
	regexp.MustCompile(`\bvault[ \t]+kv[ \t]+get[ \t][^\r\n]{0,512}-field[= ]`),
	regexp.MustCompile(`\bcat[ \t]+/run/secrets/[^ \t]+[ \t]*$`),
	regexp.MustCompile(`\bnpm[ \t]+config[ \t]+get[ \t]+[^ \t]*_(?:authtoken|auth|password)`),
}

var (
	base64Decode = regexp.MustCompile(`\|[ \t]*base64[ \t]+(?:-d|--decode)\b`)
	secretWord   = regexp.MustCompile(`password|token|secret|key`)
	// printedVariable and echoedVariable print a variable: printenv NAME, echo $NAME; secretVariable says its name
	// is a secret's.
	printedVariable = regexp.MustCompile(`\bprintenv[ \t]+([a-z_][a-z0-9_]*)[ \t]*$`)
	echoedVariable  = regexp.MustCompile(`\becho[ \t]+(?:-n[ \t]+)?"?\$\{?(\w+)\}?"?[ \t]*$`)
	secretVariable  = regexp.MustCompile(`pass|pwd|token|secret|key|auth|credential`)
	// firstWord is the first word of a line, and what is before it.
	firstWord = regexp.MustCompile(`^([ \t]*)([^ \t\r]+)`)
)

// printsSecret: the line runs a command that prints a secret on a line of its own.
func printsSecret(line string) bool {
	lower := asciiLower(line)
	for _, pattern := range printsSecretPatterns {
		if pattern.MatchString(lower) {
			return true
		}
	}
	for _, pattern := range []*regexp.Regexp{printedVariable, echoedVariable} {
		if name := pattern.FindStringSubmatch(lower); name != nil && secretVariable.MatchString(name[1]) {
			return true
		}
	}
	return strings.Contains(lower, "kubectl") && strings.Contains(lower, "jsonpath") && base64Decode.MatchString(lower) && secretWord.MatchString(lower)
}

// redactPrintedSecrets replaces the first word of the line after a command that prints a secret (printsSecret): the
// secret, printed. A prompt glued to it (a value printed without a line break: Hunter2bob@h:~$) goes with it. Line by line, as the page does (web/src/suggest/redact.ts).
func redactPrintedSecrets(text string) (string, int) {
	lines := strings.Split(text, "\n")
	count := 0
	for i := 0; i+1 < len(lines); i++ {
		word := firstWord.FindStringSubmatchIndex(lines[i+1])
		if word == nil || strings.Contains(lines[i+1][word[4]:word[5]], Redacted) || !printsSecret(strings.TrimSuffix(lines[i], "\r")) {
			continue
		}
		lines[i+1] = lines[i+1][:word[4]] + Redacted + lines[i+1][word[5]:]
		count++
	}
	if count == 0 {
		return text, 0
	}
	return strings.Join(lines, "\n"), count
}

// hereDoc is a here-document's start (<<EOF, <<-'EOF'), not a here-string (<<<), with its delimiter.
var hereDoc = regexp.MustCompile(`(?:^|[^<])<<-?[ \t]*["']?(\w+)`)

// sudoStdinFlag is the flag that has sudo read the password from its input: -S, bundled (-kS, -Sk), or --stdin.
var sudoStdinFlag = regexp.MustCompile(`^(?:-[A-Za-z]{0,8}S[A-Za-z]{0,8}|--stdin)$`)

// redactHereDocs replaces the first line of a here-document fed to sudo -S (sudo -S x <<EOF, sudo -S<<EOF,
// cat <<EOF |sudo -S x, (sudo -S x) <<EOF): the password. Blank lines before it are stepped over, up to eight, but
// not the delimiter. Line by line, in code rather than one pattern, which the page's backtracking could not run in
// linear time; the page does the same (web/src/suggest/redact.ts).
func redactHereDocs(text string) (string, int) {
	lines := strings.Split(text, "\n")
	count := 0
	for i := 0; i+1 < len(lines); i++ {
		delimiter, ok := sudoReadsHereDoc(lines[i])
		if !ok {
			continue
		}
		j := i + 1
		for j < len(lines) && j <= i+8 && strings.TrimSuffix(lines[j], "\r") == "" {
			j++
		}
		if j >= len(lines) {
			continue
		}
		next := strings.TrimSuffix(lines[j], "\r")
		if next == "" || next == Redacted || strings.TrimLeft(next, "\t") == delimiter {
			continue
		}
		lines[j] = Redacted + lines[j][len(next):]
		count++
	}
	if count == 0 {
		return text, 0
	}
	return strings.Join(lines, "\n"), count
}

// sudoReadsHereDoc: the line starts a here-document and runs sudo with -S after it; and the here-document's
// delimiter.
func sudoReadsHereDoc(line string) (string, bool) {
	start := hereDoc.FindStringSubmatch(line)
	if start == nil {
		return "", false
	}
	sudo := false
	for _, word := range separators.Split(line, -1) {
		if sudo && sudoStdinFlag.MatchString(word) {
			return start[1], true
		}
		sudo = sudo || word == "sudo" || strings.HasSuffix(word, "/sudo")
	}
	return "", false
}

// separators separate words: blanks, tabs, pipes, lists, subshells and redirections, on the page as here.
var separators = regexp.MustCompile(`[ \t|;&()<>]+`)

// apply replaces every match of one pattern.
func (r redaction) apply(text string) (string, int) {
	var out strings.Builder
	last, count := 0, 0
	for _, at := range r.pattern.FindAllStringSubmatchIndex(text, -1) {
		groups := make([]string, len(at)/2)
		for i := range groups {
			if at[2*i] >= 0 {
				groups[i] = text[at[2*i]:at[2*i+1]]
			}
		}
		replaced := r.replace(groups)
		if replaced != groups[0] {
			count++
		}
		out.WriteString(text[last:at[0]])
		out.WriteString(replaced)
		last = at[1]
	}
	if count == 0 {
		return text, 0
	}
	out.WriteString(text[last:])
	return out.String(), count
}
