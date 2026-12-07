#!/bin/sh
# Makes an SSH server accept ShellSetu's certificates: it fetches the user CA's public key, trusts it in sshd
# (TrustedUserCAKeys, in a drop-in file), keeps certificates out of root and the system accounts, checks the result
# with sshd -t and sshd -T, and reloads sshd. Run it as root on each server; run twice, it changes nothing the second
# time. Every check runs before the first change, and any failure after it puts everything back. --dry-run runs the
# same checks and shows the same changes, and changes nothing. See README.md in this folder.
#
#   sudo sh setup.sh --vault https://vault.example.com --fingerprint SHA256:...   # Vault/OpenBao: /v1/ssh/public_key
#   sudo sh setup.sh --relay https://ssh.example.com                              # the relay's own CA
#   sudo sh setup.sh --file ./user_ca.pub --principals-dir --create-user ada
#
# Run with --help for every option.
set -eu

PROG=server-setup

usage() {
	cat <<'EOF'
Usage: setup.sh SOURCE [options]

Where the user CA public key comes from (exactly one):
  --relay URL          the relay's GET /api/v1/certificates/ca (CERT_ISSUER=local)
  --vault URL          Vault's or OpenBao's GET /v1/<ssh-mount>/public_key (no token needed)
  --ssh-mount PATH     with --vault: the SSH secrets engine's mount (default ssh)
  --step-ca URL        step-ca's GET /ssh/roots (its user key); needs --step-root
  --step-root FILE     step-ca's root certificate (PEM), to trust its TLS certificate
  --file PATH          a file holding the key line
  --ca-cert FILE       with --relay or --vault: a PEM CA for their TLS certificate, if not a public one
  --fingerprint FP     the key's SHA256:... fingerprint (ssh-keygen -l), checked before it is trusted
  --replace-key        replace a different key already in shellsetu_user_ca.pub (refused otherwise)

What sshd is told:
  --principals-dir     also set AuthorizedPrincipalsFile <etc>/auth_principals/%u: a certificate then logs in as an
                       account only when one of its principals is listed in that account's file (see README.md)
  --allow-system-accounts
                       do not keep certificates out of root and the system accounts. By default a Match block gives
                       them an empty principals file: the static list below, and every account with a UID below
                       UID_MIN (/etc/login.defs). Keys in authorized_keys are not affected either way
  --edit-main          add the Include line to sshd_config when it is missing (OpenSSH 8.2 or later)

Accounts:
  --create-user NAMES  comma-separated local accounts to create when missing (useradd or adduser); otherwise
                       each account must exist already (LDAP/SSSD, configuration management, ...)

Other:
  --audit              say where the command-audit setup is described (this repository ships no audit rules)
  --dry-run            run every check, show every change, change nothing
  --no-reload          change the files and check them, but do not reload sshd
  --etc DIR            sshd's configuration directory (default /etc/ssh); with it the script need not run as root
  --sshd-config FILE   the main configuration file (default <etc>/sshd_config)
  --sshd PATH          the sshd binary (default: sshd from PATH, /usr/sbin/sshd)
  -h, --help           this text
EOF
}

die() {
	printf '%s: %s\n' "$PROG" "$*" >&2
	exit 1
}
say() { printf '%s\n' "$*"; }
# matches VALUE REGEX: the whole value, a single line, matches (grep alone would take any one line of it).
matches() {
	case $1 in *"
"*) return 1 ;; esac
	printf '%s' "$1" | grep -Eq "$2"
}

# Accounts a certificate never logs in as (unless --allow-system-accounts) and that --create-user refuses: the relay's
# own CA's list (docs/GUIDE.md, LOCAL_CA_USER_PRINCIPAL) and the usual Debian, RHEL and image accounts. Every local
# account with a UID below UID_MIN is added on the server itself.
DENY="root toor daemon bin sys sync adm nobody nfsnobody sshd admin operator games halt shutdown lp news uucp man mail
ftp www-data git postgres mysql systemd-network systemd-resolve systemd-timesync systemd-coredump messagebus dbus
polkitd chrony proxy backup list irc gnats _apt tss sssd rpc rpcuser lxd syslog dnsmasq ubuntu ec2-user centos debian
azureuser opc cloud-user fedora core rocky almalinux vagrant pi alpine arch"

source_kind=
source_url=
ssh_mount=ssh
step_root=
ca_cert=
fingerprint=
replace_key=false
principals_dir=false
deny_system=true
edit_main=false
create_users=
audit=false
dry_run=false
reload=true
etc=/etc/ssh
etc_given=false
main_config=
sshd_bin=

set_source() {
	[ -z "$source_kind" ] || die "give one key source only (--relay, --vault, --step-ca or --file)"
	source_kind=$1
	source_url=$2
}

while [ $# -gt 0 ]; do
	option=$1
	case $option in
	-h | --help)
		usage
		exit 0
		;;
	--principals-dir | --allow-system-accounts | --edit-main | --audit | --dry-run | --no-reload | --replace-key)
		case $option in
		--principals-dir) principals_dir=true ;;
		--allow-system-accounts) deny_system=false ;;
		--edit-main) edit_main=true ;;
		--audit) audit=true ;;
		--dry-run) dry_run=true ;;
		--no-reload) reload=false ;;
		--replace-key) replace_key=true ;;
		esac
		shift
		continue
		;;
	--*=*)
		value=${option#*=}
		option=${option%%=*}
		shift
		;;
	--*)
		[ $# -ge 2 ] || die "$option needs a value"
		value=$2
		shift 2
		;;
	*) die "unexpected argument: $option (see --help)" ;;
	esac
	case $option in
	--relay) set_source relay "$value" ;;
	--vault) set_source vault "$value" ;;
	--step-ca) set_source step-ca "$value" ;;
	--file) set_source file "$value" ;;
	--ssh-mount) ssh_mount=$value ;;
	--step-root) step_root=$value ;;
	--ca-cert) ca_cert=$value ;;
	--fingerprint) fingerprint=$value ;;
	--create-user) create_users=$value ;;
	--etc)
		etc=${value%/}
		etc_given=true
		;;
	--sshd-config) main_config=$value ;;
	--sshd) sshd_bin=$value ;;
	*) die "unknown option: $option (see --help)" ;;
	esac
done

audit_note() {
	say "Command audit: this repository ships no auditd rules. docs/GUIDE.md describes what the server's audit log"
	say "sees of a ShellSetu session (\"What the server's audit log sees\": the execve records, and keeping the raw"
	say "record complete). docs/LOGS.md describes the relay's lines that tie a session to sshd's log: 'certificate"
	say "issued' (serial=N) and 'relay opened' (cert_serial=N), the N sshd logs as 'Accepted publickey ... (serial N)'."
}

if [ -z "$source_kind" ]; then
	$audit || die "give the key's source: --relay, --vault, --step-ca or --file (see --help)"
	audit_note
	exit 0
fi

# ============ Checks: nothing below is changed until all of them pass. ============

[ -n "$main_config" ] || main_config=$etc/sshd_config
case $etc in /*) ;; *) die "--etc must be an absolute path" ;; esac
matches "$ssh_mount" '^[A-Za-z0-9_-][A-Za-z0-9_.-]*(/[A-Za-z0-9_-][A-Za-z0-9_.-]*)*$' && ! matches "$ssh_mount" '(^|/)\.\.?(/|$)' ||
	die "--ssh-mount must be a plain path: $ssh_mount"
[ -z "$fingerprint" ] || matches "$fingerprint" '^SHA256:[A-Za-z0-9+/]{43}$' || die "--fingerprint must be SHA256:<43 characters>, as ssh-keygen -l prints it"
if ! $dry_run && ! $etc_given && [ "$(id -u)" != 0 ]; then
	die "run as root (or try --dry-run first)"
fi
command -v ssh-keygen >/dev/null 2>&1 || die "ssh-keygen is required (it checks the key)"
[ -f "$main_config" ] || die "no $main_config"

if [ -z "$sshd_bin" ]; then
	sshd_bin=$(command -v sshd 2>/dev/null || true)
	[ -n "$sshd_bin" ] || [ ! -x /usr/sbin/sshd ] || sshd_bin=/usr/sbin/sshd
fi
[ -n "$sshd_bin" ] || die "no sshd found (--sshd)"
version=$("$sshd_bin" -V 2>&1 | sed -n 's/.*OpenSSH_\([0-9][0-9]*\)\.\([0-9][0-9]*\).*/\1 \2/p' | head -n 1)
[ -n "$version" ] || die "cannot tell the OpenSSH version of $sshd_bin"
major=${version% *}
minor=${version#* }

ca_file=$etc/shellsetu_user_ca.pub
dropin_dir=$etc/sshd_config.d
dropin=$dropin_dir/50-shellsetu.conf
deny_file=$dropin_dir/00-shellsetu-deny.conf
principals_root=$etc/auth_principals
no_principals=$etc/shellsetu_no_principals

# The drop-in needs Include (OpenSSH 8.2). On an older sshd nothing is written: the lines go into sshd_config itself.
if [ "$major" -lt 8 ] || { [ "$major" -eq 8 ] && [ "$minor" -lt 2 ]; }; then
	say "OpenSSH $major.$minor has no Include: add these lines to $main_config yourself, before any Match block"
	say "(and the Match block at its very end), with the key in $ca_file:"
	say "    TrustedUserCAKeys $ca_file"
	$principals_dir && say "    AuthorizedPrincipalsFile $principals_root/%u"
	$deny_system && say "    Match User root,daemon,bin,... (the accounts listed in this script and those below UID_MIN)" &&
		say "        AuthorizedPrincipalsFile $no_principals   (an empty file owned by root, mode 0644)"
	die "nothing changed: OpenSSH $major.$minor is older than 8.2"
fi
# sshd_tokens FILE: the lines of an sshd configuration file as sshd reads them (quotes removed, "Key=value" split, the
# keyword in lowercase), as records: "M<TAB>line" for Match, "I<TAB>line<TAB>inside<TAB>argument" for each argument of
# an Include, "K<TAB>line<TAB>inside<TAB>keyword" for the keywords that decide what a certificate logs in as. "inside"
# is 1 after a Match line in the same file.
sshd_tokens() {
	awk '
	function split_line(s,    i, c, quote, current, started, n) {
		n = 0; current = ""; quote = ""; started = 0
		for (i = 1; i <= length(s); i++) {
			c = substr(s, i, 1)
			if (quote != "") { if (c == quote) quote = ""; else current = current c; continue }
			if (c == "\"" || c == "\047") { quote = c; started = 1; continue }
			if (c == " " || c == "\t" || (c == "=" && n == 0 && started)) {
				if (started) { word[++n] = current; current = ""; started = 0 }
				continue
			}
			if (c == "#" && !started && n == 0) break
			current = current c; started = 1
		}
		if (started) word[++n] = current
		return n
	}
	{
		n = split_line($0)
		if (n == 0) next
		key = tolower(word[1])
		if (key == "match") { inside = 1; print "M\t" NR; next }
		if (key == "include") { for (j = 2; j <= n; j++) print "I\t" NR "\t" inside + 0 "\t" word[j]; next }
		if (key == "authorizedprincipalsfile" || key == "authorizedprincipalscommand" || key == "authorizedprincipalscommanduser" || key == "trustedusercakeys")
			print "K\t" NR "\t" inside + 0 "\t" key
	}' "$1"
}
tab=$(printf '\t')
newline='
'

# included_files ARGUMENT: the files an Include argument names, one per line (relative to the configuration
# directory, globbed as sshd does, never split at spaces).
included_files() {
	case $1 in /*) included_pattern=$1 ;; *) included_pattern=$etc/$1 ;; esac
	saved_ifs=$IFS
	IFS=$newline
	for included_file in $included_pattern; do
		[ -f "$included_file" ] && printf '%s\n' "$included_file"
	done
	IFS=$saved_ifs
}

# The main configuration must read the drop-in directory at top level, before any Match line and before any other
# Include: then the deny block, in the drop-in that sorts first, is the first Match block sshd reads, and for the
# keywords it sets the first Match block that applies wins over every later one, whatever they say.
dropin_line=
first_match=
earlier_include=
tokens=$(sshd_tokens "$main_config")
while IFS=$tab read -r kind line inside argument; do
	case $kind in
	M) [ -n "$first_match" ] || first_match=$line ;;
	I)
		if [ -z "$dropin_line" ] && [ "$inside" = 0 ] && { [ "$argument" = "$dropin_dir/*.conf" ] || [ "$argument" = "sshd_config.d/*.conf" ]; }; then
			dropin_line=$line
		elif [ -z "$dropin_line" ] && [ -z "$earlier_include" ]; then
			earlier_include="$line ($argument)"
		fi
		;;
	esac
done <<EOF
$tokens
EOF
included=false
if [ -n "$dropin_line" ]; then
	[ -z "$first_match" ] || [ "$first_match" -gt "$dropin_line" ] ||
		die "nothing changed: $main_config has a Match line (line $first_match) before its Include of $dropin_dir/*.conf (line $dropin_line). Move the Include above every Match block"
	[ -z "$earlier_include" ] ||
		die "nothing changed: $main_config has another Include (line $earlier_include) before the one of $dropin_dir/*.conf (line $dropin_line). Move the drop-in Include above it"
	included=true
elif ! $edit_main; then
	say "$main_config does not read $dropin_dir/*.conf at top level. Run again with --edit-main to add this as its first line:"
	say "    Include $dropin_dir/*.conf"
	die "nothing changed: the drop-in would not be read"
fi

# Drop-ins that sort before the deny block's are read before it: they may hold no Match block and no Include.
if $deny_system && [ -d "$dropin_dir" ]; then
	early=$({
		included_files "$dropin_dir/*.conf"
		printf '%s\n' "$deny_file"
	} | LC_ALL=C sort -u | awk -v stop="$deny_file" '$0 == stop { exit } { print }' | while IFS= read -r earlier; do
		if sshd_tokens "$earlier" | grep -q '^[MI]'; then printf '%s\n' "$earlier"; fi
	done)
	[ -z "$early" ] || die "nothing changed: $(printf '%s' "$early" | paste -s -d' ' -) sorts before $deny_file and has a Match or Include line; rename it to sort after it"
fi

# Defence in depth: Match blocks anywhere (and files included from inside one) that set who a certificate logs in
# as. sshd applies the deny block first, but such a block is refused all the same, before anything is changed.
# scan_file FILE INSIDE DEPTH prints "file:line: keyword" for each.
scan_file() {
	[ "$3" -le 8 ] || return 0
	sshd_tokens "$1" | while IFS=$tab read -r kind line inside argument; do
		[ "$inside" = 1 ] || inside=$2
		case $kind in
		K) [ "$inside" = 1 ] && printf '%s:%s: %s\n' "$1" "$line" "$argument" ;;
		I)
			included_files "$argument" | while IFS= read -r target; do
				[ "$target" = "$dropin" ] || [ "$target" = "$deny_file" ] || scan_file "$target" "$inside" $(($3 + 1))
			done
			;;
		esac
	done
	return 0
}
if $deny_system; then
	conflicts=$(scan_file "$main_config" 0 0 | sort -u)
	if [ -n "$conflicts" ]; then
		say "These settings sit in Match blocks (or in files included from one) and decide who a certificate logs in as:"
		printf '%s\n' "$conflicts" | sed 's/^/    /'
		die "nothing changed: move these settings out of their Match blocks, or use --allow-system-accounts"
	fi
fi

passwd_entries() { getent passwd 2>/dev/null || cat /etc/passwd; }
uid_min=$(awk '$1 == "UID_MIN" { print $2 }' /etc/login.defs 2>/dev/null | head -n 1)
matches "${uid_min:-x}" '^[0-9]+$' || uid_min=1000
system_accounts=$(passwd_entries | awk -F: -v min="$uid_min" '$3 ~ /^[0-9]+$/ && $3 < min { print $1 }' |
	grep -E '^[A-Za-z0-9_][A-Za-z0-9_.-]*[$]?$' || true)
deny_list=$(printf '%s\n%s\n' "$DENY" "$system_accounts" | tr -s ' \n' '\n\n' | sed '/^$/d' | awk '!seen[$0]++')
is_system() {
	printf '%s\n' "$deny_list" | grep -qxF -- "$1"
}

new_users=
if [ -n "$create_users" ]; then
	matches "$create_users" '^[a-z_][a-z0-9_.-]{0,31}(,[a-z_][a-z0-9_.-]{0,31})*$' ||
		die "--create-user must be comma-separated account names: $create_users"
	for name in $(printf '%s' "$create_users" | tr ',' ' '); do
		is_system "$name" && die "--create-user: $name is a system or image default account"
		if id "$name" >/dev/null 2>&1; then
			continue
		fi
		if getent group "$name" >/dev/null 2>&1 || grep -q "^$name:" /etc/group 2>/dev/null; then
			die "--create-user: a group named $name exists already; the new account would join it"
		fi
		command -v useradd >/dev/null 2>&1 || command -v adduser >/dev/null 2>&1 || die "neither useradd nor adduser: create $name yourself"
		new_users="$new_users $name"
	done
fi

# --- The CA key ---

fetch() {
	url=$1
	case $url in *@*) die "a URL with @ is refused: $url" ;; esac
	matches "$url" '^https?://[A-Za-z0-9.:/_~%-]+$' || die "not a plain URL: $url"
	case $url in
	https://*) protocol='=https' ;;
	http://localhost:* | http://localhost/* | http://127.0.0.1:* | http://127.0.0.1/*) protocol='=http' ;;
	*) die "$url: https only (http only for localhost)" ;;
	esac
	command -v curl >/dev/null 2>&1 || die "curl is required to fetch the key (wget is not used: busybox's does not verify TLS); or use --file"
	# No -L: a redirect is an error, never followed.
	if [ -n "$ca_cert" ]; then
		curl -q -fsS --max-time 20 --proto "$protocol" --max-redirs 0 --cacert "$ca_cert" "$url"
	else
		curl -q -fsS --max-time 20 --proto "$protocol" --max-redirs 0 "$url"
	fi
}

# blob_type BASE64: the key type written inside an SSH public key blob (its first string).
blob_type() {
	length=$(printf '%s' "$1" | base64 -d 2>/dev/null | od -An -N4 -tu1 | awk 'NF == 4 { print $1 * 16777216 + $2 * 65536 + $3 * 256 + $4 }')
	[ -n "$length" ] && [ "$length" -gt 0 ] && [ "$length" -lt 64 ] || return 1
	printf '%s' "$1" | base64 -d 2>/dev/null | dd bs=1 skip=4 count="$length" 2>/dev/null
}

# step_user_key turns step-ca's /ssh/roots answer ({"userKey": ["<base64 of the key>"], ...}) into a key line.
step_user_key() {
	keys=$(tr -d '\n\r ' | sed -n 's/.*"userKey":\[\([^]]*\)\].*/\1/p' | tr ',' '\n' | tr -d '"')
	[ -n "$keys" ] || die "step-ca's answer has no userKey: is SSH enabled on it?"
	[ "$(printf '%s\n' "$keys" | wc -l)" -eq 1 ] || die "step-ca has more than one user CA key: choose one and use --file"
	matches "$keys" '^[A-Za-z0-9+/]+=*$' || die "step-ca's userKey is not base64"
	type=$(blob_type "$keys") || die "step-ca's userKey is not an SSH public key"
	printf '%s %s\n' "$type" "$keys"
}

case $source_kind in
relay) key=$(fetch "${source_url%/}/api/v1/certificates/ca") || die "could not fetch the key from the relay (is CERT_ISSUER=local?)" ;;
vault) key=$(fetch "${source_url%/}/v1/$ssh_mount/public_key") || die "could not fetch the key from $source_url/v1/$ssh_mount/public_key" ;;
step-ca)
	[ -n "$step_root" ] || die "--step-ca needs --step-root (step-ca's root certificate)"
	ca_cert=$step_root
	answer=$(fetch "${source_url%/}/ssh/roots") || die "could not fetch $source_url/ssh/roots"
	key=$(printf '%s' "$answer" | step_user_key)
	;;
file)
	[ -r "$source_url" ] || die "cannot read $source_url"
	key=$(cat "$source_url")
	;;
esac

# Exactly one public key line: a key type, base64 whose own type is the same, an optional comment. Never options
# (cert-authority,...), a certificate or a private key. Nothing of the key is echoed in an error.
key=$(printf '%s\n' "$key" | tr -d '\r' | sed -e '/^[[:space:]]*$/d')
[ -n "$key" ] && [ "$(printf '%s\n' "$key" | wc -l)" -eq 1 ] || die "the key source did not give exactly one line"
matches "$key" '^(ssh-(ed25519|rsa)|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com) [A-Za-z0-9+/]+=*( [^[:cntrl:]]*)?$' ||
	die "the key source did not give one SSH public key line (a key type, then base64)"
key_type=${key%% *}
key_blob=${key#* }
key_blob=${key_blob%% *}
[ "$(blob_type "$key_blob" || true)" = "$key_type" ] || die "the key's base64 is not a $key_type key"
printed=$(printf '%s\n' "$key" | ssh-keygen -l -f - 2>/dev/null) || die "ssh-keygen cannot read the key"
key_fingerprint=$(printf '%s' "$printed" | awk '{ print $2 }')
say "user CA key: $printed"
if [ -n "$fingerprint" ] && [ "$key_fingerprint" != "$fingerprint" ]; then
	die "the key's fingerprint is $key_fingerprint, not $fingerprint"
fi
if [ -f "$ca_file" ] && [ "$(cat "$ca_file")" != "$key" ] && ! $replace_key; then
	old=$(ssh-keygen -l -f "$ca_file" 2>/dev/null | awk '{ print $2 }' || true)
	die "$ca_file holds another key (${old:-unreadable}); --replace-key replaces it"
fi

# ============ Changes: each one is backed up, and undone together on any failure. ============

stamp=$(date +%Y%m%d%H%M%S)
undo=
completed=false
changed=false

on_exit() {
	status=$?
	if ! $completed && [ -n "$undo" ] && [ -s "$undo" ]; then
		say "failed: undoing this run's changes"
		rollback
	fi
	[ -z "$undo" ] || rm -f "$undo"
	exit "$status"
}
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP
$dry_run || undo=$(mktemp "${TMPDIR:-/tmp}/shellsetu-undo.XXXXXX")

# rollback undoes this run's changes, newest first. No step stops the others: each failure is reported, and the
# rollback goes on.
rollback() {
	set +e
	sed -n '1!G;h;$p' "$undo" | while read -r action target; do
		case $action in
		restore)
			if mv -f "$target.shellsetu-bak.$stamp" "$target"; then say "restored: $target"; else say "COULD NOT RESTORE $target from $target.shellsetu-bak.$stamp"; fi
			;;
		remove)
			if rm -f "$target"; then say "removed: $target"; else say "COULD NOT REMOVE $target"; fi
			;;
		rmdir)
			if rmdir "$target" 2>/dev/null; then say "removed directory: $target"; else say "left directory in place (not empty?): $target"; fi
			;;
		user)
			# Recorded before useradd ran: an account that never came to be is skipped.
			if ! id "$target" >/dev/null 2>&1; then
				say "account $target was not created; nothing to remove"
			elif command -v userdel >/dev/null 2>&1 && { userdel -r "$target" 2>/dev/null || userdel "$target"; }; then
				say "removed account: $target"
			elif command -v deluser >/dev/null 2>&1 && { deluser --remove-home "$target" 2>/dev/null || deluser "$target"; }; then
				say "removed account: $target"
			else
				say "COULD NOT REMOVE ACCOUNT $target: remove it yourself"
			fi
			;;
		esac
	done
	: >"$undo"
}

# put FILE MODE CONTENT: writes the file when its content differs, backing up the old one.
put() {
	put_file=$1
	put_mode=$2
	put_content=$3
	if [ -f "$put_file" ] && [ "$(cat "$put_file")" = "$put_content" ]; then
		if [ "$(stat -c %a "$put_file" 2>/dev/null || echo "${put_mode#0}")" != "${put_mode#0}" ]; then
			if $dry_run; then
				say "would chmod $put_mode $put_file"
			else
				chmod "$put_mode" "$put_file"
				say "chmod $put_mode: $put_file"
			fi
		else
			say "unchanged: $put_file"
		fi
		return 0
	fi
	if $dry_run; then
		if [ -f "$put_file" ]; then
			say "would change $put_file (mode $put_mode):"
			printf '%s\n' "$put_content" | diff -u "$put_file" - | sed 's/^/    /' || true
		else
			say "would create $put_file (mode $put_mode):"
			printf '%s\n' "$put_content" | sed 's/^/    /'
		fi
		return 0
	fi
	if [ -f "$put_file" ]; then
		cp -p "$put_file" "$put_file.shellsetu-bak.$stamp"
		printf 'restore %s\n' "$put_file" >>"$undo"
		say "changed: $put_file (backup: $put_file.shellsetu-bak.$stamp)"
	else
		printf 'remove %s\n' "$put_file" >>"$undo"
		say "created: $put_file"
	fi
	tmp=$put_file.shellsetu-new.$$
	printf '%s\n' "$put_content" >"$tmp"
	chmod "$put_mode" "$tmp"
	mv -f "$tmp" "$put_file"
	changed=true
}

# drop FILE: removes the file when it is there, backing it up.
drop() {
	[ -f "$1" ] || return 0
	if $dry_run; then
		say "would remove $1"
		return 0
	fi
	cp -p "$1" "$1.shellsetu-bak.$stamp"
	printf 'restore %s\n' "$1" >>"$undo"
	rm -f "$1"
	say "removed: $1 (backup: $1.shellsetu-bak.$stamp)"
	changed=true
}

make_dir() {
	[ -d "$1" ] && return 0
	if $dry_run; then
		say "would create directory $1"
		return 0
	fi
	mkdir -p "$1"
	chmod 0755 "$1"
	printf 'rmdir %s\n' "$1" >>"$undo"
	say "created directory: $1"
	changed=true
}

# 1. The key.
put "$ca_file" 0644 "$key"

# 2. The drop-in, and the Include that reads it.
make_dir "$dropin_dir"
content="# Written by ShellSetu's scripts/server-setup/setup.sh. Certificates signed by the user CA below may log in.
TrustedUserCAKeys $ca_file"
if $principals_dir; then
	content="$content
# A certificate logs in as an account only when one of its principals is listed, one per line, in
# $principals_root/<account> (owned by root, not writable by others). No file: no certificate login.
AuthorizedPrincipalsFile $principals_root/%u"
	make_dir "$principals_root"
fi
put "$dropin" 0644 "$content"
if $deny_system; then
	put "$no_principals" 0644 "# Empty on purpose: no certificate principal is accepted for these accounts (ShellSetu)."
	put "$deny_file" 0644 "# Written by ShellSetu's scripts/server-setup/setup.sh; --allow-system-accounts removes it.
# No certificate logs in as root, a system account (UID below $uid_min) or an image default account, whatever its
# principals: they get an empty principals file and no principals command. This file sorts first, so this is the
# first Match block sshd reads, and the first Match block that sets a keyword wins.
Match User $(printf '%s\n' "$deny_list" | paste -s -d, -)
	AuthorizedPrincipalsFile $no_principals
	AuthorizedPrincipalsCommand none"
else
	drop "$deny_file"
fi
if ! $included; then
	# At the very top: sshd keeps the first value it reads, and Include must come before any Match block.
	put "$main_config" "$(stat -c %a "$main_config" 2>/dev/null || echo 644)" "# Added by ShellSetu's scripts/server-setup/setup.sh
Include $dropin_dir/*.conf
$(cat "$main_config")"
fi

# 3. Accounts.
for name in $(printf '%s' "$create_users" | tr ',' ' '); do
	case " $new_users " in
	*" $name "*)
		if $dry_run; then
			say "would create account $name"
		else
			# Recorded first, so that an interrupted or half-done useradd is undone too.
			printf 'user %s\n' "$name" >>"$undo"
			if command -v useradd >/dev/null 2>&1; then
				useradd -m -s /bin/sh "$name" || die "useradd $name failed"
			else
				adduser -D -s /bin/sh "$name" || die "adduser $name failed"
			fi
			changed=true
			say "created account: $name"
			# The new account has no password. "*" rather than "!" keeps it unlocked for key and certificate logins
			# where sshd runs without PAM and refuses locked accounts.
			if command -v usermod >/dev/null 2>&1; then
				usermod -p '*' "$name"
			fi
		fi
		;;
	*) say "account $name: exists" ;;
	esac
	if $principals_dir; then
		put "$principals_root/$name" 0644 "$name"
	fi
done
[ -n "$create_users" ] || say "accounts: each person logs in as an existing account named like their principal (LDAP/SSSD, configuration management, or --create-user)"

$audit && audit_note

# 4. Check, then reload.
if $dry_run; then
	say "dry run: nothing was changed; sshd -t and sshd -T would check the result before any reload"
	completed=true
	exit 0
fi

if ! check=$("$sshd_bin" -t -f "$main_config" 2>&1); then
	say "sshd -t refused the configuration:"
	printf '%s\n' "$check" | sed 's/^/    /'
	die "sshd was not reloaded"
fi
# effective USER KEYWORD [ADDR HOST]: the value sshd -T gives for a connection.
effective() {
	"$sshd_bin" -T -f "$main_config" -C "user=$1,host=${4:-localhost},addr=${3:-127.0.0.1}" 2>/dev/null | sed -n "s/^$2 //p"
}
trusted=$(effective nobody-shellsetu trustedusercakeys)
if [ "$trusted" != "$ca_file" ]; then
	say "sshd uses TrustedUserCAKeys ${trusted:-none}, not $ca_file: a file read before $dropin sets it, and sshd keeps"
	say "the first value. Either add the line of $ca_file to that file (one TrustedUserCAKeys file may list several CA"
	say "keys) and drop this drop-in's line, or remove the earlier setting."
	die "sshd would not trust this CA"
fi
if $deny_system; then
	# A few connections that differ in what a Match block can test. They cannot be all of them (local address,
	# port, routing domain, ...): the scan of Match blocks before any change is the other half of this check.
	for variant in "127.0.0.1 localhost" "127.0.0.2 localhost" "10.11.12.13 server.example" "192.0.2.1 unknown" "2001:db8::5 v6.example"; do
		address=${variant% *}
		host=${variant#* }
		root_file=$(effective root authorizedprincipalsfile "$address" "$host")
		root_command=$(effective root authorizedprincipalscommand "$address" "$host")
		[ "$root_file" = "$no_principals" ] ||
			die "for root from $address sshd uses AuthorizedPrincipalsFile ${root_file:-none}, not $no_principals: an earlier setting wins"
		[ "$root_command" = none ] ||
			die "for root from $address sshd runs AuthorizedPrincipalsCommand $root_command: an earlier setting wins"
	done
fi

if ! $changed; then
	say "nothing changed; sshd not reloaded"
elif ! $reload; then
	say "changed; not reloaded (--no-reload)"
elif [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
	service=
	for name in ssh sshd; do
		if systemctl list-unit-files "$name.service" 2>/dev/null | grep -q "^$name\.service"; then
			service=$name
			break
		fi
	done
	[ -n "$service" ] || die "no ssh.service or sshd.service"
	if systemctl is-active --quiet "$service"; then
		systemctl reload "$service" || die "systemctl reload $service failed"
		say "reloaded: $service"
	else
		say "$service is not running (socket activation reads the configuration per connection)"
	fi
elif command -v rc-service >/dev/null 2>&1; then
	rc-service sshd reload || die "rc-service sshd reload failed"
	say "reloaded: sshd (OpenRC)"
elif [ -r /run/sshd.pid ] || [ -r /var/run/sshd.pid ]; then
	pid=$(cat /run/sshd.pid 2>/dev/null || cat /var/run/sshd.pid)
	kill -HUP "$pid" || die "could not signal sshd ($pid)"
	say "reloaded: sshd (SIGHUP to $pid)"
else
	say "no systemd, OpenRC or sshd.pid: reload sshd yourself"
fi
completed=true

# 5. How to see it work.
journal="journalctl -u ssh -u sshd"
[ -d /run/systemd/system ] || journal="grep sshd /var/log/auth.log /var/log/secure"
cat <<EOF

Verify: connect to this server through ShellSetu as a person whose certificate names an account here, then
    $journal | grep 'Accepted publickey'
should show  Accepted publickey for <account> from <relay> ... ID <key id> (serial N) CA <type> <fingerprint>
with N the serial the relay logged as 'certificate issued ... serial=N'. A refusal shows why instead, e.g.
'Certificate invalid: name is not a listed principal' or 'Authentication refused: ... principals'.
EOF
