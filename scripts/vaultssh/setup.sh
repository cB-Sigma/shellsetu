#!/bin/sh
# Prepares HashiCorp Vault or OpenBao to sign SSH user certificates for ShellSetu, one person per certificate: each
# signed-in person gets a certificate whose principal is their own name, taken from a claim of their sign-in token by
# Vault's identity templating. ShellSetu itself needs no change for this: VAULT_SSH_PRINCIPALS stays unset and the
# Vault role's templated default decides the principal. See README.md in this folder, above all on choosing the claim.
#
# It uses only the vault (or bao) command line, with the operator's own token (VAULT_ADDR and VAULT_TOKEN, or BAO_*).
# Run twice, it changes nothing the second time. It reads what is there before it writes, and refuses to take over
# what it did not make: another issuer's JWT configuration (--replace-config), roles and policies without its marker
# (--adopt-existing), an SSH mount with other roles on it (--shared-mount). --dry-run reads the same and prints the
# same commands as a real run, without running them.
#
#   VAULT_ADDR=https://vault.example VAULT_TOKEN=... scripts/vaultssh/setup.sh \
#     --issuer https://login.example.com/realms/staff --audience shellsetu-page --claim preferred_username
#
# Run with --help for every option.
set -eu
# A response-wrapping default would turn every read into a wrapping token: the script reads plain answers.
unset VAULT_WRAP_TTL BAO_WRAP_TTL

PROG=vaultssh-setup

usage() {
	cat <<'EOF'
Usage: setup.sh --issuer URL --audience AUD[,AUD...] [options]

Sign-in (the relay's OIDC_* settings):
  --issuer URL            the OIDC issuer, exactly as in the tokens' "iss" (OIDC_ISSUER), trailing / included
  --audience LIST         the tokens' "aud" Vault accepts, comma-separated: the page's client ID (OIDC_AUDIENCE or
                          OIDC_CLIENT_ID), plus the command-line client's audience if it signs too
  --authorized-parties L  optional: comma-separated client IDs the "azp" claim must be one of
  --discovery-ca FILE     optional: PEM CA for the issuer's TLS certificate, if not a public one

Whose name becomes the principal:
  --claim NAME            the claim that holds the person's server account name (default preferred_username).
                          It must be one people cannot edit and that never holds a comma (see README.md)
  --email-domain DOMAIN   required with --claim email: only <anything>@DOMAIN is accepted, and the principal is the
                          whole address (servers map it with AuthorizedPrincipalsFile)
  --user-claim NAME       the claim that names the Vault identity (default sub; kept as it is on an existing role)

Vault paths and lifetimes:
  --jwt-mount PATH        JWT auth method mount (default jwt, or VAULT_JWT_MOUNT)
  --ssh-mount PATH        SSH secrets engine mount (default ssh, or VAULT_SSH_MOUNT); best one for ShellSetu alone
  --role NAME             JWT role and SSH role name (default shellsetu, or VAULT_JWT_ROLE)
  --policy NAME           policy name (default: the role name)
  --ttl DURATION          certificate lifetime (default 30m); --max-ttl (default 1h, at least --ttl)
  --token-ttl DURATION    lifetime of the Vault token a login gets (default 15m)
  --token-bound-cidrs L   comma-separated networks the role's tokens are bound to (default: what the role has)
  --ca-key-type TYPE      key type of a new SSH CA (default ed25519); an existing CA key is never replaced

Binding certificates to the relay:
  --source-address LIST   comma-separated IPv4/IPv6 addresses or networks (the relay's egress addresses): every
                          certificate carries the source-address critical option, and servers accept it only from
                          there, so a certificate taken out of the browser does not work from anywhere else
  --clear-source-address  remove the source-address a role has (leaving --source-address out keeps nothing by
                          accident: a role that has one is refused without either flag)

Extra principals for a group (a second role pair; see README.md for what ShellSetu can use today):
  --group VALUE           a value of the groups claim that earns the extra principals
  --group-principals LIST comma-separated extra principals, e.g. deploy (never a system account)
  --groups-claim NAME     the claim holding the groups (default groups)
  --group-role NAME       name of the second JWT role, SSH role and policy (default <role>-<group>)

Taking over what is there:
  --replace-config        replace a JWT auth configuration made for something else (another issuer, keys, a client)
  --adopt-existing        take over roles and policies of these names that this script did not write
  --keep-policies LIST    other policies an existing JWT role may keep (e.g. shellsetu-keychain); a role with any
                          other policy is refused, adopted or not
  --replace-config-roles L with --replace-config: the other roles on the JWT mount, all of them and no others (in
                          any order), that will trust the new issuer
  --shared-mount          use an SSH mount that has other roles on it (they can be signed with the same CA key)

Other:
  --cli PATH              vault or bao (default: vault, else bao, from PATH; or VAULT_CLI)
  --dry-run               read what is there and print the commands a real run would run; change nothing
  -h, --help              this text
EOF
}

die() {
	printf '%s: %s\n' "$PROG" "$*" >&2
	exit 1
}
say() { printf '%s\n' "$*" >&2; }
# matches VALUE REGEX: the whole value, a single line, matches (grep alone would take any one line of it).
matches() {
	case $1 in *"
"*) return 1 ;; esac
	printf '%s' "$1" | grep -Eq "$2"
}

# The accounts no group principal may be. The relay's own CA's list (docs/GUIDE.md, LOCAL_CA_USER_PRINCIPAL) and the
# usual Debian, RHEL and image accounts, as in scripts/server-setup.
DENY="root toor daemon bin sys sync adm nobody nfsnobody sshd admin operator games halt shutdown lp news uucp man mail
ftp www-data git postgres mysql systemd-network systemd-resolve systemd-timesync systemd-coredump messagebus dbus
polkitd chrony proxy backup list irc gnats _apt tss sssd rpc rpcuser lxd syslog dnsmasq ubuntu ec2-user centos debian
azureuser opc cloud-user fedora core rocky almalinux vagrant pi alpine arch"

denied() {
	for name in $DENY; do
		[ "$1" = "$name" ] && return 0
	done
	return 1
}

issuer=${OIDC_ISSUER:-}
audience=${OIDC_AUDIENCE:-${OIDC_CLIENT_ID:-}}
parties=
discovery_ca=
claim=preferred_username
email_domain=
user_claim=
jwt_mount=${VAULT_JWT_MOUNT:-jwt}
ssh_mount=${VAULT_SSH_MOUNT:-ssh}
role=${VAULT_JWT_ROLE:-shellsetu}
policy=
ttl=30m
max_ttl=1h
token_ttl=15m
bound_cidrs=
bound_cidrs_given=false
source_address=
source_given=false
clear_source=false
ca_key_type=ed25519
group=
group_principals=
groups_claim=groups
group_role=
cli=${VAULT_CLI:-}
dry_run=false
replace_config=false
adopt=false
shared_mount=false
keep_policies=
replace_roles=

while [ $# -gt 0 ]; do
	option=$1
	case $option in
	-h | --help)
		usage
		exit 0
		;;
	--dry-run | --replace-config | --adopt-existing | --shared-mount | --clear-source-address)
		case $option in
		--clear-source-address) clear_source=true ;;
		--dry-run) dry_run=true ;;
		--replace-config) replace_config=true ;;
		--adopt-existing) adopt=true ;;
		--shared-mount) shared_mount=true ;;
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
	--issuer) issuer=$value ;;
	--audience) audience=$value ;;
	--authorized-parties) parties=$value ;;
	--discovery-ca) discovery_ca=$value ;;
	--claim) claim=$value ;;
	--email-domain) email_domain=$value ;;
	--user-claim) user_claim=$value ;;
	--jwt-mount) jwt_mount=$value ;;
	--ssh-mount) ssh_mount=$value ;;
	--role) role=$value ;;
	--policy) policy=$value ;;
	--ttl) ttl=$value ;;
	--max-ttl) max_ttl=$value ;;
	--token-ttl) token_ttl=$value ;;
	--source-address)
		source_address=$value
		source_given=true
		;;
	--token-bound-cidrs)
		bound_cidrs=$value
		bound_cidrs_given=true
		;;
	--ca-key-type) ca_key_type=$value ;;
	--group) group=$value ;;
	--group-principals) group_principals=$value ;;
	--groups-claim) groups_claim=$value ;;
	--group-role) group_role=$value ;;
	--cli) cli=$value ;;
	--keep-policies) keep_policies=$value ;;
	--replace-config-roles) replace_roles=$value ;;
	*) die "unknown option: $option (see --help)" ;;
	esac
done

# --- Checks: everything below goes into JSON or a policy, so only plain values are accepted. ---

[ -n "$issuer" ] || die "--issuer is required"
[ -n "$audience" ] || die "--audience is required"
# The issuer is kept exactly as given: Vault compares it with the tokens' "iss" byte for byte (Auth0's ends in /).
case $issuer in
https://*) ;;
http://localhost | http://localhost:* | http://localhost/* | http://127.0.0.1 | http://127.0.0.1:* | http://127.0.0.1/*) ;;
*) die "--issuer must be https (http only for localhost or 127.0.0.1): $issuer" ;;
esac
matches "$issuer" '^https?://[A-Za-z0-9:/._~%-]+$' || die "--issuer has characters a URL here may not: $issuer"
list_pattern='^[A-Za-z0-9:/._~@-]+(,[A-Za-z0-9:/._~@-]+)*$'
matches "$audience" "$list_pattern" || die "--audience must be comma-separated values without spaces or quotes"
[ -z "$parties" ] || matches "$parties" "$list_pattern" || die "--authorized-parties must be comma-separated client IDs"
[ -z "$keep_policies" ] || matches "$keep_policies" '^[A-Za-z0-9_.-]+(,[A-Za-z0-9_.-]+)*$' || die "--keep-policies must be comma-separated policy names"
[ -z "$replace_roles" ] || matches "$replace_roles" '^[A-Za-z0-9_.-]+(,[A-Za-z0-9_.-]+)*$' || die "--replace-config-roles must be comma-separated role names"
[ -z "$replace_roles" ] || $replace_config || die "--replace-config-roles goes with --replace-config"
[ -z "$discovery_ca" ] || [ -r "$discovery_ca" ] || die "--discovery-ca: cannot read $discovery_ca"
[ -z "$bound_cidrs" ] || matches "$bound_cidrs" '^[0-9A-Fa-f:.]+/[0-9]+(,[0-9A-Fa-f:.]+/[0-9]+)*$' ||
	die "--token-bound-cidrs must be comma-separated networks such as 10.0.0.0/8"

# check_addresses LIST: comma-separated IPv4 or IPv6 addresses, each with an optional prefix length, exactly as
# OpenSSH accepts them in source-address: no spaces, no empty item or prefix, no leading zeros in IPv4, no IPv4 inside
# IPv6, no zone, and no host bits set in a network (10.42.0.1/16 is refused; sshd would refuse every certificate).
# It prints "warning: ..." lines for networks that cover half the Internet or more; on a bad value, it prints why
# and fails.
check_addresses() {
	matches "$1" '^[0-9A-Fa-f:./]+(,[0-9A-Fa-f:./]+)*$' || {
		echo "it must be comma-separated addresses or networks without spaces, such as 203.0.113.7,10.42.0.0/16"
		return 1
	}
	printf '%s\n' "$1" | tr ',' '\n' | awk '
	function hex(h,    i, v) { v = 0; h = tolower(h); for (i = 1; i <= length(h); i++) v = v * 16 + index("0123456789abcdef", substr(h, i, 1)) - 1; return v }
	function v4(a,    n, part, i) {
		n = split(a, part, ".")
		if (n != 4) return 0
		value = 0
		for (i = 1; i <= 4; i++) {
			if (part[i] !~ /^(0|[1-9][0-9]?[0-9]?)$/ || part[i] + 0 > 255) return 0
			value = value * 256 + part[i]
		}
		return 1
	}
	function v6(a,    halves, n, i, j, k, count, part, left, right) {
		if (a !~ /^[0-9A-Fa-f:]+$/ || a ~ /:::/) return 0
		n = split(a, halves, "::")
		if (n > 2) return 0
		count = 0; left = 0; right = 0
		for (i = 1; i <= n; i++) {
			if (halves[i] == "") continue
			k = split(halves[i], part, ":")
			for (j = 1; j <= k; j++) {
				if (part[j] !~ /^[0-9A-Fa-f][0-9A-Fa-f]?[0-9A-Fa-f]?[0-9A-Fa-f]?$/) return 0
				if (i == 1) group[++left] = hex(part[j]); else tail[++right] = hex(part[j])
			}
			count += k
		}
		if (n == 2 ? count > 7 : count != 8) return 0
		for (i = left + 1; i <= 8 - right; i++) group[i] = 0
		for (i = 1; i <= right; i++) group[8 - right + i] = tail[i]
		return 1
	}
	function bad(why) { print why; failed = 1; exit 1 }
	{
		item = $0; address = item; prefix = ""; slash = index(item, "/")
		if (slash) {
			prefix = substr(item, slash + 1); address = substr(item, 1, slash - 1)
			if (prefix !~ /^(0|[1-9][0-9]?[0-9]?)$/) bad(item ": the prefix length after / must be a number without leading zeros")
		}
		if (v4(address)) {
			if (prefix == "") next
			if (prefix + 0 > 32) bad(item ": an IPv4 prefix is at most 32")
			size = 2 ^ (32 - prefix)
			if (value % size != 0) {
				network = value - value % size
				bad(item ": host bits are set, which sshd refuses; did you mean " int(network / 16777216) "." int(network / 65536) % 256 "." int(network / 256) % 256 "." network % 256 "/" prefix "?")
			}
			if (prefix + 0 <= 1) print "warning: " item " covers half the IPv4 Internet or more"
			next
		}
		if (index(address, ":") && v6(address)) {
			if (prefix == "") next
			if (prefix + 0 > 128) bad(item ": an IPv6 prefix is at most 128")
			wrong = 0; corrected = ""
			for (i = 1; i <= 8; i++) {
				keep = prefix - 16 * (i - 1)
				if (keep >= 16) part_value = group[i]
				else if (keep <= 0) part_value = 0
				else part_value = group[i] - group[i] % (2 ^ (16 - keep))
				if (part_value != group[i]) wrong = 1
				corrected = corrected (i > 1 ? ":" : "") sprintf("%x", part_value)
			}
			sub(/(:0)+$/, "::", corrected)
			if (wrong) bad(item ": host bits are set, which sshd refuses; did you mean " corrected "/" prefix "?")
			if (prefix + 0 <= 1) print "warning: " item " covers half the IPv6 Internet or more"
			next
		}
		bad(item ": not an IPv4 or IPv6 address")
	}'
}

# prove_addresses LIST: what ssh-keygen (OpenSSH's own parser) says of the list, when it is installed: a throwaway CA
# signs a throwaway key with it. Fails with ssh-keygen's words when it refuses.
prove_addresses() {
	command -v ssh-keygen >/dev/null 2>&1 || return 0
	# A failed mktemp (full disk, bad TMPDIR) must stop here: with an empty name the keys below would land in /.
	proof=$(mktemp -d "${TMPDIR:-/tmp}/vaultssh-proof.XXXXXX" 2>/dev/null) || proof=
	case $proof in
	/?*) [ -d "$proof" ] || proof= ;;
	*) proof= ;;
	esac
	if [ -z "$proof" ]; then
		echo "cannot make a temporary directory to check it (is /tmp full, or TMPDIR wrong?)"
		return 1
	fi
	trap 'rm -rf "$proof"; trap - INT TERM; kill -s INT $$; exit 130' INT
	trap 'rm -rf "$proof"; trap - INT TERM; kill -s TERM $$; exit 143' TERM
	if ssh-keygen -q -t ed25519 -N '' -f "$proof/ca" >/dev/null 2>&1 && ssh-keygen -q -t ed25519 -N '' -f "$proof/key" >/dev/null 2>&1; then
		if ! refusal=$(ssh-keygen -q -s "$proof/ca" -I proof -n proof -O source-address="$1" "$proof/key.pub" 2>&1); then
			rm -rf "$proof"
			trap - INT TERM
			printf 'ssh-keygen refuses it: %s\n' "$(printf '%s\n' "$refusal" | head -n 1)"
			return 1
		fi
	else
		echo "note: ssh-keygen could not make throwaway keys, so only the script's own check of --source-address applied" >&2
	fi
	rm -rf "$proof"
	trap - INT TERM
}

if $source_given; then
	! $clear_source || die "--source-address and --clear-source-address go one at a time"
	verdict=$(check_addresses "$source_address") || die "--source-address: $verdict"
	[ -z "$verdict" ] || say "$verdict"
	verdict=$(prove_addresses "$source_address") || die "--source-address: $verdict"
fi

name_pattern='^[A-Za-z0-9_.-]{1,128}$'
plain_path() {
	matches "$1" '^[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$' && ! matches "$1" '(^|/)\.\.?(/|$)'
}
matches "$claim" "$name_pattern" || die "--claim must be a top-level claim name: $claim"
[ -z "$user_claim" ] || matches "$user_claim" "$name_pattern" || die "--user-claim must be a claim name: $user_claim"
plain_path "$jwt_mount" || die "--jwt-mount must be a plain path: $jwt_mount"
plain_path "$ssh_mount" || die "--ssh-mount must be a plain path: $ssh_mount"
matches "$role" "$name_pattern" || die "--role must be a plain name: $role"
[ -n "$policy" ] || policy=$role
matches "$policy" "$name_pattern" || die "--policy must be a plain name: $policy"
# Vault's own policies: "default" is attached to every token, "root" can do anything. Never written here.
reserved_policy() { case $1 in default | root) return 0 ;; esac; return 1; }
if reserved_policy "$policy"; then die "--policy $policy is one of Vault's own policies; choose another name"; fi

# seconds DURATION: 30m -> 1800.
seconds() {
	matches "$1" '^[0-9]{1,9}[smhd]?$' || die "not a duration: $1 (e.g. 30m)"
	number=${1%[smhd]}
	case $1 in
	*m) echo $((number * 60)) ;;
	*h) echo $((number * 3600)) ;;
	*d) echo $((number * 86400)) ;;
	*) echo "$number" ;;
	esac
}
[ "$(seconds "$ttl")" -gt 0 ] || die "--ttl must be more than 0"
[ "$(seconds "$max_ttl")" -ge "$(seconds "$ttl")" ] || die "--max-ttl ($max_ttl) is shorter than --ttl ($ttl)"
[ "$(seconds "$token_ttl")" -gt 0 ] || die "--token-ttl must be more than 0"
case $ca_key_type in ed25519 | ec | rsa) ;; *) die "--ca-key-type must be ed25519, ec or rsa" ;; esac

if [ "$claim" = email ]; then
	[ -n "$email_domain" ] || die "--claim email needs --email-domain: only addresses in your own domain may become principals"
	matches "$email_domain" '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$' ||
		die "--email-domain must be a lowercase DNS name: $email_domain"
	claim_glob="*@$email_domain"
else
	[ -z "$email_domain" ] || die "--email-domain is only for --claim email"
	# "*" only makes the claim required: a token without it is refused at the login, not at the signing.
	claim_glob="*"
fi

if [ -n "$group$group_principals" ]; then
	[ -n "$group" ] && [ -n "$group_principals" ] || die "--group and --group-principals go together"
	matches "$group" '^[A-Za-z0-9_.@ :/-]{1,256}$' || die "--group has characters it may not (no * or quotes): $group"
	matches "$groups_claim" "$name_pattern" || die "--groups-claim must be a claim name: $groups_claim"
	matches "$group_principals" '^[a-z_][a-z0-9_.-]{0,31}(,[a-z_][a-z0-9_.-]{0,31})*$' ||
		die "--group-principals must be comma-separated account names: $group_principals"
	for principal in $(printf '%s' "$group_principals" | tr ',' ' '); do
		if denied "$principal"; then die "--group-principals: $principal is a system or image default account"; fi
	done
	if [ -z "$group_role" ]; then
		group_role=$role-$(printf '%s' "$group" | tr -c 'A-Za-z0-9_.-' '-')
	fi
	matches "$group_role" "$name_pattern" || die "--group-role must be a plain name: $group_role"
	[ "$group_role" != "$role" ] && [ "$group_role" != "$policy" ] || die "--group-role must differ from the role and the policy"
	if reserved_policy "$group_role"; then die "--group-role $group_role would be the name of one of Vault's own policies; choose another"; fi
fi

if [ -z "$cli" ]; then
	if command -v vault >/dev/null 2>&1; then
		cli=vault
	elif command -v bao >/dev/null 2>&1; then
		cli=bao
	elif $dry_run; then
		cli=vault
	else
		die "neither vault nor bao is on PATH (or set --cli)"
	fi
fi
case $(basename "$cli") in bao*) product=OpenBao ;; *) product=Vault ;; esac

# --- Reading and running ---

# live: Vault answers with the operator's token. A dry run without it shows the plan for an empty Vault.
live=true
if ! "$cli" token lookup >/dev/null 2>&1; then
	$dry_run || die "$cli cannot use your token: set VAULT_ADDR and VAULT_TOKEN (BAO_* for bao) and log in"
	live=false
	say "# dry run: $product cannot be read with this token, so this is the plan for an empty $product"
fi
$dry_run && say "# dry run: these are the commands a real run would run; none is run"

# absent ANSWER: is this the command line's way of saying "there is nothing there"? Anything else (permission
# denied above all) is an error: what cannot be read is never taken for "not there".
absent() {
	# Under an auth method that exists, only these two answers mean "not there".
	if [ -n "${2:-}" ]; then
		case $1 in "No value found at "* | "Field \""*"\" not present in secret"*) return 0 ;; esac
		return 1
	fi
	case $1 in
	"No value found at "* | *"* No auth engine at "* | *"* No secret engine mount at "* | "No policy named"* | "Field \""*"\" not present in secret"* | \
		*"* keys haven't been configured yet"* | *"* no handler for route "*) return 0 ;;
	esac
	return 1
}
# reason ANSWER: the error's own words, for a message.
reason() { printf '%s\n' "$1" | sed -n 's/^[[:space:]]*\* //p' | tr '\n' ' ' | cut -c1-200; }

# get VAR PATH FIELD sets VAR to one field of what is at PATH: empty when there is nothing there (or when a dry run
# cannot read Vault); the script stops on any other error.
get() {
	get_value=
	if $live; then
		if ! get_value=$("$cli" read -field="$3" "$2" 2>&1); then
			strict=
			case $2 in "auth/$jwt_mount/"*) [ -z "${jwt_type:-}" ] || strict=1 ;; esac
			absent "$get_value" $strict || die "cannot read $2 ($(reason "$get_value")): this needs a token that may read it"
			get_value=
		fi
	fi
	eval "$1=\$get_value"
}
# get_list VAR PATH sets VAR to the names listed at PATH, one per line.
get_list() {
	get_value=
	if $live; then
		if get_value=$("$cli" list "$2" 2>&1); then
			get_value=$(printf '%s\n' "$get_value" | sed '1,2d')
		else
			absent "$get_value" || die "cannot list $2 ($(reason "$get_value")): this needs a token that may list it"
			get_value=
		fi
	fi
	eval "$1=\$get_value"
}
# get_policy VAR NAME sets VAR to the policy's text, empty when there is none.
get_policy() {
	get_value=
	if $live; then
		if ! get_value=$("$cli" policy read "$2" 2>&1); then
			absent "$get_value" || die "cannot read policy $2 ($(reason "$get_value")): this needs a token that may read it"
			get_value=
		fi
	fi
	eval "$1=\$get_value"
}

# show prints a command as it would be typed.
show() {
	line=
	for word in "$@"; do
		case $word in
		*[!A-Za-z0-9_./=:@,-]* | '') line="$line '$(printf '%s' "$word" | sed "s/'/'\\\\''/g")'" ;;
		*) line="$line $word" ;;
		esac
	done
	printf '%s\n' "${line# }"
}

# run prints a vault command and, unless this is a dry run, runs it.
run() {
	say "\$ $(show "$cli" "$@")"
	$dry_run || "$cli" "$@" >/dev/null
}

# run_with does the same with $1 on standard input ("-" in the command reads it).
run_with() {
	body=$1
	shift
	say "\$ $(show "$cli" "$@") <<'EOF'"
	say "$body"
	say "EOF"
	$dry_run || printf '%s\n' "$body" | "$cli" "$@" >/dev/null
}

# json_list turns "a,b" into ["a","b"] (the values were checked above: no quotes, no backslashes).
json_list() {
	printf '%s' "$1" | awk -F, '{ printf "["; for (i = 1; i <= NF; i++) printf "%s\"%s\"", (i > 1 ? "," : ""), $i; printf "]" }'
}

# cli_list turns the command line's "[a b]" into "a,b".
cli_list() { printf '%s' "$1" | tr -d '[]' | tr -s ' ' ','; }

marker="# ShellSetu:"
key_id_format='shellsetu-{{token_display_name}}'
metadata_key=ssh_user

# --- What is there, and whether it may be changed: all checked before the first write ---

get ssh_type "sys/mounts/$ssh_mount" type
case $ssh_type in '' | ssh) ;; *) die "$ssh_mount/ is a $ssh_type mount, not ssh: choose another --ssh-mount" ;; esac
get jwt_type "sys/auth/$jwt_mount" type
case $jwt_type in '' | jwt | oidc) ;; *) die "auth/$jwt_mount/ is a $jwt_type auth method, not jwt: choose another --jwt-mount" ;; esac

# Roles on the SSH mount that are not ours can be signed with the same CA key: refuse unless the operator says so.
if [ -n "$ssh_type" ]; then
	get_list ssh_roles "$ssh_mount/roles"
	others=$(printf '%s\n' "$ssh_roles" | grep -vxF -e "$role" -e "${group_role:-$role}" | sed '/^$/d' || true)
	if [ -n "$others" ]; then
		$shared_mount || die "$ssh_mount/ has other roles ($(printf '%s' "$others" | tr '\n' ' ')); their certificates come from the same CA key that servers will trust. Use a mount of ShellSetu's own (--ssh-mount ssh-shellsetu), or --shared-mount"
		say "warning: $ssh_mount/ has other roles; servers that trust this CA also accept their certificates"
	fi
fi

# check_ours NAME POLICY: the SSH role, the policy and the JWT role of these names are absent or were written by
# this script (or --adopt-existing takes them over).
check_ours() {
	get check_type "$ssh_mount/roles/$1" key_type
	get check_format "$ssh_mount/roles/$1" key_id_format
	[ -z "$check_type" ] || [ "$check_format" = "$key_id_format" ] || $adopt ||
		die "$ssh_mount/roles/$1 exists and was not written by this script; --adopt-existing takes it over"
	get_policy check_text "$2"
	[ -z "$check_text" ] || [ "$(printf '%s\n' "$check_text" | head -n 1 | cut -c1-${#marker})" = "$marker" ] || $adopt ||
		die "policy $2 exists and was not written by this script (the keychain's, say); choose another name or --adopt-existing"
	get check_type "auth/$jwt_mount/role/$1" role_type
	get check_mappings "auth/$jwt_mount/role/$1" claim_mappings
	[ -z "$check_type" ] || printf '%s' "$check_mappings" | grep -q ":$metadata_key[] ]" || $adopt ||
		die "auth/$jwt_mount/role/$1 exists and was not written by this script; --adopt-existing takes it over"
}
check_ours "$role" "$policy"
[ -z "$group" ] || check_ours "$group_role" "$group_role"

# check_source NAME: a role that binds its certificates to an address keeps doing so unless told otherwise.
check_source() {
	get check_options "$ssh_mount/roles/$1" default_critical_options
	case $check_options in *source-address:*) ;; *) return 0 ;; esac
	existing_source=$(printf '%s' "$check_options" | sed 's/.*source-address:\([^] ]*\).*/\1/')
	if ! $source_given && ! $clear_source; then
		die "$ssh_mount/roles/$1 binds certificates to source-address $existing_source; pass --source-address $existing_source to keep it or --clear-source-address to remove it"
	fi
	$clear_source && say "warning: --clear-source-address: $ssh_mount/roles/$1's certificates will work from any address (they had source-address $existing_source)"
	return 0
}
check_source "$role"
[ -z "$group" ] || check_source "$group_role"

# inspect_role SLOT NAME POLICY: what the JWT role keeps, read and checked now, used when it is written.
#  - policies: the script's own, plus those of --keep-policies the role has. Any other policy on the role is refused:
#    the new role lets other people log in than the old one did, and they must not get, say, an admin policy.
#  - claim_mappings: the others are kept; a claim already mapped to another key is refused.
#  - user_claim (a change gives everyone a new identity and a new keychain folder) and token_bound_cidrs.
inspect_role() {
	path=auth/$jwt_mount/role/$2
	get inspect_type "$path" role_type
	get inspect_policies "$path" token_policies
	get inspect_bound "$path" bound_claims
	get inspect_alias "$path" user_claim
	get inspect_cidrs "$path" token_bound_cidrs
	get inspect_mappings "$path" claim_mappings
	policies=$3
	if [ -n "$inspect_type" ]; then
		say "auth/$jwt_mount/role/$2 today: token_policies $inspect_policies, bound_claims $inspect_bound"
		extra=
		for existing in $(cli_list "$inspect_policies" | tr ',' ' '); do
			case ",$3,default," in *",$existing,"*) continue ;; esac
			case ",$keep_policies," in
			*",$existing,"*) policies="$policies,$existing" ;;
			*) extra="$extra $existing" ;;
			esac
		done
		[ -z "$extra" ] || die "auth/$jwt_mount/role/$2 also grants:$extra. Whoever can log in with the new role would get it; name each one that should stay with --keep-policies (the keychain's: --keep-policies shellsetu-keychain), or remove it from the role"
	fi
	alias_claim=$user_claim
	[ -n "$alias_claim" ] || alias_claim=$inspect_alias
	[ -n "$alias_claim" ] || alias_claim=sub
	if $bound_cidrs_given; then
		cidrs=$bound_cidrs
	else
		cidrs=$(cli_list "$inspect_cidrs")
		[ -z "$cidrs" ] || say "auth/$jwt_mount/role/$2: keeping token_bound_cidrs $cidrs (--token-bound-cidrs changes them)"
	fi
	if [ -n "$cidrs" ]; then cidrs=$(json_list "$cidrs"); else cidrs="[]"; fi
	mappings="\"$claim\": \"$metadata_key\""
	raw=${inspect_mappings#map[}
	raw=${raw%]}
	for pair in $raw; do
		key=${pair%%:*}
		value=${pair#*:}
		matches "$key" "$name_pattern" && matches "$value" "$name_pattern" ||
			die "$path has claim_mappings this script cannot read safely; set them yourself"
		[ "$value" = "$metadata_key" ] && continue
		[ "$key" = "$claim" ] && die "$path already maps the $claim claim to $value; a claim maps to one key only"
		mappings="$mappings, \"$key\": \"$value\""
	done
	eval "role${1}_policies=\$policies role${1}_alias=\$alias_claim role${1}_cidrs=\$cidrs role${1}_mappings=\$mappings"
}
inspect_role 1 "$role" "$policy"
[ -z "$group" ] || inspect_role 2 "$group_role" "$group_role"

# The JWT configuration: Vault replaces it whole on every write, so a configuration for another issuer (a CI
# system's keys, say) would be lost. Refuse that; otherwise keep the fields this script does not set.
for field in oidc_discovery_url bound_issuer jwks_url jwt_validation_pubkeys jwks_pairs oidc_client_id provider_config \
	oidc_discovery_ca_pem default_role jwt_supported_algs namespace_in_state unsupported_critical_cert_extensions; do
	get "config_$field" "auth/$jwt_mount/config" "$field"
done
foreign=
[ -z "$config_oidc_discovery_url" ] || [ "$config_oidc_discovery_url" = "$issuer" ] || foreign="$foreign oidc_discovery_url=$config_oidc_discovery_url"
[ -z "$config_bound_issuer" ] || [ "$config_bound_issuer" = "$issuer" ] || foreign="$foreign bound_issuer=$config_bound_issuer"
[ -z "$config_jwks_url" ] || foreign="$foreign jwks_url"
case $config_jwt_validation_pubkeys in '' | '[]') ;; *) foreign="$foreign jwt_validation_pubkeys" ;; esac
case $config_jwks_pairs in '' | '[]') ;; *) foreign="$foreign jwks_pairs" ;; esac
[ -z "$config_oidc_client_id" ] || foreign="$foreign oidc_client_id"
case $config_provider_config in '' | 'map[]') ;; *) foreign="$foreign provider_config" ;; esac
if [ -n "$foreign" ]; then
	$replace_config || die "auth/$jwt_mount/config is set up for something else:$foreign. Use a JWT mount of ShellSetu's own (--jwt-mount), or --replace-config to replace it"
	# Every other role on the mount will trust the new issuer instead: they must be named.
	get_list jwt_roles "auth/$jwt_mount/role"
	other_roles=$(printf '%s\n' "$jwt_roles" | grep -vxF -e "$role" -e "${group_role:-$role}" | sed '/^$/d' | LC_ALL=C sort | paste -s -d, - || true)
	named_roles=$(printf '%s' "$replace_roles" | tr ',' '\n' | sed '/^$/d' | LC_ALL=C sort -u | paste -s -d, -)
	if [ -n "$other_roles" ] && [ "$other_roles" != "$named_roles" ]; then
		say "auth/$jwt_mount/ has other roles, and after --replace-config they trust $issuer instead: $other_roles"
		die "name exactly those roles with --replace-config-roles $other_roles to go on"
	fi
	say "warning: --replace-config: replacing auth/$jwt_mount/config (it had:$foreign)${other_roles:+; the roles $other_roles now trust $issuer}"
fi

wanted_ca=
[ -z "$discovery_ca" ] || wanted_ca=$(cat "$discovery_ca")
config_args="oidc_discovery_url=$issuer bound_issuer=$issuer"
if [ -n "$foreign" ]; then
	write_config=true
elif [ "$config_oidc_discovery_url" = "$issuer" ] && [ "$config_bound_issuer" = "$issuer" ] && { [ -z "$discovery_ca" ] || [ "$config_oidc_discovery_ca_pem" = "$wanted_ca" ]; }; then
	write_config=false
else
	write_config=true
	# Kept from what is there: the fields this script does not own.
	algorithms=$(cli_list "$config_jwt_supported_algs")
	extensions=$(cli_list "$config_unsupported_critical_cert_extensions")
	[ -z "$config_default_role" ] || config_args="$config_args default_role=$config_default_role"
	[ -z "$algorithms" ] || config_args="$config_args jwt_supported_algs=$algorithms"
	[ -z "$config_namespace_in_state" ] || config_args="$config_args namespace_in_state=$config_namespace_in_state"
	[ -z "$extensions" ] || config_args="$config_args unsupported_critical_cert_extensions=$extensions"
	if [ -z "$discovery_ca" ] && [ -n "$config_oidc_discovery_ca_pem" ]; then
		discovery_ca=$(mktemp "${TMPDIR:-/tmp}/vaultssh-ca.XXXXXX")
		trap 'rm -f "$discovery_ca"' EXIT
		printf '%s\n' "$config_oidc_discovery_ca_pem" >"$discovery_ca"
	fi
fi
[ -z "$discovery_ca" ] || config_args="$config_args oidc_discovery_ca_pem=@$discovery_ca"
get ca_key "$ssh_mount/config/ca" public_key

# --- Changes ---

# 1. The SSH secrets engine, as a CA. An existing CA key is never replaced.
if [ -z "$ssh_type" ]; then
	run secrets enable -path="$ssh_mount" ssh
else
	say "SSH secrets engine at $ssh_mount/: present"
fi
if [ -n "$ca_key" ]; then
	say "SSH CA key at $ssh_mount/config/ca: present, kept"
else
	run write "$ssh_mount/config/ca" generate_signing_key=true key_type="$ca_key_type"
fi

# 2. The JWT auth method, trusting the issuer through its discovery document.
if [ -z "$jwt_type" ]; then
	run auth enable -path="$jwt_mount" jwt
else
	say "JWT auth method at auth/$jwt_mount/: present"
fi
if $write_config; then
	# shellcheck disable=SC2086 # config_args holds checked words without spaces
	run write "auth/$jwt_mount/config" $config_args
else
	say "auth/$jwt_mount/config: already trusts $issuer, unchanged"
fi

if $live && ! { $dry_run && [ -z "$jwt_type" ]; }; then
	get accessor "sys/auth/$jwt_mount" accessor
	matches "$accessor" '^[A-Za-z0-9_.-]+$' || die "unexpected accessor for auth/$jwt_mount"
else
	accessor='<accessor>'
	say "# <accessor> is what $cli read -field=accessor sys/auth/$jwt_mount answers once the method is enabled"
fi
template="{{identity.entity.aliases.$accessor.metadata.$metadata_key}}"

# Critical options: the role's defaults only. Vault replaces the defaults with whatever a request names, so a
# request that names critical_options could drop or widen source-address: the policy denies that parameter, and the
# role allows only an option no sshd knows (a certificate carrying it is refused everywhere).
critical_options=
[ -z "$source_address" ] || critical_options="\"source-address\": \"$source_address\""
no_critical_options="unknown-option-refused-by-sshd@shellsetu.invalid"

# ssh_role NAME PRINCIPALS: the templated SSH role. Its allowed and default principals are the same list, so a request
# can name only the person's own principal (and the group's, on the group role), and one that names none gets them.
ssh_role() {
	run_with "{
  \"key_type\": \"ca\",
  \"allow_user_certificates\": true,
  \"allow_host_certificates\": false,
  \"allowed_users_template\": true,
  \"default_user_template\": true,
  \"allowed_users\": \"$2\",
  \"default_user\": \"$2\",
  \"allow_empty_principals\": false,
  \"allow_user_key_ids\": false,
  \"key_id_format\": \"$key_id_format\",
  \"ttl\": \"$ttl\",
  \"max_ttl\": \"$max_ttl\",
  \"default_extensions\": {\"permit-pty\": \"\", \"permit-port-forwarding\": \"\"},
  \"allowed_extensions\": \"permit-pty,permit-port-forwarding\",
  \"default_critical_options\": {$critical_options},
  \"allowed_critical_options\": \"$no_critical_options\",
  \"algorithm_signer\": \"default\"
}" write "$ssh_mount/roles/$1" -
}

# write_policy NAME SIGNROLE: signing on that role, and revoking the login's own token (ShellSetu revokes it after
# every signing; the default policy allows that too, but this does not depend on it). The first line is the marker.
write_policy() {
	run_with "$marker sign a user certificate on $ssh_mount/roles/$2 (scripts/vaultssh/setup.sh)
path \"$ssh_mount/sign/$2\" {
  capabilities = [\"update\"]
  denied_parameters = {
    \"critical_options\" = []
  }
}
path \"auth/token/revoke-self\" {
  capabilities = [\"update\"]
}" policy write "$1" -
}

# jwt_role SLOT NAME EXTRA_BOUND_CLAIMS: written whole, every field that changes who may log in or what the token
# can do set explicitly, with what inspect_role kept.
jwt_role() {
	eval "policies=\$role${1}_policies alias_claim=\$role${1}_alias cidrs=\$role${1}_cidrs mappings=\$role${1}_mappings"
	bound="\"$claim\": [\"$claim_glob\"]"
	[ -z "$parties" ] || bound="$bound, \"azp\": $(json_list "$parties")"
	[ -z "$3" ] || bound="$bound, $3"
	run_with "{
  \"role_type\": \"jwt\",
  \"user_claim\": \"$alias_claim\",
  \"bound_audiences\": $(json_list "$audience"),
  \"bound_subject\": \"\",
  \"bound_claims_type\": \"glob\",
  \"bound_claims\": {$bound},
  \"claim_mappings\": {$mappings},
  \"groups_claim\": \"\",
  \"token_policies\": $(json_list "$policies"),
  \"token_no_default_policy\": false,
  \"token_ttl\": \"$token_ttl\",
  \"token_max_ttl\": \"$token_ttl\",
  \"token_explicit_max_ttl\": 0,
  \"token_period\": 0,
  \"token_num_uses\": 0,
  \"token_bound_cidrs\": $cidrs,
  \"token_type\": \"service\"
}" write "auth/$jwt_mount/role/$2" -
}

# 3. The person's own role.
ssh_role "$role" "$template"
write_policy "$policy" "$role"
jwt_role 1 "$role" ""

# 4. The group's role: the person's own principal plus the group's, for members only.
if [ -n "$group" ]; then
	ssh_role "$group_role" "$template,$group_principals"
	write_policy "$group_role" "$group_role"
	jwt_role 2 "$group_role" "\"$groups_claim\": [\"$group\"]"
fi

# --- What to configure next ---

$dry_run || get ca_key "$ssh_mount/config/ca" public_key
[ -n "$ca_key" ] || ca_key="<the CA public key: $cli read -field=public_key $ssh_mount/config/ca>"
address=${VAULT_ADDR:-${BAO_ADDR:-https://vault.example}}

echo "# ShellSetu relay settings (with the OIDC_* settings for $issuer):"
echo "VAULT_ADDR=$address"
[ "$product" = OpenBao ] && echo "CERT_ISSUER=openbao"
echo "VAULT_JWT_MOUNT=$jwt_mount"
echo "VAULT_JWT_ROLE=$role"
echo "VAULT_SSH_SIGN_PATH=$ssh_mount/sign/$role"
echo "# VAULT_SSH_PRINCIPALS must stay unset: the role gives each person their own principal."
if [ -n "$source_address" ]; then
	echo "# Certificates carry source-address $source_address: servers accept them only from there (the relay)."
else
	echo "# Certificates carry no source-address: they work from any address that reaches a server (--source-address)."
fi
echo "#"
echo "# The $claim claim must be one people cannot edit and that never holds a comma: Vault splits it, so a name"
echo "# \"mallory,root\" would get a certificate for both mallory and root (README.md)."
if [ -n "$group" ]; then
	echo
	echo "# Members of $group can get <own name>,$group_principals from the second pair. ShellSetu logs in with one"
	echo "# role, so only a relay configured with these uses it (see README.md):"
	echo "#   VAULT_JWT_ROLE=$group_role VAULT_SSH_SIGN_PATH=$ssh_mount/sign/$group_role"
fi
echo
echo "# The user CA public key (also unauthenticated at $address/v1/$ssh_mount/public_key):"
echo "$ca_key"
echo
echo "# On each SSH server: scripts/server-setup/setup.sh --vault $address$([ "$ssh_mount" = ssh ] || echo " --ssh-mount $ssh_mount")"
echo "# It trusts the key above (TrustedUserCAKeys) and keeps certificates out of root and the system accounts."
if [ "$claim" = email ]; then
	echo "# Principals are addresses: add --principals-dir, and list e.g. ada@$email_domain in /etc/ssh/auth_principals/ada."
else
	echo "# A certificate for ada logs in as the account ada. Set PermitRootLogin no as well."
fi
