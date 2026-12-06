// Builds web/src/suggest/catalogue.json: the commands, subcommands and options the terminal's autocomplete knows
// without asking the server. Run by hand when the list should change; the output is committed, and nothing of this
// runs in the page or in `npm run build`.
//
//   curl -sSLo /tmp/fig.tgz https://registry.npmjs.org/@withfig/autocomplete/-/autocomplete-2.692.3.tgz
//   node scripts/catalogue.mjs /tmp/fig.tgz > src/suggest/catalogue.json
//
// The tarball is checked against the sha512 integrity npm publishes for that version (INTEGRITY below) before
// anything in it is unpacked or imported; a different file stops the script.
//
// Most entries come from the completion specs Fig published (github.com/withfig/autocomplete, MIT licence; the npm
// package's own "license" field says ISC, its LICENSE file is the MIT licence below, which is what is reproduced).
// Only data is taken: names, descriptions, whether a command takes file names. Generators, scripts and every other
// function in a spec are dropped, so the page runs none of their code. Commands Fig has no spec for (journalctl,
// apt-get, dnf, ...) are written here by hand, under this repository's own terms.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";

/** `npm view @withfig/autocomplete@2.692.3 dist.integrity` */
const INTEGRITY = "sha512-zxN7K8W+qWGc2ejWksd92xwAyCZ0faHvnk3c7jUoWkkk5e5iQf3/4mOLheFvYLoUWR5a36571VJ1DdyxmAWJZA==";

const FIG = [
	"git", "docker", "docker-compose", "kubectl", "helm", "systemctl", "ls", "cd", "cat", "tail", "head", "less", "more", "grep", "find", "ps", "kill",
	"killall", "tar", "zip", "unzip", "ssh", "scp", "rsync", "curl", "wget", "apt", "mysql", "psql", "nginx", "vim", "vi", "nano", "cp", "mv", "rm",
	"mkdir", "rmdir", "touch", "chmod", "chown", "ln", "df", "du", "top", "htop", "uname", "id", "sudo", "su", "passwd", "crontab", "ping", "dig",
	"traceroute", "hostname", "date", "echo", "env", "export", "which", "whereis", "man", "file", "stat", "sort", "uniq", "wc", "cut", "tr", "sed",
	"xargs", "tee", "diff", "make", "npm", "node", "python3", "pip3", "go", "terraform", "ansible", "ansible-playbook", "podman", "screen", "tmux",
	"lsof", "mount", "lsblk", "fdisk", "pm2", "dpkg",
];

/** Commands Fig has no spec for, written by hand: the most used subcommands and options only. */
const EXTRA = [
	{ name: "journalctl", description: "Query the systemd journal", options: [["-u", "--unit", "Show messages of this unit"], ["-f", "--follow", "Show new messages as they arrive"], ["-n", "--lines", "Number of most recent lines"], ["-b", "--boot", "Messages of this boot"], ["-p", "--priority", "Filter by priority"], ["--since", "Messages since this time"], ["--until", "Messages until this time"], ["-e", "--pager-end", "Jump to the end"], ["-x", "--catalog", "Explain messages"], ["-k", "--dmesg", "Kernel messages only"], ["-o", "--output", "Output format"], ["--no-pager", "Do not pipe into a pager"], ["--disk-usage", "Disk space the journal uses"], ["--vacuum-size", "Shrink the journal to this size"], ["--vacuum-time", "Remove entries older than this"]] },
	{ name: "apt-get", description: "APT package handling", subcommands: [["update", "Refresh the package lists"], ["upgrade", "Upgrade installed packages"], ["dist-upgrade", "Upgrade, adding and removing packages as needed"], ["install", "Install packages"], ["remove", "Remove packages"], ["purge", "Remove packages and their configuration"], ["autoremove", "Remove packages nothing needs"], ["clean", "Clear the package cache"], ["source", "Download source packages"]], options: [["-y", "--yes", "Answer yes to every question"], ["-q", "--quiet", "Less output"], ["--no-install-recommends", "Skip recommended packages"], ["-s", "--simulate", "Only show what would happen"]] },
	{ name: "dnf", description: "Package manager of Fedora and RHEL", subcommands: [["install", "Install packages"], ["remove", "Remove packages"], ["upgrade", "Upgrade packages"], ["update", "Upgrade packages"], ["search", "Search package metadata"], ["info", "Describe packages"], ["list", "List packages"], ["provides", "Find what provides a file"], ["history", "Transaction history"], ["clean", "Remove cached data"], ["makecache", "Refresh the metadata cache"], ["repolist", "List repositories"], ["autoremove", "Remove unneeded packages"]], options: [["-y", "--assumeyes", "Answer yes to every question"], ["-q", "--quiet", "Less output"], ["--enablerepo", "Enable a repository"], ["--disablerepo", "Disable a repository"]] },
	{ name: "yum", description: "Package manager of RHEL and CentOS", subcommands: [["install", "Install packages"], ["remove", "Remove packages"], ["update", "Update packages"], ["search", "Search packages"], ["info", "Describe packages"], ["list", "List packages"], ["provides", "Find what provides a file"], ["clean", "Remove cached data"], ["makecache", "Refresh the metadata cache"], ["repolist", "List repositories"], ["history", "Transaction history"]], options: [["-y", "--assumeyes", "Answer yes to every question"], ["-q", "--quiet", "Less output"], ["--enablerepo", "Enable a repository"]] },
	{ name: "redis-cli", description: "Redis command line client", options: [["-h", "Server host name"], ["-p", "Server port"], ["-a", "Password"], ["-n", "Database number"], ["--scan", "List keys with SCAN"], ["--pattern", "Pattern for --scan"], ["--latency", "Measure latency"], ["--bigkeys", "Find big keys"], ["--stat", "Rolling statistics"], ["--raw", "Raw output"], ["-u", "Server URI"]] },
	{ name: "service", description: "Run a System V init script", files: false, options: [["--status-all", "Status of every service"]] },
	{ name: "ip", description: "Show and change routing, devices and tunnels", subcommands: [["addr", "Protocol addresses"], ["address", "Protocol addresses"], ["link", "Network devices"], ["route", "Routing table"], ["neigh", "Neighbour table"], ["rule", "Routing policy"], ["netns", "Network namespaces"], ["monitor", "Watch for changes"]], options: [["-4", "IPv4 only"], ["-6", "IPv6 only"], ["-br", "-brief", "Brief output"], ["-c", "-color", "Coloured output"], ["-s", "-stats", "Statistics"]] },
	{ name: "ss", description: "Socket statistics", options: [["-t", "--tcp", "TCP sockets"], ["-u", "--udp", "UDP sockets"], ["-l", "--listening", "Listening sockets"], ["-n", "--numeric", "Do not resolve names"], ["-p", "--processes", "Process using the socket"], ["-a", "--all", "All sockets"], ["-s", "--summary", "Summary"]] },
	{ name: "netstat", description: "Network connections and statistics", options: [["-t", "--tcp", "TCP"], ["-u", "--udp", "UDP"], ["-l", "--listening", "Listening sockets"], ["-n", "--numeric", "Do not resolve names"], ["-p", "--program", "Program using the socket"], ["-r", "--route", "Routing table"], ["-a", "--all", "All sockets"]] },
	{ name: "free", description: "Memory in use and free", options: [["-h", "--human", "Human-readable sizes"], ["-m", "--mebi", "Mebibytes"], ["-g", "--gibi", "Gibibytes"], ["-s", "--seconds", "Repeat every N seconds"], ["-t", "--total", "Add a total line"]] },
	{ name: "whoami", description: "Print the effective user name" },
	{ name: "useradd", description: "Create a user", options: [["-m", "--create-home", "Create the home directory"], ["-s", "--shell", "Login shell"], ["-G", "--groups", "Supplementary groups"], ["-g", "--gid", "Primary group"], ["-u", "--uid", "User ID"], ["-d", "--home-dir", "Home directory"], ["-r", "--system", "System account"], ["-c", "--comment", "Comment (full name)"]] },
	{ name: "usermod", description: "Change a user account", options: [["-aG", "Add to supplementary groups"], ["-G", "--groups", "Supplementary groups"], ["-s", "--shell", "Login shell"], ["-L", "--lock", "Lock the password"], ["-U", "--unlock", "Unlock the password"], ["-d", "--home", "Home directory"], ["-l", "--login", "New login name"]] },
	{ name: "userdel", description: "Delete a user", options: [["-r", "--remove", "Remove the home directory and mail"], ["-f", "--force", "Even when logged in"]] },
	{ name: "groupadd", description: "Create a group", options: [["-g", "--gid", "Group ID"], ["-r", "--system", "System group"]] },
	{ name: "chgrp", description: "Change group ownership", files: true, options: [["-R", "--recursive", "Recursively"], ["-v", "--verbose", "Report every file"], ["-h", "--no-dereference", "Change symlinks themselves"]] },
	{ name: "gzip", description: "Compress files", files: true, options: [["-d", "--decompress", "Decompress"], ["-k", "--keep", "Keep the input files"], ["-c", "--stdout", "Write to standard output"], ["-r", "--recursive", "Recursively"], ["-9", "--best", "Best compression"], ["-1", "--fast", "Fastest compression"], ["-l", "--list", "List compressed files"], ["-t", "--test", "Test integrity"]] },
	{ name: "gunzip", description: "Decompress files", files: true, options: [["-k", "--keep", "Keep the input files"], ["-c", "--stdout", "Write to standard output"], ["-r", "--recursive", "Recursively"], ["-t", "--test", "Test integrity"]] },
	{ name: "zcat", description: "Print compressed files", files: true },
	{ name: "awk", description: "Pattern scanning and processing", files: true, options: [["-F", "Field separator"], ["-v", "Assign a variable"], ["-f", "Program file"]] },
	{ name: "watch", description: "Run a command repeatedly", options: [["-n", "--interval", "Seconds between runs"], ["-d", "--differences", "Highlight changes"], ["-t", "--no-title", "No header"], ["-e", "--errexit", "Stop on an error"]] },
	{ name: "dmesg", description: "Kernel ring buffer", options: [["-T", "--ctime", "Human-readable timestamps"], ["-w", "--follow", "Wait for new messages"], ["-H", "--human", "Human-readable output"], ["-l", "--level", "Filter by level"], ["-c", "--read-clear", "Read and clear"]] },
	{ name: "ufw", description: "Uncomplicated firewall", subcommands: [["status", "Firewall status"], ["enable", "Turn the firewall on"], ["disable", "Turn the firewall off"], ["allow", "Allow traffic"], ["deny", "Deny traffic"], ["reject", "Reject traffic"], ["limit", "Rate-limit connections"], ["delete", "Delete a rule"], ["reload", "Reload the rules"], ["reset", "Reset to defaults"], ["app", "Application profiles"]] },
	{ name: "firewall-cmd", description: "firewalld command line client", options: [["--state", "Whether firewalld runs"], ["--reload", "Reload the permanent rules"], ["--list-all", "Everything of a zone"], ["--get-zones", "Zones"], ["--get-active-zones", "Active zones"], ["--zone", "Zone to act on"], ["--add-service", "Allow a service"], ["--remove-service", "Remove a service"], ["--add-port", "Allow a port"], ["--remove-port", "Remove a port"], ["--permanent", "Change the permanent configuration"]] },
	{ name: "iptables", description: "IPv4 packet filter administration", options: [["-L", "--list", "List rules"], ["-n", "--numeric", "Numeric output"], ["-v", "--verbose", "Verbose output"], ["-A", "--append", "Append a rule"], ["-D", "--delete", "Delete a rule"], ["-I", "--insert", "Insert a rule"], ["-F", "--flush", "Delete every rule"], ["-t", "--table", "Table to act on"], ["-S", "--list-rules", "Rules as commands"]] },
	{ name: "openssl", description: "OpenSSL command line tool", subcommands: [["x509", "Certificate display and signing"], ["req", "Certificate requests"], ["genrsa", "Generate an RSA key"], ["genpkey", "Generate a private key"], ["rsa", "RSA key processing"], ["s_client", "TLS client"], ["verify", "Verify certificates"], ["dgst", "Message digests"], ["enc", "Encryption"], ["rand", "Random bytes"], ["version", "Version"]] },
	{ name: "certbot", description: "Let's Encrypt client", subcommands: [["certonly", "Obtain a certificate"], ["renew", "Renew certificates"], ["certificates", "List certificates"], ["revoke", "Revoke a certificate"], ["delete", "Delete a certificate"]], options: [["--nginx", "Use the nginx plugin"], ["--apache", "Use the Apache plugin"], ["--standalone", "Run a temporary web server"], ["-d", "--domains", "Domain names"], ["--dry-run", "Test without saving"]] },
	{ name: "hostnamectl", description: "Query or change the host name", subcommands: [["status", "Show the host name"], ["set-hostname", "Set the host name"]] },
	{ name: "timedatectl", description: "Query or change the clock", subcommands: [["status", "Show the time settings"], ["set-timezone", "Set the time zone"], ["list-timezones", "List time zones"], ["set-ntp", "Turn NTP on or off"], ["set-time", "Set the clock"]] },
	{ name: "umount", description: "Unmount file systems", files: true, options: [["-l", "--lazy", "Lazy unmount"], ["-f", "--force", "Force"], ["-a", "--all", "Everything in /etc/mtab"]] },
	{ name: "rpm", description: "RPM package manager", options: [["-qa", "List every installed package"], ["-qi", "Describe a package"], ["-ql", "Files of a package"], ["-qf", "Package owning a file"], ["-ivh", "Install with progress"], ["-Uvh", "Upgrade with progress"], ["-e", "--erase", "Remove a package"]] },
	{ name: "snap", description: "Manage snap packages", subcommands: [["install", "Install snaps"], ["remove", "Remove snaps"], ["list", "List installed snaps"], ["refresh", "Update snaps"], ["info", "Describe snaps"], ["find", "Search the store"], ["services", "Services of snaps"]] },
	{ name: "history", description: "Shell command history", options: [["-c", "Clear the history"], ["-d", "Delete one entry"], ["-w", "Write the history file"]] },
];

const MAX_DESCRIPTION = 64;
const MAX_OPTIONS = 80;
const MAX_SUBCOMMANDS = 160;

// A few specs write an option with an en or em dash where "-" is meant; a name with a glob character would be typed
// into a shell as a pattern, so it is left out.
const names = value =>
	(Array.isArray(value) ? value : [value])
		.filter(name => typeof name === "string")
		.map(name => name.replace(/^[\u2013\u2014]/, "-"))
		.filter(name => name.length > 0 && name.length <= 64 && !/[\s?*[\]]/.test(name));

function description(value) {
	if (typeof value !== "string") return undefined;
	const line = value.replace(/\s+/g, " ").trim();
	return line.length > MAX_DESCRIPTION ? `${line.slice(0, MAX_DESCRIPTION - 1)}…` : line || undefined;
}

function takesFiles(args) {
	return (Array.isArray(args) ? args : [args]).some(arg => {
		const template = arg && typeof arg === "object" ? arg.template : undefined;
		return (Array.isArray(template) ? template : [template]).some(kind => kind === "filepaths" || kind === "folders");
	});
}

function option(raw) {
	const n = names(raw?.name);
	if (n.length === 0 || raw.hidden) return null;
	const entry = { n };
	const d = description(raw.description);
	if (d) entry.d = d;
	if (raw.isPersistent) entry.p = 1;
	return entry;
}

/** One node of a spec: names, description, options and, `depth` levels down, subcommands. */
function node(raw, depth) {
	const n = names(raw?.name);
	if (n.length === 0 || raw.hidden) return null;
	const entry = { n };
	const d = description(raw.description);
	if (d) entry.d = d;
	if (takesFiles(raw.args)) entry.f = 1;
	const options = depth > 0 && Array.isArray(raw.options) ? raw.options.map(option).filter(Boolean).slice(0, MAX_OPTIONS) : [];
	if (options.length) entry.o = options;
	if (depth > 0 && Array.isArray(raw.subcommands)) {
		const subcommands = raw.subcommands.map(sub => node(sub, depth - 1)).filter(Boolean).slice(0, MAX_SUBCOMMANDS);
		if (subcommands.length) entry.s = subcommands;
	}
	return entry;
}

function handWritten(spec) {
	const entry = { n: [spec.name], d: spec.description };
	if (spec.files) entry.f = 1;
	if (spec.options) entry.o = spec.options.map(parts => ({ n: parts.slice(0, -1), d: parts.at(-1) }));
	if (spec.subcommands) entry.s = spec.subcommands.map(([name, d]) => ({ n: [name], d }));
	return entry;
}

const [tarball] = process.argv.slice(2);
if (!tarball) {
	console.error("usage: node scripts/catalogue.mjs <@withfig/autocomplete-2.692.3.tgz>");
	process.exit(2);
}
const integrity = `sha512-${createHash("sha512").update(readFileSync(tarball)).digest("base64")}`;
if (integrity !== INTEGRITY) {
	console.error(`catalogue: ${tarball} is not the published package (${integrity})`);
	process.exit(1);
}
const unpacked = mkdtempSync(path.join(tmpdir(), "fig-"));
execFileSync("/usr/bin/tar", ["-xzf", tarball, "-C", unpacked]);
const build = path.join(unpacked, "package", "build");
const licence = readFileSync(path.join(build, "..", "LICENSE"), "utf8").trim();
const version = JSON.parse(readFileSync(path.join(build, "..", "package.json"), "utf8")).version;
const commands = [];
for (const name of FIG) {
	const spec = (await import(pathToFileURL(path.join(build, `${name}.js`)).href)).default;
	const entry = node(spec, 2);
	if (entry) commands.push(entry);
}
for (const spec of EXTRA) commands.push(handWritten(spec));
commands.sort((a, b) => a.n[0].localeCompare(b.n[0]));
const notice = `Generated by web/scripts/catalogue.mjs. Most entries: data from the completion specs of github.com/withfig/autocomplete (npm @withfig/autocomplete ${version}), under this licence: ${licence}`;
process.stdout.write(JSON.stringify({ notice, commands }) + "\n");
