import { describe, expect, it } from "vitest";
import { detectPasswordPrompt, folderFromPrompt, isShellPrompt } from "./prompt";

describe("detectPasswordPrompt", () => {
	it.each([
		["[sudo] password for alice: ", "[sudo] password for alice:"],
		["[sudo] password for deploy-user:", "[sudo] password for deploy-user:"],
		["Password: ", "Password:"],
		["password:", "password:"],
		["PASSWORD:", "PASSWORD:"],
		["New password: ", "New password:"],
		["Retype new password: ", "Retype new password:"],
		["Current password: ", "Current password:"],
		["(current) UNIX password: ", "(current) UNIX password:"],
		["alice@db-1's password: ", "alice@db-1's password:"],
		["Password for alice@EXAMPLE.COM: ", "Password for alice@EXAMPLE.COM:"],
		["Password for 'https://alice@git.example.com': ", "Password for 'https://alice@git.example.com':"],
		["Enter passphrase for key '/home/alice/.ssh/id_ed25519': ", "Enter passphrase for key '/home/alice/.ssh/id_ed25519':"],
		["Enter passphrase for /root/.ssh/id_rsa:", "Enter passphrase for /root/.ssh/id_rsa:"],
		["Enter passphrase: ", "Enter passphrase:"],
		["Passphrase:", "Passphrase:"],
		["   Password:   ", "Password:"],
	])("offers for %j", (line, prompt) => {
		expect(detectPasswordPrompt(line)).toBe(prompt);
	});

	it.each([
		"",
		"$ ",
		"root@web-1:~# ",
		"Password changed.",
		"Password: changed successfully",
		"passwd: password updated successfully",
		"Last password change: Jan 01, 2026",
		"Enter new UNIX username:",
		"Verification code: ",
		"Enter file in which to save the key (/root/.ssh/id_ed25519): ",
		"mypassword:",
		"Username for 'https://git.example.com': ",
		"echo password: is the word",
		"Passphrases:",
		"Do you want to continue? [Y/n] ",
	])("does not offer for %j", line => {
		expect(detectPasswordPrompt(line)).toBeNull();
	});

	it.each(["Enter PEM pass phrase:", "Enter pass phrase for server.key: ", "Verifying - Enter PEM pass phrase:"])("offers at openssl's %j", line => {
		expect(detectPasswordPrompt(line)).toBe(line.trim());
	});

	it("does not offer when something follows the cursor on the line", () => {
		expect(detectPasswordPrompt("Password: ", "x")).toBeNull();
		expect(detectPasswordPrompt("Password: ", "   ")).toBe("Password:");
	});

	it("looks only at the end of a very long line, and quickly", () => {
		const long = "x".repeat(100000);
		const started = performance.now();
		expect(detectPasswordPrompt(`${long} password for ${long}`)).toBeNull();
		expect(detectPasswordPrompt(`${long}[sudo] password for root: `)).toBe(`${long}[sudo] password for root:`);
		expect(performance.now() - started).toBeLessThan(50);
	});
});

describe("isShellPrompt", () => {
	it.each(["devsshd$ ", "root@web-1:~# ", "[alice@db-1 log]$ ", "alice@mac ~ % ", "❯ ", "➜  src ", "bash-5.2$ ", "PS C:\\> ", "~/src (main) » "])("is a shell: %j", prompt => {
		expect(isShellPrompt(prompt)).toBe(true);
	});

	it.each(["", "  ", ">>> ", "... ", "mysql> ", "MariaDB [shop]> ", "postgres=# ", "postgres-# ", "shop=> ", "127.0.0.1:6379> ", "127.0.0.1:6379[2]> ", "irb(main):001:0> ", "In [3]: ", "sftp> ", "(gdb) ", "> ", "sqlite> ", "mongo> ", "ftp> ", "[sudo] password for root: ", "Continue? [y/N] "])("is not a shell: %j", prompt => {
		expect(isShellPrompt(prompt)).toBe(false);
	});
});

describe("folderFromPrompt", () => {
	it("reads only the end of a very long line, so a screen full of it cannot freeze the page", () => {
		const long = ":/".repeat(500000) + "$";
		const started = performance.now();
		expect(folderFromPrompt(long)).toBe(folderFromPrompt(long.slice(-1100)));
		expect(performance.now() - started).toBeLessThan(50);
	});

	it.each([
		["root@web-1:~# ", "~"],
		["alice@web-1:~/src/app$ ", "~/src/app"],
		["web-1:/var/log# ", "/var/log"],
		["devsshd$ ", null],
		["[alice@db-1 log]$ ", null],
	])("%j → %j", (prompt, folder) => expect(folderFromPrompt(prompt)).toBe(folder));
});
