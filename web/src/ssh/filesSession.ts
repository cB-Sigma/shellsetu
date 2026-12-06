/**
 * One Files tab: the host's files over SFTP on a connection of their own, with the state machine every tab has
 * (base.ts). The connection starts no shell: nothing runs on the server that the person does not see.
 */
import { BaseSession, type ConnectionShape } from "./base";

export class FilesSession extends BaseSession {
	readonly kind = "files";

	protected connectionShape(): ConnectionShape {
		return { shell: false, cols: 0, rows: 0 };
	}

	protected showBanner(): void {
		// A file browser has nowhere to print the server's banner.
	}

	protected receive(): void {
		// Without a shell there is no output.
	}

	protected ready(): void {
		// The file browser lists as soon as it sees the tab connected (FilesPanel).
	}

	protected connectionGone(): void {
		// Nothing is kept per connection: SFTP is asked for again when it is needed.
	}

	/** The keyboard goes to the file list of this tab's pane, once there is one. */
	focus(): void {
		document.getElementById(`pane-${this.id}`)?.querySelector<HTMLElement>(".filelist-body")?.focus();
	}
}
