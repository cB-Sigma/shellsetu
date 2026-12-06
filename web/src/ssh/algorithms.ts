/** How a connection's agreed algorithms are put to the person: post-quantum or classical, and what was agreed. */
import type { SSHAlgorithms, SSHDirection } from "./api";

/** The short mark: "Post-quantum" for a hybrid post-quantum key exchange, "Classical" otherwise. */
export function keyExchangeMark(algorithms: SSHAlgorithms): string {
	return algorithms.postQuantum ? "Post-quantum" : "Classical";
}

function direction({ cipher, mac }: SSHDirection): string {
	return mac ? `${cipher} with ${mac}` : cipher;
}

/** Everything the handshake agreed on, one fact per line, for the mark's tooltip. */
export function algorithmsSummary(algorithms: SSHAlgorithms): string {
	const meaning = algorithms.postQuantum
		? "post-quantum: a recording of this session can't be decrypted later by a quantum computer"
		: "classical: a recording of this session could be decrypted by a future quantum computer";
	const send = direction(algorithms.clientToServer);
	const receive = direction(algorithms.serverToClient);
	const ciphers = send === receive ? `Cipher: ${send}` : `Ciphers: ${send} (to the server), ${receive} (from it)`;
	return [`Key exchange: ${algorithms.keyExchange} (${meaning})`, `Host key: ${algorithms.hostKey}`, ciphers].join("\n");
}
