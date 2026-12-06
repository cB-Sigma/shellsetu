/** Random numbers from the browser's cryptographic generator: for ids that must not repeat, and for jitter. */

/** A number in [0, 1), like Math.random() but not predictable. */
export function randomFraction(): number {
	const [value] = crypto.getRandomValues(new Uint32Array(1));
	return value / 2 ** 32;
}

const ALPHABET = "0123456789abcdefghijklmnopqrstuvwxyz";

/** `length` random characters of 0-9 and a-z. */
export function randomToken(length: number): string {
	let token = "";
	for (let i = 0; i < length; i++) token += ALPHABET[Math.floor(randomFraction() * ALPHABET.length)];
	return token;
}
