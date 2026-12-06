/** Random numbers from the browser's cryptographic generator: for ids that must not repeat, and for jitter. */

/**
 * An integer in [0, max), every value equally likely. Drawn by rejection sampling: a 32-bit value from the top of the
 * range that would favour the low results (because 2^32 is not a multiple of max) is thrown away and drawn again.
 */
export function randomInt(max: number): number {
	if (!Number.isInteger(max) || max < 1 || max > 2 ** 32) throw new RangeError(`randomInt: max must be an integer in [1, 2^32], got ${max}`);
	const limit = 2 ** 32 - (2 ** 32 % max);
	const buffer = new Uint32Array(1);
	for (;;) {
		crypto.getRandomValues(buffer);
		if (buffer[0] < limit) return buffer[0] % max;
	}
}

/** A number in [0, 1), like Math.random() but not predictable: 53 random bits, the precision of a double. */
export function randomFraction(): number {
	const [high, low] = crypto.getRandomValues(new Uint32Array(2));
	return ((high >>> 5) * 2 ** 26 + (low >>> 6)) / 2 ** 53;
}

const ALPHABET = "0123456789abcdefghijklmnopqrstuvwxyz";

/** `length` random characters of 0-9 and a-z, each equally likely. */
export function randomToken(length: number): string {
	let token = "";
	for (let i = 0; i < length; i++) token += ALPHABET[randomInt(ALPHABET.length)];
	return token;
}
