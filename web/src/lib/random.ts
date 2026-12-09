/** Random numbers from the browser's cryptographic generator: for ids that must not repeat, and for jitter. */

/**
 * An integer in [0, max), every value equally likely. Drawn by rejection sampling: a 32-bit value is cut to the bits
 * that max - 1 needs, and one that is still max or more is thrown away and drawn again (at most half the draws).
 */
export function randomInt(max: number): number {
	if (!Number.isInteger(max) || max < 1 || max > 2 ** 32) throw new RangeError(`randomInt: max must be an integer in [1, 2^32], got ${max}`);
	const mask = bitsFor(max - 1);
	const buffer = new Uint32Array(1);
	for (;;) {
		crypto.getRandomValues(buffer);
		const value = (buffer[0] & mask) >>> 0;
		if (value < max) return value;
	}
}

/** The smallest all-ones mask (2^k - 1) that covers n, for n in [0, 2^32). */
function bitsFor(n: number): number {
	let mask = n;
	for (const shift of [1, 2, 4, 8, 16]) mask |= mask >>> shift;
	return mask >>> 0;
}

/**
 * A number in [0, 1), like Math.random() but not predictable: 52 random bits, written straight into the fraction of
 * a double in [1, 2) (exponent bits fixed, no arithmetic on the random bits), less 1.
 */
export function randomFraction(): number {
	const bytes = crypto.getRandomValues(new Uint8Array(8));
	bytes[0] = 0x3f;
	bytes[1] = 0xf0 | (bytes[1] & 0x0f);
	return new DataView(bytes.buffer).getFloat64(0) - 1;
}

const ALPHABET = "0123456789abcdefghijklmnopqrstuvwxyz";

/** `length` random characters of 0-9 and a-z, each equally likely. */
export function randomToken(length: number): string {
	let token = "";
	for (let i = 0; i < length; i++) token += ALPHABET[randomInt(ALPHABET.length)];
	return token;
}
