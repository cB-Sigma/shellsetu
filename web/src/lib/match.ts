/** Every query word must appear in the text; matches at the start of the title rank first. */
export function matchScore(query: string, title: string, subtitle = ""): number {
	const words = query.toLowerCase().split(/\s+/).filter(Boolean);
	if (words.length === 0) return 1;
	const name = title.toLowerCase();
	const text = `${name} ${subtitle.toLowerCase()}`;
	let score = 0;
	for (const word of words) {
		const at = text.indexOf(word);
		if (at < 0) return 0;
		score += wordScore(name, word);
	}
	return score;
}

/** A word that is in the text: at the start of the title, elsewhere in it, or only in the subtitle. */
function wordScore(name: string, word: string): number {
	if (name.startsWith(word)) return 4;
	return name.includes(word) ? 2 : 1;
}
