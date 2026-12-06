/**
 * The ShellSetu mark: a bridge arc ("setu") over a shell prompt, in a rounded square. Theme tokens colour it, so it
 * follows the light and dark themes. Inline SVG; the repository holds no image files. web/index.html has the same
 * drawing as the favicon.
 */
export function Mark({ size = 22 }: Readonly<{ size?: number }>) {
	return (
		<svg width={size} height={size} viewBox="0 0 32 32" aria-hidden="true">
			<rect width="32" height="32" rx="8" fill="var(--accent)" />
			<g fill="none" stroke="var(--on-accent)" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round">
				<path d="M6 14.5Q16 4.5 26 14.5" />
				<path d="M10 17.5l4.25 3.25L10 24" />
				<path d="M17.5 24h5" />
			</g>
		</svg>
	);
}
