#!/bin/sh
# release-notes.sh VERSION [CHANGELOG]: print the section of CHANGELOG.md (default) for VERSION (1.2.3 or 1.2.3-rc.1,
# with or without a leading v): the lines under the heading "## VERSION", up to the next "## " heading. It fails when
# the file has no such heading or the section has no text, so that a release is never cut without its notes
# (.github/workflows/release.yml runs it before creating a tag, and GoReleaser publishes its output as the release body).
set -eu

version=${1:?usage: release-notes.sh VERSION [CHANGELOG]}
version=${version#v}
changelog=${2:-CHANGELOG.md}

if [ ! -f "$changelog" ]; then
	echo "release-notes: $changelog not found" >&2
	exit 1
fi

notes=$(awk -v heading="## $version" '
	$0 == heading { found = 1; next }
	found && /^## / { exit }
	found { print }
' "$changelog")

if [ -z "$(printf '%s' "$notes" | tr -d '[:space:]')" ]; then
	echo "release-notes: $changelog has no section \"## $version\" with text; add the release notes first" >&2
	exit 1
fi

printf '%s\n' "$notes"
