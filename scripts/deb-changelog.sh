#!/usr/bin/env bash
# Print a Debian changelog made from the entries of a Keep a Changelog file,
# starting at the entry for the version being packaged. That entry takes
# <build-date> when its heading carries no date; older entries without a date
# are left out.
#
# Usage: scripts/deb-changelog.sh <CHANGELOG.md> <version> <package-version> <maintainer> [<build-date YYYY-MM-DD>]
set -euo pipefail
if [ $# -lt 4 ] || [ $# -gt 5 ]; then
  echo "usage: $0 <CHANGELOG.md> <version> <package-version> <maintainer> [<build-date YYYY-MM-DD>]" >&2
  exit 2
fi
awk -v want="$2" -v debver="$3" -v maint="$4" -v file="$1" -v today="${5:-}" '
function rfc_date(iso,    p, y, m, d, t, dow) {
  split(iso, p, "-")
  y = p[1] + 0; m = p[2] + 0; d = p[3] + 0
  split("0 3 2 5 0 3 5 1 4 6 2 4", t, " ")
  if (m < 3) y--
  dow = (y + int(y / 4) - int(y / 100) + int(y / 400) + t[m] + d) % 7
  split("Sun Mon Tue Wed Thu Fri Sat", days, " ")
  split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", months, " ")
  return sprintf("%s, %02d %s %s 00:00:00 +0000", days[dow + 1], d, months[m], p[1])
}
function flush() {
  if (ver == "") return
  if (items == 0) {
    if (ver == want) empty = 1
  } else if (found && date == "" && ver == want && today == "") {
    undated = 1
  } else if (found && (date != "" || ver == want)) {
    if (date == "") date = today
    # Concatenation, not sprintf: mawk limits a sprintf result to 8192 bytes.
    out = out "arca-firewall (" (ver == want ? debver : ver) ") unstable; urgency=medium\n" body \
      "\n -- " maint "  " rfc_date(date) "\n\n"
  }
  ver = ""
}
/^## / {
  flush()
  if (match($0, /^## \[?v?[0-9][^] ]*\]? - [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]/)) {
    line = substr($0, 4, RLENGTH - 3)
    date = substr(line, length(line) - 9)
    ver = substr(line, 1, length(line) - 13)
    gsub(/\[|\]/, "", ver)
    sub(/^v/, "", ver)
    if (ver == want) found = 1
    body = ""
    items = 0
  } else if (match($0, /^## \[?v?[0-9][^] ]*\]?[ \t]*$/)) {
    ver = substr($0, 4)
    gsub(/\[|\]|[ \t]/, "", ver)
    sub(/^v/, "", ver)
    date = ""
    if (ver == want) found = 1
    body = ""
    items = 0
  }
  next
}
ver == "" || /^[ \t]*$/ || /^\[[^]]*\]: / { next }
/^### / { body = body "\n  [ " substr($0, 5) " ]\n"; next }
/^[-*] / {
  if (body == "") body = "\n"
  body = body "  * " substr($0, 3) "\n"
  items++
  next
}
{
  sub(/^[ \t]+/, "")
  body = body "    " $0 "\n"
}
END {
  flush()
  if (!found) {
    printf "error: %s has no entry for version %s; add a \"## [%s] - YYYY-MM-DD\" section\n", file, want, want > "/dev/stderr"
    exit 1
  }
  if (undated) {
    printf "error: the %s entry for version %s has no date and no build date was given\n", file, want > "/dev/stderr"
    exit 1
  }
  if (empty) {
    printf "error: the %s entry for version %s lists no changes\n", file, want > "/dev/stderr"
    exit 1
  }
  ORS = ""
  print out
}' "$1"
