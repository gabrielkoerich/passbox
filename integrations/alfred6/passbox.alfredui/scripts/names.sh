#!/bin/bash
# Lists the secret names in the window. `back` redraws them from the UI variable, so it needs no fingerprint
set -u
# shellcheck source-path=SCRIPTDIR source=common.sh
. "$(dirname "$0")/common.sh"

if [ "${1:-}" = back ]; then
  # ⎋ on the names closes the window, and on a secret's fields it returns to the names
  if [ "${mode:-names}" != fields ]; then
    printf '{"finish":{}}\n'
    exit 0
  fi
  names=${names:-}
elif ! names=$("$passbox" ls 2>"$err"); then
  show names "" "$(row error "" "" "passbox ls failed" "$(tr '\n' ' ' <"$err")")" "⌘R tries again"
  exit 0
fi

show_names "$names"
