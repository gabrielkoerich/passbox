#!/bin/bash
# Alfred Script Filter: one item per name from list.sh. Alfred does the fuzzy matching, so this runs once
set -u

quote() {
  local s=${1//\\/\\\\}
  s=${s//\"/\\\"}
  s=${s//$'\n'/\\n}
  s=${s//$'\r'/\\r}
  s=${s//$'\t'/\\t}
  printf '"%s"' "$s"
}

if [ -n "${error:-}" ]; then
  printf '{"items":[{"title":"passbox ls failed","subtitle":%s,"valid":false}]}\n' "$(quote "$error")"
  exit 0
fi

items=""
while IFS= read -r name; do
  [ -n "$name" ] || continue
  n=$(quote "$name")
  # Alfred matches from the start of a word and reads apps/cryptomator as one word, so punctuation becomes spaces
  m=$(quote "$name ${name//[[:punct:]]/ }")
  items+="${items:+,}{\"uid\":$n,\"title\":$n,\"arg\":$n,\"autocomplete\":$n,\"match\":$m,"
  items+="\"subtitle\":\"⏎ shows its fields, ⌘⏎ copies the password\","
  items+="\"mods\":{\"cmd\":{\"arg\":$n,\"subtitle\":\"Copy the password\"}}}"
done <<<"${names:-}"

printf '{"items":[%s]}\n' "$items"
