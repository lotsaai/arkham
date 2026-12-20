#!/usr/bin/env bash

exec awk '
  FNR == 1 { prev = "" }
  /^[[:space:]]*pub mod / && prev !~ /^[[:space:]]*\/\/([^\/!]|$)/ {
    print FILENAME ":" FNR ": pub mod without a justification comment"
    bad = 1
  }
  { prev = $0 }
  END { exit bad }
' "$@"
