#!/usr/bin/env bash

printf "======= DIFF CHECK =======\n"
diff_output=$(git diff --check "$@")

if [ -z "$diff_output" ]; then
    echo "[INFO] ERROR NOT FOUND."
else
    echo "[INFO] ERROR DIFF FOUND:"
    echo "$diff_output"
fi

printf "======= DIFF %s =======\n" "$*"
git diff -- "$@"

printf "\n======= END DIFF CHECK =======\n"
