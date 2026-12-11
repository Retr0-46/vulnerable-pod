#!/bin/sh
set -eu

test_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
project="filebox-tests-$$"

compose() {
    docker compose --project-name "$project" --file "$test_dir/compose.yaml" "$@"
}

cleanup() {
    compose down --volumes --rmi local
}

trap cleanup EXIT
compose run --rm --no-deps safe-path-tests
compose up --build --exit-code-from tests
