#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/suite"
cp pontamanager/lib/*.py tests/test*.py "$tmp/suite/"
ln -s "$PWD/pontamanager" "$tmp/pontamanager"
export PONTA_ROOT="$PWD"
cd "$tmp/suite"
python3 -m unittest discover -q
