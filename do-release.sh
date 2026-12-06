#!/usr/bin/env bash
set -euo pipefail

if [ $# -ne 1 ]; then
    echo "Usage: $0 vX.Y.Z" >&2
    exit 1
fi

new_version=$1
version_only=${new_version#*v}

cd "$(dirname "$0")"

if [ -n "$(git status -s)" ]; then
    echo "Uncommitted changes, aborting" >&2
    exit 1
fi

echo -e "\n* Updating Cargo.toml..."
# Only the [package] version (first match); do not touch dependency version pins.
sed -i '0,/^version = "/s|^version = ".*"|version = "'"$version_only"'"|' Cargo.toml

echo -e "\n* Building and testing..."
cargo test --release

echo -e "\n* Committing changes..."
git commit -a -m "Prepare for version $new_version"
git push

echo -e "\n* Creating a git tag..."
git tag -a "$new_version" -m "Version $new_version"
git push origin "$new_version"
