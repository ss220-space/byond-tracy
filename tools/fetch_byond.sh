#!/usr/bin/env bash
# Download a BYOND Linux build from byond.com and extract its libbyond.so.
#
# Usage: tools/fetch_byond.sh <major.minor> [out_dir]
#   tools/fetch_byond.sh 516.1689            -> ./byond-516.1689/libbyond.so
#   tools/fetch_byond.sh 516.1689 /tmp/b1689 -> /tmp/b1689/libbyond.so
#
# The zip is downloaded into a temporary directory that is removed on exit;
# only libbyond.so is kept. Prints the path and sha256 of the extracted file.
set -euo pipefail

if [[ $# -lt 1 || $# -gt 2 ]]; then
	echo "usage: $0 <major.minor> [out_dir]" >&2
	exit 2
fi

version=$1
if [[ ! $version =~ ^([0-9]{3})\.([0-9]{4})$ ]]; then
	echo "error: version must look like 516.1689, got '$version'" >&2
	exit 2
fi
major=${BASH_REMATCH[1]}
out_dir=${2:-byond-$version}

for tool in curl unzip sha256sum; do
	command -v "$tool" >/dev/null || { echo "error: $tool not found" >&2; exit 1; }
done

url="https://www.byond.com/download/build/$major/${version}_byond_linux.zip"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

echo "downloading $url" >&2
curl -fSL --proto =https --proto-redir =https --retry 3 -o "$tmp/byond.zip" "$url"

member=$(unzip -Z1 "$tmp/byond.zip" | grep -E '^byond/bin/libbyond\.so$' || true)
if [[ $(printf '%s\n' "$member" | grep -c .) -ne 1 ]]; then
	echo "error: expected exactly one byond/bin/libbyond.so in the zip, found: ${member:-none}" >&2
	exit 1
fi

mkdir -p "$out_dir"
unzip -p "$tmp/byond.zip" "$member" > "$out_dir/libbyond.so"
echo "$out_dir/libbyond.so"
sha256sum "$out_dir/libbyond.so"
