#!/bin/sh
set -eu

usage() {
    echo "usage: $0 VERSION [OUTPUT_DIR]" >&2
    exit 2
}

[ "$#" -ge 1 ] && [ "$#" -le 2 ] || usage

requested_version=$1
if ! printf '%s\n' "$requested_version" | grep -Eq '^v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$'; then
    echo "error: VERSION must be a semantic version such as 0.1.3 or v0.1.3-rc.1" >&2
    exit 2
fi
version=${requested_version#v}

project_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
output_dir=${2:-"$project_root/dist"}
prefix="ruijie-auth-$version"
archive="$output_dir/$prefix.tar.gz"
temporary_archive="$archive.tmp.$$"
manifest=$(mktemp)

cleanup() {
    rm -f -- "$manifest" "$temporary_archive"
}
trap cleanup EXIT HUP INT TERM

source_date_epoch=${SOURCE_DATE_EPOCH:-0}
case "$source_date_epoch" in
    ''|*[!0-9]*)
        echo "error: SOURCE_DATE_EPOCH must be a non-negative integer" >&2
        exit 2
        ;;
esac

add_required() {
    for path do
        if [ ! -f "$project_root/$path" ]; then
            echo "error: required release file is missing: $path" >&2
            exit 1
        fi
        printf './%s\0' "$path" >>"$manifest"
    done
}

add_required \
    .gitattributes \
    .gitignore \
    .github/workflows/ci.yml \
    CONTRIBUTING.md \
    CONTEXT.md \
    LICENSE \
    README.md \
    config.example.json \
    docs/luci-integration.md \
    docs/protocol.md \
    go.mod \
    scripts/build.ps1 \
    scripts/build.sh \
    scripts/release-source.sh

if [ -f "$project_root/go.sum" ]; then
    printf './go.sum\0' >>"$manifest"
fi

(
    cd "$project_root"
    find ./cmd ./internal -type f -name '*.go' -print0 | LC_ALL=C sort -z
    find ./docs/adr -type f -name '*.md' -print0 | LC_ALL=C sort -z
) >>"$manifest"

mkdir -p -- "$output_dir"
(
    cd "$project_root"
    LC_ALL=C tar \
        --null \
        --files-from="$manifest" \
        --sort=name \
        --format=ustar \
        --mtime="@$source_date_epoch" \
        --owner=0 \
        --group=0 \
        --numeric-owner \
        --mode='u+rwX,go+rX,go-w' \
        --transform="s,^\./,$prefix/," \
        -cf - \
        | gzip -n -9 >"$temporary_archive"
)

mv -f -- "$temporary_archive" "$archive"
trap - EXIT HUP INT TERM
rm -f -- "$manifest"
printf '%s\n' "$archive"
