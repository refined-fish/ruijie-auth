#!/bin/sh
set -eu

project_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
output_root="$project_root/dist"
cache_root="${XDG_CACHE_HOME:-$HOME/.cache}/ruijie-auth/go-build"
version=${VERSION:-dev}
commit=${COMMIT:-unknown}
build_date=${BUILD_DATE:-$(date -u '+%Y-%m-%dT%H:%M:%SZ')}
ldflags="-s -w -X main.version=$version -X main.commit=$commit -X main.date=$build_date"

mkdir -p "$output_root" "$cache_root"
export CGO_ENABLED=0
export GOCACHE="$cache_root"
export GOTELEMETRY=off

build_target() {
    target_os=$1
    target_arch=$2
    output_name=$3
    GOOS=$target_os GOARCH=$target_arch \
        go build -buildvcs=false -trimpath -ldflags "$ldflags" -o "$output_root/$output_name" ./cmd/ruijie-auth
}

cd "$project_root"
build_target windows amd64 ruijie-auth-windows-amd64.exe
build_target linux amd64 ruijie-auth-linux-amd64
build_target linux arm64 ruijie-auth-linux-arm64

ls -l "$output_root"
