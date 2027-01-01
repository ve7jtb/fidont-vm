#!/usr/bin/env bash
# Run against the guest package database, never the builder's installed packages.
set -euo pipefail
root=${1:?} arch=${2:?} kernel=${3:?}
[[ $arch == arm64 || $arch == amd64 ]] && [[ $kernel =~ ^[0-9.]+\+deb13-$arch$ ]] || exit 1
query=(dpkg-query --admindir="$root/var/lib/dpkg")
require() {
  local version
  version=$("${query[@]}" -W -f='${Status} ${Version}' "$1")
  if [[ $version != "install ok installed "* ]] || ! dpkg --compare-versions "${version##* }" ge "$2"; then
    echo "$arch: require $1 >= $2; got $version" >&2
    exit 1
  fi
  echo "$arch: $1 $version" >&2
}
require "linux-image-$kernel" 6.12.124-1
require passwd 1:4.17.5-0+deb13u1
require login.defs 1:4.17.5-0+deb13u1
if [[ ${4:-} == --inventory ]]; then
  "${query[@]}" -W -f='${db:Status-Status}\t${Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\n' |
    awk -F '\t' '$1=="installed"' | LC_ALL=C sort
fi
