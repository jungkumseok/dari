#!/bin/sh
# Installs dari from its apt repository, on Debian or Ubuntu:
#
#	curl -fsSL https://apt.jungabyte.com/dari/install.sh | sh
#
# It adds the repository's signing key and source, the same two files as the
# manual steps in the README, then installs dari with apt. Run again, it
# upgrades dari. This is packaging/install.sh from
# https://github.com/jungkumseok/dari; apt-repo.sh publishes it with each
# release.
#
# Everything happens in main, called on the last line, so that a download
# cut short runs nothing.

main() {
	set -eu
	# apt-repo.sh sets this to the address it publishes the repository at.
	url=https://apt.jungabyte.com/dari
	releases=https://github.com/jungkumseok/dari/releases

	if [ "$(uname -s)" != Linux ] || ! command -v apt-get >/dev/null 2>&1 || ! command -v dpkg >/dev/null 2>&1; then
		fail "this script installs dari with apt, on Debian or Ubuntu. For other Linux systems, download a .tar.gz from $releases"
	fi
	arch=$(dpkg --print-architecture)
	case $arch in
	amd64 | arm64) ;;
	*) fail "dari has packages for amd64 and arm64, and this machine is $arch." ;;
	esac

	if [ "$(id -u)" = 0 ]; then
		sudo=
	elif command -v sudo >/dev/null 2>&1; then
		sudo=sudo
	else
		fail "run this as root, or install sudo first."
	fi

	tmp=$(mktemp -d)
	trap 'rm -rf "$tmp"' EXIT

	echo "Adding the dari apt repository, $url"
	fetch "$url/dari.asc" >"$tmp/dari.asc"
	if ! grep -q '^-----BEGIN PGP PUBLIC KEY BLOCK-----' "$tmp/dari.asc"; then
		fail "$url/dari.asc isn't a signing key."
	fi
	printf 'Types: deb\nURIs: %s\nSuites: stable\nComponents: main\nSigned-By: /etc/apt/keyrings/dari.asc\n' "$url" >"$tmp/dari.sources"
	$sudo install -d -m 0755 /etc/apt/keyrings
	$sudo install -m 0644 "$tmp/dari.asc" /etc/apt/keyrings/dari.asc
	$sudo install -m 0644 "$tmp/dari.sources" /etc/apt/sources.list.d/dari.sources

	echo "Installing dari"
	# Nothing here may read the script's own input, which is the rest of
	# this file when it is piped into sh.
	$sudo apt-get update -q </dev/null
	$sudo apt-get install -y -q dari </dev/null

	echo
	dari version | head -n 1
	echo "Next:"
	echo "  On the VPS:                     sudo dari server setup --domain YOUR_DOMAIN"
	echo "  On the machine with services:   sudo dari join SERVER CODE"
	echo "Later releases come with apt upgrade."
}

fail() {
	echo "dari install: $*" >&2
	exit 1
}

fetch() {
	if command -v curl >/dev/null 2>&1; then
		curl -fsSL "$1"
	elif command -v wget >/dev/null 2>&1; then
		wget -qO- "$1"
	else
		fail "install curl or wget first."
	fi
}

main "$@"
