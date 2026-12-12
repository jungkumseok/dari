#!/bin/bash
# Builds the signed apt repository from released .deb files, from scratch,
# so that it holds only the packages given.
#
#	packaging/apt-repo.sh OUT_DIR DEB...
#
# It signs with APT_SIGNING_KEY_ID, a key fingerprint, or with the only
# secret key in the GnuPG keyring when that is unset. APT_URL is the address
# the repository is published at, for install.sh and the install commands on
# the front page. Needs reprepro and gpg.
set -euo pipefail

if [ $# -lt 2 ]; then
	echo "usage: $0 OUT_DIR DEB..." >&2
	exit 2
fi
out=$1
shift
url=${APT_URL:-https://apt.jungabyte.com/dari}

key=${APT_SIGNING_KEY_ID:-}
if [ -z "$key" ]; then
	keys=$(gpg --batch --quiet --no-auto-check-trustdb --list-secret-keys --with-colons | awk -F: '$1 == "sec" { want = 1; next } $1 == "fpr" && want { print $10; want = 0 }')
	if [ "$(printf '%s\n' "$keys" | grep -c .)" != 1 ]; then
		echo "$0: set APT_SIGNING_KEY_ID; the keyring has $(printf '%s\n' "$keys" | grep -c .) secret keys" >&2
		exit 1
	fi
	key=$keys
fi

if [ -e "$out" ] && [ -n "$(ls -A "$out")" ]; then
	echo "$0: $out is not empty" >&2
	exit 1
fi
mkdir -p "$out"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/conf"
cat >"$work/conf/distributions" <<EOF
Origin: dari
Label: dari
Suite: stable
Codename: stable
Architectures: amd64 arm64
Components: main
Description: dari, published from $url
SignWith: $key
EOF

reprepro --silent --basedir "$work" --outdir "$out" includedeb stable "$@"

# Every architecture the repository lists must have dari, or apt on those
# machines would find nothing to install.
for arch in amd64 arm64; do
	if ! grep -q '^Package: dari$' "$out/dists/stable/main/binary-$arch/Packages"; then
		echo "$0: no $arch package given" >&2
		exit 1
	fi
done

gpg --batch --quiet --no-auto-check-trustdb --armor --export "$key" >"$out/dari.asc"

# install.sh, with this repository's address.
sed "s#^\turl=https://.*#\turl=$url#" "$(dirname "$0")/install.sh" >"$out/install.sh"
if ! grep -qxF "	url=$url" "$out/install.sh"; then
	echo "$0: couldn't set the address in install.sh" >&2
	exit 1
fi

cat >"$out/index.html" <<EOF
<!doctype html>
<meta charset="utf-8">
<title>dari apt repository</title>
<h1>dari apt repository</h1>
<p>To install dari on Debian or Ubuntu:</p>
<pre>
curl -fsSL $url/install.sh | sh
</pre>
<p>The <a href="install.sh">script</a> adds this repository to apt and installs dari. To do the same by hand:</p>
<pre>
sudo mkdir -p /etc/apt/keyrings
sudo curl -fsSLo /etc/apt/keyrings/dari.asc $url/dari.asc
printf 'Types: deb\nURIs: $url\nSuites: stable\nComponents: main\nSigned-By: /etc/apt/keyrings/dari.asc\n' | sudo tee /etc/apt/sources.list.d/dari.sources
sudo apt update &amp;&amp; sudo apt install dari
</pre>
<p>Source and documentation: <a href="https://github.com/jungkumseok/dari">github.com/jungkumseok/dari</a></p>
EOF
