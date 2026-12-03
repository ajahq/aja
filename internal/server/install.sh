#!/bin/sh
# Install the aja agent client from this aja server.
# Usage: sh install.sh [DIR]   (or pipe it to sh; add -s -- DIR for a DIR)
# The client goes to DIR/aja. The default DIR is the current directory.
# The script never raises privileges and writes only inside DIR.
set -eu

# Everything runs inside main, called on the last line, so a download that is
# cut off part way through runs nothing.
main() {

	SERVER=[[.URL]]
	dir=${1:-.}

	case $(uname -s) in
	Linux) os=linux ;;
	Darwin) os=darwin ;;
	*) echo "aja install: unsupported system $(uname -s)" >&2; exit 1 ;;
	esac
	case $(uname -m) in
	x86_64 | amd64) arch=amd64 ;;
	arm64 | aarch64) arch=arm64 ;;
	*) echo "aja install: unsupported processor $(uname -m)" >&2; exit 1 ;;
	esac

	if command -v sha256sum >/dev/null 2>&1; then
		hashfile() { sha256sum "$1" | cut -d ' ' -f 1; }
	elif command -v shasum >/dev/null 2>&1; then
		hashfile() { shasum -a 256 "$1" | cut -d ' ' -f 1; }
	else
		echo "aja install: neither sha256sum nor shasum is installed" >&2
		exit 1
	fi
	command -v curl >/dev/null 2>&1 || { echo "aja install: curl is not installed" >&2; exit 1; }

	echo "aja install: system $os/$arch, server $SERVER"
	mkdir -p "$dir"
	tmp=$(mktemp "$dir/.aja-install.XXXXXX")
	trap 'rm -f "$tmp"' EXIT INT TERM

	echo "aja install: download $SERVER/download/aja?os=$os&arch=$arch"
	curl -fsSL -o "$tmp" "$SERVER/download/aja?os=$os&arch=$arch"
	want=$(curl -fsSL "$SERVER/download/aja.sha256?os=$os&arch=$arch" | cut -d ' ' -f 1)
	got=$(hashfile "$tmp")
	if [ -z "$want" ] || [ "$want" != "$got" ]; then
		echo "aja install: the checksum does not match. The file is deleted. Nothing is installed." >&2
		exit 1
	fi
	echo "aja install: checksum OK ($got)"

	chmod 755 "$tmp"
	mv -f "$tmp" "$dir/aja"
	trap - EXIT INT TERM
	echo "aja install: installed $dir/aja"
	echo "aja install: run it with $dir/aja version"
}

main "$@"
