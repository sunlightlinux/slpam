#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Runs tests/integration/run.py in a throwaway privileged Ubuntu container:
# login(1) and sshd, with pam_slinit.so in their stacks, against the
# slinit-logind binary given. Nothing on the host is touched.
#
#   tests/integration/container.sh /path/to/slinit-logind
#
# The working tree is copied in as git would commit it (tracked and new
# files, nothing ignored), so what passes here is what CI sees.

set -eu

logind=${1:?usage: container.sh /path/to/slinit-logind}
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
tree=$(mktemp)
trap 'rm -f "$tree"' EXIT

(cd "$root" && git ls-files -z -co --exclude-standard | tar --null -T - -cf "$tree")

docker run --rm --privileged --cgroupns=private \
	-v "$tree:/tree.tar:ro" -v "$(realpath "$logind"):/usr/local/bin/slinit-logind:ro" \
	ubuntu:24.04 sh -c '
		set -e
		apt-get update -qq
		DEBIAN_FRONTEND=noninteractive apt-get install -y -qq build-essential pkg-config \
			libpam0g-dev libdbus-1-dev dbus python3-dbus openssh-server openssh-client \
			login >/dev/null
		mkdir /w && tar -xf /tree.tar -C /w && cd /w
		make -s
		SLPAM_INTEGRATION=container SLPAM_E2E_LOGIND=/usr/local/bin/slinit-logind \
			python3 tests/integration/run.py'
