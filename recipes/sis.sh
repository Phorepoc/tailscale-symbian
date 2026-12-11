#!/usr/bin/env bash
# Copyright The Phorepoc Authors
# SPDX-License-Identifier: AGPL-3.0-only
#
# sis.sh -- the pdk's package.yml runs it after the components: the SIS for PHOREPOC_ARCH
# ($PHOREPOC_BUILD/sis/tailscale-symbian-<arch>.sis): phetaild.exe and socksget.exe, with Phorepoc's licence (AGPL-3.0-only +
# the additional terms), the licence texts of the vendored libraries built into phetaild, the NOTICE and the source offer.
set -eu
HERE=$(cd "$(dirname "$0")/.." && pwd)
ARCH=${PHOREPOC_ARCH:-arm}
if [ "$ARCH" = arm ]; then KEYS="phetaild socksget"; AFL=--arm; else KEYS="phetaild_x32 socksget_x32"; AFL=; fi
LIC=
for f in "$HERE/LICENSE" "$HERE/ADDITIONAL-TERMS.md" "$HERE"/LICENSES/*.txt "$HERE/NOTICE" "$HERE/SOURCE-OFFER.txt"; do
  b=$(basename "$f"); case $b in *.txt|*.md) ;; *) b=$b.txt;; esac
  LIC="$LIC --file $f=!:/resource/tailscale-symbian/$b"
done
mkdir -p "$PHOREPOC_BUILD/sis"
python3 "$PHOREPOC_PDK/tools/make_sis.py" $KEYS $AFL --unsigned --version "${PHOREPOC_PACKAGE_VERSION:-1.0.0}" \
  --name "phetaild (tailnet client)" --vendor Phorepoc $LIC \
  --out "$PHOREPOC_BUILD/sis/tailscale-symbian-$ARCH.sis"
