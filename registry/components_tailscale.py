# Copyright The Phorepoc Authors
# SPDX-License-Identifier: AGPL-3.0-only

r"""components_tailscale -- the tailscale-symbian package's components (merged into core's registry when this repository is
built: PHOREPOC_ADAPTATIONS=<board adaptations>:<path to tailscale-symbian>, see the pdk's tools/emitter/paths.py).

phetaild and socksget are Open C console programs. group/phetaild.mmp reaches its sources by relative paths and mbedTLS
at ../../dav-sync/.deps/mbedtls, so recipes/prebuild.sh stages a writable copy of that tree under
$PHOREPOC_BUILD/tailscale-symbian-stage (the mounted repository is read-only) and the entries below point at the staged
mmps. Nothing is in an OS image: the programs ship as a SIS (recipes/sis.sh), so every key here is installed, not a ROM
component.

    phe component build -arch arm phetaild socksget          (x32: phetaild_x32 socksget_x32)
"""
import os

from paths import BUILD  # noqa: E402

_G = os.path.join(BUILD, "tailscale-symbian-stage", "tailscale-symbian", "group")
# x32: no switch lookup tables (GCC addresses mbedTLS's CSWTCH tables as `table - first case`, below 0 on x32: R_X86_64_32 out of range)
_X32 = ["-fno-tree-switch-conversion"]

COMPONENTS = {
    # ARM: Phorepoc mode (phones); a 256 KB stack for the TLS handshake (mbedTLS)
    "phetaild": dict(mmp=os.path.join(_G, "phetaild.mmp"), cdriver=True, allow_wsd=True, static_ctors=True, rtti=False,
                     import_typeinfo=False, defs=["__SOFTFP="], stack=0x40000),
    "socksget": dict(mmp=os.path.join(_G, "socksget.mmp"), cdriver=True, allow_wsd=True, rtti=False,
                     import_typeinfo=False, defs=["__SOFTFP="]),
    "phetaild_x32": dict(mmp=os.path.join(_G, "phetaild.mmp"), rom="phetaild.exe", cdriver=True, allow_wsd=True,
                         static_ctors=True, rtti=False, import_typeinfo=False, defs=["__SOFTFP="], stack=0x40000, flags=_X32),
    "socksget_x32": dict(mmp=os.path.join(_G, "socksget.mmp"), rom="socksget.exe", cdriver=True, allow_wsd=True, rtti=False,
                         import_typeinfo=False, defs=["__SOFTFP="]),
}

# installed, so loaded from RAM: the loader validates each image (see the pdk's tools/make_sis.py)
for _c in COMPONENTS.values():
    _c.setdefault("sis", True)
