#!/bin/sh
set -eu

if [ "$#" -ne 1 ]; then
    echo "usage: $0 OUTPUT_DIRECTORY" >&2
    exit 2
fi

if [ "$(uname -s)" != Linux ]; then
    echo "fixture generation requires Linux; see tests/fixtures/README.md" >&2
    exit 2
fi

out_dir=$1
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
elf_cc=${ELF_CC:-cc}
pe_cc=${PE_CC:-x86_64-w64-mingw32-gcc}

mkdir -p "$out_dir"

# These are generated test inputs only. The script never runs them.
"$elf_cc" -O2 -D_FORTIFY_SOURCE=2 -fstack-protector-all -fPIE -pie \
    -Wl,-z,relro,-z,now,-z,noexecstack \
    "$script_dir/minimal.c" -o "$out_dir/elf-pie"

"$elf_cc" -O0 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 -fno-stack-protector \
    -fno-pie -no-pie -Wl,-z,norelro,-z,execstack \
    "$script_dir/minimal.c" -o "$out_dir/elf-nopie"

"$pe_cc" -O2 -fstack-protector-all -Wl,--dynamicbase -Wl,--nxcompat \
    "$script_dir/minimal.c" -o "$out_dir/pe64.exe"

# Keep malformed seeds reproducible and derived from the valid fixtures.
head -c 16 "$out_dir/elf-pie" > "$out_dir/elf-truncated"
head -c 32 "$out_dir/pe64.exe" > "$out_dir/pe-truncated.exe"

# Ensure the selected compiler produced the requested formats without loading them.
python3 - "$out_dir" <<'PY'
import pathlib
import sys

directory = pathlib.Path(sys.argv[1])
expected = {
    "elf-pie": b"\x7fELF",
    "elf-nopie": b"\x7fELF",
    "pe64.exe": b"MZ",
}
for name, magic in expected.items():
    data = (directory / name).read_bytes()
    if not data.startswith(magic):
        raise SystemExit(f"{name} was not generated in the expected executable format")
PY
