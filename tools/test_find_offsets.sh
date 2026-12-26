#!/usr/bin/env bash
# Self-test for tools/find_offsets.py: rebuild known offsets/linux.h rows from
# the build before each and compare them with the header, then check that the
# script refuses a wrong reference row, damaged libraries and that --write behaves.
#
# Usage: tools/test_find_offsets.sh [so_dir]
#   so_dir holds <build>/libbyond.so for every build used below. Missing files
#   are downloaded with tools/fetch_byond.sh (about 5 MB each). Without so_dir a
#   temporary directory is used and removed on exit.
set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(dirname "$here")
header=$root/offsets/linux.h
finder=$here/find_offsets.py
pairs=("1679 1680" "1680 1681" "1681 1682" "1682 1689" "1689 1694")
major=516

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
so_dir=${1:-$tmp/so}

fail=0
pass() { echo "PASS  $*"; }
bad() { echo "FAIL  $*"; fail=1; }

so() { echo "$so_dir/$1/libbyond.so"; }
for b in 1679 1680 1681 1682 1689 1694; do
	if [[ ! -f $(so "$b") ]]; then
		"$here/fetch_byond.sh" "$major.$b" "$so_dir/$b" >/dev/null || { echo "cannot fetch $major.$b" >&2; exit 1; }
	fi
done

row_of() { grep -E "^\s*\[BYOND_VERSION_ADJUSTED\($2\)\]" "$1"; }

# 1. Known rows rebuilt from their predecessors.
for p in "${pairs[@]}"; do
	read -r ref new <<<"$p"
	out=$(python3 "$finder" --ref-so "$(so "$ref")" --ref-build "$ref" --new-so "$(so "$new")" --new-build "$new" 2>"$tmp/log")
	rc=$?
	got=$(grep -F "[BYOND_VERSION_ADJUSTED($new)]" <<<"$out")
	want=$(row_of "$header" "$new")
	if [[ $rc -eq 0 && -n $want && $got == "$want" ]]; then
		pass "$ref -> $new row matches offsets/linux.h"
	else
		bad "$ref -> $new (rc $rc)"
		echo "  want: $want"
		echo "  got:  $got"
		sed 's/^/  /' "$tmp/log"
	fi
done

# 2. A wrong reference row (1681's row with 1682's file) must be refused.
python3 "$finder" --ref-so "$(so 1682)" --ref-build 1681 --new-so "$(so 1689)" --new-build 1689 >"$tmp/out" 2>"$tmp/log"
rc=$?
if [[ $rc -ne 0 && ! -s $tmp/out ]] && grep -q "^FAILED" "$tmp/log"; then
	pass "wrong reference row refused (rc $rc, no row printed)"
else
	bad "wrong reference row was not refused (rc $rc)"
	cat "$tmp/out"
fi

# 3. --write on a copy of the header without the 1694 row restores the header exactly.
cp "$header" "$tmp/h"
sed -i -E '/\[BYOND_VERSION_ADJUSTED\(1694\)\]/d; s/^#define BYOND_MAX_BUILD 1694$/#define BYOND_MAX_BUILD 1689/' "$tmp/h"
python3 "$finder" --ref-so "$(so 1689)" --ref-build 1689 --new-so "$(so 1694)" --new-build 1694 --header "$tmp/h" --write >/dev/null 2>&1
if cmp -s "$tmp/h" "$header"; then
	pass "--write inserts the row and raises BYOND_MAX_BUILD"
else
	bad "--write result differs from offsets/linux.h"
	diff "$header" "$tmp/h" | head
fi

# 4. --write of a lower build keeps BYOND_MAX_BUILD and inserts in build order.
cp "$header" "$tmp/h"
sed -i -E '/\[BYOND_VERSION_ADJUSTED\(1681\)\]/d' "$tmp/h"
python3 "$finder" --ref-so "$(so 1680)" --ref-build 1680 --new-so "$(so 1681)" --new-build 1681 --header "$tmp/h" --write >/dev/null 2>&1
if cmp -s "$tmp/h" "$header"; then
	pass "--write of an older build inserts in order, BYOND_MAX_BUILD kept"
else
	bad "--write of an older build differs from offsets/linux.h"
	diff "$header" "$tmp/h" | head
fi

# 5. --write refuses to overwrite a different non-zero row and leaves the file alone.
cp "$header" "$tmp/h"
sed -i -E 's/(\[BYOND_VERSION_ADJUSTED\(1689\)\] = \{)0x007F8070/\10x007F8074/' "$tmp/h"
cp "$tmp/h" "$tmp/h.before"
python3 "$finder" --ref-so "$(so 1682)" --ref-build 1682 --new-so "$(so 1689)" --new-build 1689 --header "$tmp/h" --write >/dev/null 2>"$tmp/log"
rc=$?
if [[ $rc -ne 0 ]] && cmp -s "$tmp/h" "$tmp/h.before" && grep -q "refusing to overwrite" "$tmp/log"; then
	pass "--write refuses to overwrite a different row"
else
	bad "--write overwrote a different row or did not fail (rc $rc)"
fi

# 6. --write with the same row present is a no-op.
cp "$header" "$tmp/h"
python3 "$finder" --ref-so "$(so 1682)" --ref-build 1682 --new-so "$(so 1689)" --new-build 1689 --header "$tmp/h" --write >/dev/null 2>&1
rc=$?
if [[ $rc -eq 0 ]] && cmp -s "$tmp/h" "$header"; then
	pass "--write with an equal row leaves the header unchanged"
else
	bad "--write with an equal row changed the header or failed (rc $rc)"
fi

# 7. Each gate refuses a damaged copy of the 1689 library (in libbyond.so .text the
# file offset equals the address, so row values are used as file offsets). The copies are made so
# that exactly one check has to catch the damage; the run must fail and name the field.
python3 - "$(so 1689)" "$(so 1682)" "$tmp" "$(row_of "$header" 1689)" "$(row_of "$header" 1682)" "$here" <<'EOF'
import re, struct, sys
src, ref_src, out, row, ref_row, finder_dir = sys.argv[1:7]
v = [int(x, 16) for x in re.findall(r"0x[0-9A-Fa-f]{8}", row)]
rv = [int(x, 16) for x in re.findall(r"0x[0-9A-Fa-f]{8}", ref_row)]
strings, procdefs, exec_proc, server_tick, send_maps = v[0], v[4], v[7], v[8], v[9]
base = open(src, "rb").read()
ref_base = open(ref_src, "rb").read()

def sites(d, value):
	key = struct.pack("<I", value)
	return [m.start() for m in re.finditer(re.escape(key), d)]

def save(name, d):
	open(f"{out}/{name}.so", "wb").write(bytes(d))

# globals-split: every 6th strings site holds strings+4 -> agreement about 82 %,
# while the site count stays within its 20 % tolerance.
d = bytearray(base)
for s in sites(base, strings)[::6]:
	d[s:s + 4] = struct.pack("<I", strings + 4)
save("globals-split", d)

# globals-few: in both builds all but 4 procdefs sites hold 0 instead of the
# address -> 4 sites, 4 agreeing votes, nothing else wrong.
for name, b, addr in (("globals-few", base, procdefs), ("globals-few-ref", ref_base, rv[4])):
	d = bytearray(b)
	for s in sites(b, addr)[4:]:
		d[s:s + 4] = bytes(4)
	save(name, d)

# body: bytes 8..39 of send_maps overwritten (prologue intact) -> body match fails.
d = bytearray(base)
d[send_maps + 8:send_maps + 40] = b"\xcc" * 32
save("body", d)

# prologue: `push edi; push esi` swapped in exec_proc -> same function, other prologue bytes.
d = bytearray(base)
assert d[exec_proc + 3:exec_proc + 5] == b"\x57\x56"
d[exec_proc + 3:exec_proc + 5] = b"\x56\x57"
save("prologue", d)

# callers: one call to exec_proc retargeted to server_tick -> reference contexts disagree.
# The 4th of the 8 calls is one whose context is found from 1682 (others are not).
d = bytearray(base)
calls = [m.start() for m in re.finditer(rb"\xe8", base)
	if (m.start() + 5 + struct.unpack_from("<i", base, m.start() + 1)[0]) & 0xFFFFFFFF == exec_proc]
assert len(calls) == 8, calls
c = calls[3]
d[c + 1:c + 5] = struct.pack("<i", server_tick - (c + 5))
save("callers", d)

# callers-all: every call to exec_proc retargeted -> contexts agree on server_tick, body match does not.
d = bytearray(base)
for c in calls:
	d[c + 1:c + 5] = struct.pack("<i", server_tick - (c + 5))
save("callers-all", d)

# body-twin: send_maps' first 64 bytes copied to another aligned place -> two equal body matches.
d = bytearray(base)
twin = (send_maps + 0x100000) & ~0xF
d[twin:twin + 64] = base[send_maps:send_maps + 64]
save("body-twin", d)

sys.dont_write_bytecode = True
sys.path.insert(0, finder_dir)
import find_offsets
elf = find_offsets.Elf32(src)
text_sites = lambda d, value: [s for s in sites(d, value) if elf.tbeg <= s < elf.tend]

# writable: every strings site in .text points into .rodata -> the value is read-only.
rodata = [sec for sec in elf.sections if sec.name == ".rodata"][0]
d = bytearray(base)
for s in text_sites(base, strings):
	d[s:s + 4] = struct.pack("<I", rodata.addr + 0x100)
save("writable", d)

# sitecount: the zero displacement of 20 `lea esi, [esi+0]` paddings set to strings ->
# all old sites still agree, but there are about 25 % more of them.
d = bytearray(base)
pads = [m.start() + 3 for m in re.finditer(rb"\x8d\xb4\x26\x00\x00\x00\x00", base[elf.tbeg:elf.tend])]
assert len(pads) >= 20, len(pads)
for p in pads[:20]:
	d[elf.tbeg + p:elf.tbeg + p + 4] = struct.pack("<I", strings)
save("sitecount", d)

# imul: `imul reg, reg, 0x2c` near the procdefs sites changed to 0x30 -> no evidence of the old procdef size.
d = bytearray(base)
for s in text_sites(base, procdefs):
	for m in re.finditer(rb"\x6b[\xc0-\xff]\x2c", bytes(d[s - 24:s + 28])):
		d[s - 24 + m.start() + 2] = 0x30
save("imul", d)

# prolnew: server_tick's `mov eax, [G]` operand changed to a non-data address -> prologue refused.
d = bytearray(base)
assert d[server_tick] == 0xA1
d[server_tick + 1:server_tick + 5] = struct.pack("<I", 0x12345678)
save("prolnew", d)

# maxdiff: bytes 8..27 of exec_proc overwritten -> no second best within the margin, so only
# the body difference limit can refuse it.
d = bytearray(base)
d[exec_proc + 8:exec_proc + 28] = b"\xcc" * 20
save("maxdiff", d)
EOF
for case in "globals-split strings" "globals-few procdefs globals-few-ref" "body send_maps" "prologue prologue" "callers exec_proc" "callers-all exec_proc" "body-twin send_maps" \
	"writable strings" "sitecount strings" "imul procdef" "prolnew prologue" "maxdiff exec_proc"; do
	read -r name field ref_name <<<"$case"
	ref_so=$(so 1682)
	[[ -n $ref_name ]] && ref_so=$tmp/$ref_name.so
	python3 "$finder" --ref-so "$ref_so" --ref-build 1682 --new-so "$tmp/$name.so" --new-build 1689 >"$tmp/out" 2>"$tmp/log"
	rc=$?
	if [[ $rc -ne 0 && ! -s $tmp/out ]] && grep -qE "^  - $field: " "$tmp/log"; then
		pass "damaged copy '$name' refused by the $field check"
	else
		bad "damaged copy '$name' not refused by the $field check (rc $rc)"
		grep -E "FAIL|BYOND_VERSION" "$tmp/log" "$tmp/out" | sed 's/^/  /'
	fi
done

if [[ $fail -ne 0 ]]; then
	echo "self-test FAILED"
	exit 1
fi
echo "self-test passed"
