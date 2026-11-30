#!/usr/bin/env python3
"""Derive the offsets/linux.h row for a new BYOND build from a known build's row.

Usage:
    tools/find_offsets.py --ref-so OLD/libbyond.so --ref-build 1682 \\
                          --new-so NEW/libbyond.so --new-build 1689 [--write] [--objdump]

The reference row is read from offsets/linux.h. Every field of the new row is
either derived from independent evidence that has to agree, or carried over
after a check; if any check fails, nothing is printed as a row and the exit
code is 1. A wrong row crashes the server that loads the profiler, so the
script prefers failing over guessing.

Fields (see byond_offsets in prof.c):
  0-5  strings, strings_len, miscs, miscs_len, procdefs, procdefs_len
       Global variables. libbyond.so is non-PIC 32-bit code, so every use of a
       global holds its absolute address in .text. For each such site in the
       reference build, the bytes around it (the address itself wildcarded) are
       searched in the new build and the slot there is read. Accepted when at
       least MIN_GLOBAL_VOTES sites agree, at least GLOBAL_AGREEMENT of the
       resolved sites agree, the address lies in a writable section, and the
       number of .text sites holding it is close to the reference count.
  6    procdef layout (size, path, bytecode offsets): carried over; checked by
       the `imul reg, reg, size` instructions next to the procdefs sites.
  7-9  exec_proc, server_tick, send_maps
       Functions. Two independent methods must give the same address:
       (A) reference contexts: every call (rel32) or absolute reference to the
           function in the reference build, its surrounding bytes found in the
           new build; all resolved sites must name the same target.
       (B) body match: the function's first bytes (relative and absolute
           address operands masked) compared with every 16-byte aligned
           position of the new .text; the best match must be close and clearly
           better than the second best.
  10   prologue sizes: carried over only when the first bytes of each new
       function equal the reference function's (absolute data addresses
       excepted), so the hook copies whole instructions as before.

Python 3.10+, standard library only. objdump is used only by --objdump.
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import os
import re
import shutil
import struct
import subprocess
import sys
from dataclasses import dataclass

FIELD_NAMES = (
    "strings", "strings_len", "miscs", "miscs_len", "procdefs", "procdefs_len",
    "procdef", "exec_proc", "server_tick", "send_maps", "prologue",
)
GLOBAL_FIELDS = range(0, 6)
PROCDEF_FIELD = 6
FUNCTION_FIELDS = range(7, 10)
PROLOGUE_FIELD = 10

# Globals: minimum number of agreeing sites and the minimum share of agreeing
# sites among all sites that resolved to a single value.
MIN_GLOBAL_VOTES = 5
GLOBAL_AGREEMENT = 0.90
# Globals: the number of .text sites holding the new address may differ from the
# reference count by at most this share (code changes add or drop a few uses).
GLOBAL_SITE_COUNT_TOLERANCE = 0.20

# Context windows (bytes before, bytes after the 4-byte slot). The first window
# is tried first; the wider one only when the first resolves to several values.
CONTEXT_WINDOWS = ((8, 8), (16, 16))
# Masked windows: used only when no exact window matches anywhere.
MASKED_WINDOWS = ((16, 16), (32, 32))

# Body match: bytes compared from the function start, the largest number of
# differing (unmasked) bytes accepted, and how many more differences the second
# best candidate must have.
BODY_BYTES = 64
BODY_MAX_DIFF = 16
BODY_MIN_MARGIN = 12

# procdef size check: how far from a procdefs site an `imul reg, reg, size` may be.
IMUL_WINDOW = 24

HEADER_DEFAULT = os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir, "offsets", "linux.h")
ROW_RE = re.compile(r"^\s*\[BYOND_VERSION_ADJUSTED\((\d+)\)\]\s*=\s*\{([^}]*)\},?\s*(?://.*)?$")
MAX_RE = re.compile(r"^#define BYOND_MAX_BUILD (\d+)[ \t]*$", re.M)


class FindError(Exception):
	pass


# ---------------------------------------------------------------- ELF

@dataclass
class Section:
	name: str
	addr: int
	offset: int
	size: int
	flags: int
	type: int

	SHF_WRITE = 0x1
	SHF_ALLOC = 0x2
	SHF_EXECINSTR = 0x4
	SHT_PROGBITS = 1
	SHT_NOBITS = 8
	SHT_INIT_ARRAY = 14
	SHT_FINI_ARRAY = 15

	def contains(self, va: int) -> bool:
		return self.addr <= va < self.addr + self.size


class Elf32:
	def __init__(self, path: str):
		self.path = path
		with open(path, "rb") as f:
			self.data = f.read()
		d = self.data
		if d[:4] != b"\x7fELF" or d[4] != 1 or d[5] != 1:
			raise FindError(f"{path}: not a 32-bit little-endian ELF file")
		if struct.unpack_from("<H", d, 0x12)[0] != 3:
			raise FindError(f"{path}: not an x86 (EM_386) ELF file")
		shoff, = struct.unpack_from("<I", d, 0x20)
		shentsize, shnum, shstrndx = struct.unpack_from("<HHH", d, 0x2E)
		raw = []
		for i in range(shnum):
			name, typ, flags, addr, offset, size = struct.unpack_from("<IIIIII", d, shoff + i * shentsize)
			raw.append((name, typ, flags, addr, offset, size))
		strtab_off = raw[shstrndx][4]
		self.sections = []
		for name, typ, flags, addr, offset, size in raw:
			end = d.index(b"\0", strtab_off + name)
			self.sections.append(Section(d[strtab_off + name:end].decode(), addr, offset, size, flags, typ))
		text = [s for s in self.sections if s.name == ".text"]
		if len(text) != 1:
			raise FindError(f"{path}: expected one .text section, found {len(text)}")
		self.text = text[0]
		self.tbeg = self.text.offset
		self.tend = self.text.offset + self.text.size
		self.alloc = [s for s in self.sections if s.flags & Section.SHF_ALLOC and s.size]
		self.writable = [s for s in self.alloc if s.flags & Section.SHF_WRITE]
		# Sections that code refers to by absolute address: code, constants and
		# variables from .text upwards. The ELF metadata below .text (.dynsym,
		# .rel.dyn and so on) is left out, so small constants are not taken for addresses.
		self.referenced = [s for s in self.alloc
			if s.addr >= self.text.addr and s.type in (Section.SHT_PROGBITS, Section.SHT_NOBITS,
				Section.SHT_INIT_ARRAY, Section.SHT_FINI_ARRAY)]
		self.sha256 = hashlib.sha256(d).hexdigest()

	def va_to_off(self, va: int) -> int:
		return va - self.text.addr + self.text.offset

	def off_to_va(self, off: int) -> int:
		return off - self.text.offset + self.text.addr

	def in_text_va(self, va: int) -> bool:
		return self.text.contains(va)

	def in_writable(self, va: int) -> bool:
		return any(s.contains(va) for s in self.writable)

	def in_data(self, va: int) -> bool:
		# Referenced and not executable: .rodata, .data, .bss and friends.
		return any(s.contains(va) and not s.flags & Section.SHF_EXECINSTR for s in self.referenced)

	def in_image(self, va: int) -> bool:
		return any(s.contains(va) for s in self.referenced)

	def u32(self, off: int) -> int:
		return struct.unpack_from("<I", self.data, off)[0]


# ---------------------------------------------------------------- sites

def abs_sites(elf: Elf32, va: int) -> list[int]:
	"""File offsets in .text holding the absolute value va."""
	key = struct.pack("<I", va)
	out = []
	i = elf.data.find(key, elf.tbeg, elf.tend)
	while i != -1:
		out.append(i)
		i = elf.data.find(key, i + 1, elf.tend)
	return out


def call_sites(elf: Elf32, va: int) -> list[int]:
	"""File offsets of the rel32 slot of every `call`/`jmp rel32` to va in .text."""
	d = elf.data
	out = []
	for m in re.finditer(rb"[\xe8\xe9]", d[elf.tbeg:elf.tend - 4]):
		slot = elf.tbeg + m.start() + 1
		rel, = struct.unpack_from("<i", d, slot)
		if (elf.off_to_va(slot + 4) + rel) & 0xFFFFFFFF == va:
			out.append(slot)
	return out


def resolve_context(ref: Elf32, new: Elf32, slot: int, decode) -> int | None:
	"""Find the bytes around ref's 4-byte slot in new's .text; return the single
	value the slot decodes to there, or None if there is no match or several values.

	Exact windows are tried first. When they find nothing, masked windows are
	tried: address operands inside the window (see body_mask) match any byte."""
	for pre, post in CONTEXT_WINDOWS:
		if slot - pre < ref.tbeg or slot + 4 + post > ref.tend:
			continue
		before = ref.data[slot - pre:slot]
		after = ref.data[slot + 4:slot + 4 + post]
		values = set()
		i = new.data.find(before, new.tbeg, new.tend)
		while i != -1:
			nslot = i + pre
			if new.data[nslot + 4:nslot + 4 + post] == after:
				values.add(decode(new, nslot))
			i = new.data.find(before, i + 1, new.tend)
		if len(values) == 1:
			return values.pop()
		if not values:
			break
	else:
		return None
	if len(values) > 1:
		return None
	for pre, post in MASKED_WINDOWS:
		if slot - pre - 4 < ref.tbeg or slot + 4 + post + 4 > ref.tend:
			continue
		# Mask over a slightly wider span so operands cut by the window edge count too.
		mask = body_mask(ref, slot - pre - 4, pre + 4 + post + 8)[4:-4]
		parts = []
		for k in range(pre + 4 + post):
			if pre <= k < pre + 4:
				continue
			parts.append(b"." if mask[k] else re.escape(ref.data[slot - pre + k:slot - pre + k + 1]))
		pat = re.compile(b"".join(parts[:pre]) + b"(....)" + b"".join(parts[pre:]), re.S)
		values = {decode(new, m.start(1)) for m in pat.finditer(new.data, new.tbeg, new.tend)}
		if len(values) == 1:
			return values.pop()
		if not values:
			return None
	return None


def decode_abs(elf: Elf32, slot: int) -> int:
	return elf.u32(slot)


def decode_rel(elf: Elf32, slot: int) -> int:
	rel, = struct.unpack_from("<i", elf.data, slot)
	return (elf.off_to_va(slot + 4) + rel) & 0xFFFFFFFF


# ---------------------------------------------------------------- fields

class Report:
	def __init__(self):
		self.lines: list[str] = []
		self.failures: list[str] = []

	def info(self, field: str, msg: str):
		self.lines.append(f"  {field:<13} {msg}")

	def fail(self, field: str, msg: str):
		self.lines.append(f"  {field:<13} FAIL: {msg}")
		self.failures.append(f"{field}: {msg}")


def find_global(ref: Elf32, new: Elf32, name: str, old: int, rep: Report) -> int | None:
	sites = abs_sites(ref, old)
	if len(sites) < MIN_GLOBAL_VOTES:
		rep.fail(name, f"reference address {old:#x} has only {len(sites)} .text sites in the reference build "
			f"(need {MIN_GLOBAL_VOTES}); is the reference row right for this file?")
		return None
	votes = collections.Counter()
	for s in sites:
		v = resolve_context(ref, new, s, decode_abs)
		if v is not None:
			votes[v] += 1
	resolved = sum(votes.values())
	if not votes:
		rep.fail(name, f"none of {len(sites)} reference sites was found in the new build")
		return None
	value, top = votes.most_common(1)[0]
	share = top / resolved
	others = ", ".join(f"{k:#x}x{c}" for k, c in votes.most_common()[1:4])
	new_count = len(abs_sites(new, value))
	msg = (f"{old:#010x} -> {value:#010x}: {top}/{resolved} resolved sites agree ({share:.0%}), "
		f"{len(sites)} ref sites, {new_count} new sites" + (f"; other values {others}" if others else ""))
	if top < MIN_GLOBAL_VOTES:
		rep.fail(name, msg + f"; fewer than {MIN_GLOBAL_VOTES} agreeing sites")
		return None
	if share < GLOBAL_AGREEMENT:
		rep.fail(name, msg + f"; agreement below {GLOBAL_AGREEMENT:.0%}")
		return None
	if not new.in_writable(value):
		rep.fail(name, msg + "; the value is not inside a writable section of the new build")
		return None
	if abs(new_count - len(sites)) > GLOBAL_SITE_COUNT_TOLERANCE * len(sites):
		rep.fail(name, msg + f"; site count changed by more than {GLOBAL_SITE_COUNT_TOLERANCE:.0%}")
		return None
	rep.info(name, msg)
	return value


def body_mask(elf: Elf32, off: int, n: int) -> list[bool]:
	"""True for bytes that are likely address operands: rel32 after e8/e9/0f8x
	that lands in .text, and 4-byte windows whose value points into a section
	that code refers to. A heuristic without a disassembler: a false mask only
	loosens the comparison, and every match still has to be unique."""
	d = elf.data
	mask = [False] * n
	for i in range(n):
		b = d[off + i]
		if b in (0xE8, 0xE9) or (b == 0x0F and i + 1 < n and 0x80 <= d[off + i + 1] <= 0x8F):
			start = i + (2 if b == 0x0F else 1)
			if start + 4 <= n:
				rel, = struct.unpack_from("<i", d, off + start)
				if elf.in_text_va((elf.off_to_va(off + start + 4) + rel) & 0xFFFFFFFF):
					for k in range(start, start + 4):
						mask[k] = True
		if i + 4 <= n and elf.in_image(elf.u32(off + i)):
			for k in range(i, i + 4):
				mask[k] = True
	return mask


def body_match(ref: Elf32, new: Elf32, old: int) -> tuple[int | None, str]:
	"""Method B: best 16-byte aligned position in new .text for ref's function start."""
	off = ref.va_to_off(old)
	if old % 16:
		return None, f"reference address {old:#x} is not 16-byte aligned"
	n = min(BODY_BYTES, ref.tend - off)
	mask = body_mask(ref, off, n)
	pos = [i for i in range(n) if not mask[i]]
	want = [ref.data[off + i] for i in pos]
	d = new.data
	limit = BODY_MAX_DIFF + BODY_MIN_MARGIN
	scores = []
	start = new.tbeg + ((16 - new.off_to_va(new.tbeg) % 16) % 16)
	for c in range(start, new.tend - n, 16):
		diff = 0
		for p, w in zip(pos, want):
			if d[c + p] != w:
				diff += 1
				if diff >= limit:
					break
		if diff < limit:
			scores.append((diff, new.off_to_va(c)))
	scores.sort()
	if not scores:
		return None, f"no position within {limit} differing bytes (of {len(pos)} compared)"
	best = scores[0]
	second = scores[1][0] if len(scores) > 1 else None
	desc = (f"best {best[1]:#x} with {best[0]}/{len(pos)} bytes differing, second "
		+ (f"{scores[1][1]:#x} with {second}" if second is not None else f"none within {limit}"))
	if best[0] > BODY_MAX_DIFF:
		return None, desc + f"; best differs in more than {BODY_MAX_DIFF} bytes"
	if second is not None and second - best[0] < BODY_MIN_MARGIN:
		return None, desc + f"; second best is within {BODY_MIN_MARGIN} bytes"
	return best[1], desc


def context_match(ref: Elf32, new: Elf32, old: int) -> tuple[int | None, str]:
	"""Method A: calls and absolute references to the function, matched by context."""
	sites = [(s, decode_rel) for s in call_sites(ref, old)] + [(s, decode_abs) for s in abs_sites(ref, old)]
	if not sites:
		return None, f"no call or absolute reference to {old:#x} in the reference build; is the reference row right?"
	votes = collections.Counter()
	for s, dec in sites:
		v = resolve_context(ref, new, s, dec)
		if v is not None:
			votes[v] += 1
	desc = f"{len(sites)} ref sites, resolved " + (", ".join(f"{k:#x}x{c}" for k, c in votes.most_common()) or "none")
	if not votes:
		return None, desc + "; no reference context was found in the new build"
	if len(votes) > 1:
		return None, desc + "; sites disagree"
	value = next(iter(votes))
	if not new.in_text_va(value):
		return None, desc + "; target is outside .text"
	return value, desc


def find_function(ref: Elf32, new: Elf32, name: str, old: int, rep: Report) -> int | None:
	a, adesc = context_match(ref, new, old)
	b, bdesc = body_match(ref, new, old)
	msg = f"{old:#010x} -> A: {adesc} | B: {bdesc}"
	if a is None or b is None:
		rep.fail(name, msg)
		return None
	if a != b:
		rep.fail(name, msg + f"; methods disagree ({a:#x} vs {b:#x})")
		return None
	rep.info(name, f"{old:#010x} -> {a:#010x}; A: {adesc} | B: {bdesc}")
	return a


def imul_sizes(elf: Elf32, procdefs_va: int, size: int) -> int:
	"""Number of procdefs sites with `imul r32, r/m32, size` (6b /r ib or 69 /r id) nearby."""
	pat8 = re.compile(rb"\x6b[\xc0-\xff]" + re.escape(bytes([size])), re.S) if size < 0x80 else None
	pat32 = re.compile(rb"\x69[\xc0-\xff]" + re.escape(struct.pack("<I", size)), re.S)
	count = 0
	for s in abs_sites(elf, procdefs_va):
		window = elf.data[max(elf.tbeg, s - IMUL_WINDOW):s + 4 + IMUL_WINDOW]
		if (pat8 and pat8.search(window)) or pat32.search(window):
			count += 1
	return count


def check_procdef(ref: Elf32, new: Elf32, old_layout: int, old_procdefs: int, new_procdefs: int | None,
		rep: Report) -> int | None:
	name = FIELD_NAMES[PROCDEF_FIELD]
	size = old_layout & 0xFF
	if new_procdefs is None:
		rep.fail(name, "procdefs was not found, so the layout cannot be checked")
		return None
	r = imul_sizes(ref, old_procdefs, size)
	n = imul_sizes(new, new_procdefs, size)
	msg = f"{old_layout:#010x} carried; procdefs sites with imul by {size:#x} nearby: ref {r}, new {n}"
	if r == 0:
		rep.fail(name, msg + "; the reference build shows no size evidence, check by hand")
		return None
	if n * 2 < r:
		rep.fail(name, msg + "; fewer than half as many in the new build, the procdef size may have changed")
		return None
	rep.info(name, msg + " (path and bytecode offsets are not checked statically)")
	return old_layout


def check_prologues(ref: Elf32, new: Elf32, old_fns: list[int], new_fns: list[int | None], old_packed: int,
		rep: Report) -> int | None:
	name = FIELD_NAMES[PROLOGUE_FIELD]
	sizes = [(old_packed >> (8 * i)) & 0xFF for i in range(3)]
	if old_packed >> 24:
		rep.fail(name, f"unexpected high byte in {old_packed:#x}")
		return None
	problems = []
	shown = []
	for fname, o, n_va, size in zip(FIELD_NAMES[7:10], old_fns, new_fns, sizes):
		if n_va is None:
			problems.append(f"{fname} not found")
			continue
		ro, no = ref.va_to_off(o), new.va_to_off(n_va)
		a, b = ref.data[ro:ro + size], new.data[no:no + size]
		shown.append(f"{fname} {a.hex()}/{b.hex()}")
		diffs = [k for k in range(size) if a[k] != b[k]]
		if not diffs:
			continue
		# Allowed: differences inside a 4-byte operand (not at byte 0) that holds a
		# data address in both builds, e.g. `mov eax, ds:global`.
		covered = set()
		for k in range(1, size - 3):
			if ref.in_data(struct.unpack_from("<I", a, k)[0]) and new.in_data(struct.unpack_from("<I", b, k)[0]):
				covered.update(range(k, k + 4))
		if not set(diffs) <= covered:
			problems.append(f"{fname}: first {size} bytes differ ({a.hex()} vs {b.hex()})")
	msg = f"{old_packed:#010x} carried; first bytes ref/new: " + ", ".join(shown)
	if problems:
		rep.fail(name, msg + "; " + "; ".join(problems))
		return None
	rep.info(name, msg)
	return old_packed


# ---------------------------------------------------------------- header

def read_rows(header: str) -> dict[int, list[int]]:
	rows = {}
	with open(header) as f:
		for line in f:
			m = ROW_RE.match(line)
			if m:
				vals = [int(x.strip(), 16) for x in m.group(2).split(",") if x.strip()]
				if len(vals) != len(FIELD_NAMES):
					raise FindError(f"{header}: row {m.group(1)} has {len(vals)} fields")
				rows[int(m.group(1))] = vals
	return rows


def format_row(build: int, row: list[int]) -> str:
	return f"\t[BYOND_VERSION_ADJUSTED({build})] = {{" + ", ".join(f"0x{v:08X}" for v in row) + "},"


def write_row(header: str, build: int, row: list[int]) -> str:
	with open(header) as f:
		lines = f.read().split("\n")
	new_line = format_row(build, row)
	idx = [(i, int(m.group(1))) for i, l in enumerate(lines) if (m := ROW_RE.match(l))]
	if not idx:
		raise FindError(f"{header}: no rows found")
	existing = [i for i, b in idx if b == build]
	if existing:
		i = existing[0]
		old = read_rows_from_line(lines[i])
		if old == row:
			return "row already present with the same values; header unchanged"
		if any(old):
			raise FindError(f"{header}: build {build} already has a different non-zero row:\n{lines[i]}\nrefusing to overwrite")
		lines[i] = new_line
	else:
		after = [i for i, b in idx if b < build]
		pos = (after[-1] + 1) if after else idx[0][0]
		lines.insert(pos, new_line)
	text = "\n".join(lines)
	m = MAX_RE.search(text)
	if not m:
		raise FindError(f"{header}: BYOND_MAX_BUILD not found")
	note = "row written"
	if build > int(m.group(1)):
		text = text[:m.start()] + f"#define BYOND_MAX_BUILD {build}" + text[m.end():]
		note += f", BYOND_MAX_BUILD {m.group(1)} -> {build}"
	with open(header, "w") as f:
		f.write(text)
	return note


def read_rows_from_line(line: str) -> list[int]:
	m = ROW_RE.match(line)
	return [int(x.strip(), 16) for x in m.group(2).split(",") if x.strip()]


# ---------------------------------------------------------------- main

def objdump(new: Elf32, fns: list[int | None]):
	tool = shutil.which("objdump")
	if not tool:
		print("objdump not found; skipping the disassembly", file=sys.stderr)
		return
	for name, va in zip(FIELD_NAMES[7:10], fns):
		if va is None:
			continue
		print(f"--- {name} at {va:#x} (new build), first 32 bytes", file=sys.stderr)
		out = subprocess.run([tool, "-d", "-M", "intel", f"--start-address={va:#x}", f"--stop-address={va + 32:#x}",
			new.path], capture_output=True, text=True).stdout
		body = out.split(">:\n", 1)[-1]
		print(body.rstrip(), file=sys.stderr)


def derive(ref: Elf32, new: Elf32, old_row: list[int]) -> tuple[list[int | None], Report]:
	rep = Report()
	row: list[int | None] = [None] * len(FIELD_NAMES)
	for i in GLOBAL_FIELDS:
		row[i] = find_global(ref, new, FIELD_NAMES[i], old_row[i], rep)
	for i in FUNCTION_FIELDS:
		row[i] = find_function(ref, new, FIELD_NAMES[i], old_row[i], rep)
	row[PROCDEF_FIELD] = check_procdef(ref, new, old_row[PROCDEF_FIELD], old_row[4], row[4], rep)
	row[PROLOGUE_FIELD] = check_prologues(ref, new, old_row[7:10], row[7:10], old_row[PROLOGUE_FIELD], rep)
	# Two fields must never resolve to the same address.
	found = [(FIELD_NAMES[i], v) for i, v in enumerate(row) if v is not None and i not in (PROCDEF_FIELD, PROLOGUE_FIELD)]
	seen = collections.defaultdict(list)
	for n, v in found:
		seen[v].append(n)
	for v, names in seen.items():
		if len(names) > 1:
			rep.fail("row", f"{', '.join(names)} all resolve to {v:#x}")
	return row, rep


def main(argv=None) -> int:
	ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
	ap.add_argument("--ref-so", required=True, help="libbyond.so of a build that already has a row")
	ap.add_argument("--ref-build", required=True, type=int, help="build number of --ref-so, e.g. 1682")
	ap.add_argument("--new-so", required=True, help="libbyond.so of the new build")
	ap.add_argument("--new-build", required=True, type=int, help="build number of --new-so, e.g. 1689")
	ap.add_argument("--header", default=HEADER_DEFAULT, help="offsets header (default: offsets/linux.h)")
	ap.add_argument("--write", action="store_true", help="insert the row into the header and raise BYOND_MAX_BUILD")
	ap.add_argument("--objdump", action="store_true", help="print the first instructions of the new functions")
	args = ap.parse_args(argv)

	try:
		rows = read_rows(args.header)
		old_row = rows.get(args.ref_build)
		if old_row is None or not all(old_row):
			raise FindError(f"{args.header} has no complete row for reference build {args.ref_build}")
		ref = Elf32(args.ref_so)
		new = Elf32(args.new_so)
		print(f"reference {args.ref_build}: {args.ref_so} sha256 {ref.sha256}", file=sys.stderr)
		print(f"new       {args.new_build}: {args.new_so} sha256 {new.sha256}", file=sys.stderr)
		if ref.sha256 == new.sha256 and args.ref_build != args.new_build:
			print("note: both files are identical", file=sys.stderr)
		row, rep = derive(ref, new, old_row)
		print("\n".join(rep.lines), file=sys.stderr)
		if args.objdump:
			objdump(new, row[7:10])
		if rep.failures:
			print(f"\nFAILED: {len(rep.failures)} check(s) did not pass; no row produced:", file=sys.stderr)
			for f in rep.failures:
				print(f"  - {f}", file=sys.stderr)
			return 1
		written = write_row(args.header, args.new_build, row) if args.write else None
		print(format_row(args.new_build, row))
		print(f"/* libbyond.so {args.new_build} sha256 {new.sha256} */")
		if written:
			print(written, file=sys.stderr)
		return 0
	except (FindError, OSError) as e:
		print(f"error: {e}", file=sys.stderr)
		return 1


if __name__ == "__main__":
	sys.exit(main())
