# Para-byond-tracy

Para-byond-tracy glues together a byond server the tracy profiler allowing you to analyze and visualize proc calls. This differs from the standard byond-tracy by the nature of it writing to flatfiles inside `data/profiler/`. While these files can be up to 30 gigabytes in size, they allow the RAM usage of DreamDaemon to remain very low at runtime, which is useful for profiling entire rounds (A profile from a full round needs >48GB of RAM just to view, let alone save at runtime).

Note that the files generated cannot be loaded straight into tracy. You must use `replay.py` to load the `.utracy` file and stream "it over the network" (localhost) into `capture.exe` as part of Tracy. You can stream straight into `Tracy.exe`, but this is not advised due to performance overhead.

The above script requires the `lz4` library with the stream addon. The instructions for that are out of scope of this guide.

Update 2023-12-29: You can now use [https://github.com/AffectedArc07/ParaTracyReplay](https://github.com/AffectedArc07/ParaTracyReplay) to stream the files much faster than the python script.

Update 2024-04-18: You can now use [https://github.com/Dimach/rtracy](https://github.com/Dimach/rtracy) to stream the files even faster than the C# code, as well as split traces and other cool things.

A massive thanks to `mafemergency` for even making this possible. The below readme is adapted from the original repo (branch: `stream-to-file`) [https://github.com/mafemergency/byond-tracy/](https://github.com/mafemergency/byond-tracy/)

## supported byond versions

| windows  | linux    |
| -------- | -------- |
|          | 516.1694 |
|          | 516.1689 |
| 516.1682 | 516.1682 |
| 516.1681 | 516.1681 |
| 516.1680 | 516.1680 |
| 516.1679 | 516.1679 |
| 516.1678 | 516.1678 |
| 516.1677 | 516.1677 |
| 516.1676 | 516.1676 |
| 516.1675 | 516.1675 |
| 516.1674 | 516.1674 |
| 516.1673 | 516.1673 |
| 516.1672 | 516.1672 |
| 516.1671 | 516.1671 |
| 516.1670 | 516.1670 |
| 516.1669 | 516.1669 |
| 516.1668 | 516.1668 |
| 516.1667 | 516.1667 |
| 516.1666 | 516.1666 |
| 516.1665 | 516.1665 |
| 516.1663 | 516.1664 |
| 516.1664 | 516.1663 |
| 516.1662 | 516.1662 |
| 516.1661 | 516.1661 |
| 516.1660 | 516.1660 |
| 516.1659 | 516.1659 |
| 516.1658 | 516.1658 |
| 516.1657 | 516.1657 |
| 516.1656 | 516.1656 |
| 516.1655 | 516.1655 |
| 516.1654 | N/A      |
| 516.1653 | 516.1653 |
| 516.1652 | 516.1652 |
| 516.1651 | 516.1651 |
| 516.1650 | 516.1650 |
| 516.1649 | 516.1649 |
| 516.1648 | 516.1648 |
| 515.*    | 515.*    |
| 514.*    | 514.*    |

## supported tracy versions

None built in, you need to reply these.

## usage

simply call `init` from `prof.dll` to begin writing to a file inside `data/profiler`

init returns `"0"` on success and prints the file it writes to (`utracy: capturing to <path>`) to the server log. any other return value is an error message.

call `destroy` to stop the capture: it stops recording, writes out the queued events and closes the file. the server keeps running.

the hooks stay installed after `destroy`, so a process can capture only once: a second `init` returns an error instead of starting again. restart the server for a new capture.

```dm
/proc/prof_init()
    var/lib

    switch(world.system_type)
        if(MS_WINDOWS) lib = "prof.dll"
        if(UNIX) lib = "libprof.so"
        else CRASH("unsupported platform")

    var/init = call_ext(lib, "init")()
    if("0" != init)
        CRASH("[lib] init error: [init]")

/world/New()
    prof_init()
    . = ..()
```

## building

no build system included, simply invoke your preferred c11 compiler.
examples:

(AA recommended: If you have the MSVC++ buildchain, open `x86 Native Tools Command Prompt for VS 2022` and then cd to this repo. `cl` should be on your path inside of that CLI environment)
(Absolucy recommended: just use clang on windows, tbh)

```console
cl.exe /nologo /std:c11 /O2 /LD /DNDEBUG prof.c ws2_32.lib /Fe:prof.dll /experimental:c11atomics
```

```console
clang.exe -std=c11 -m32 -shared -Ofast3 -DNDEBUG -fuse-ld=lld-link prof.c -lws2_32 -o prof.dll
```

```console
gcc -D_FILE_OFFSET_BITS=64 -std=c11 -m32 -shared -fPIC -Ofast -s -DNDEBUG prof.c -pthread -o libprof.so
```

to cap the size of a capture, build with `-DUTRACY_MAX_CAPTURE_BYTES=<bytes>` (for example `10000000000ull` for 10 GB). past the cap the profiler stops recording on its own and closes the file on `destroy`. without the define there is no cap.

## adding a new byond version (linux)

the profiler hooks byond through a row of 11 addresses per build in `offsets/linux.h` (globals, functions, struct layout, hook prologue sizes). a build without a row is refused with `byond version unsupported`. `tools/find_offsets.py` derives the row for a new build from the row of a build that already has one. it needs python 3.10+ and nothing else.

1. download both builds' `libbyond.so` (the newest build with a row as the reference, and the new one):

```console
tools/fetch_byond.sh 516.1682 /tmp/b1682
tools/fetch_byond.sh 516.1689 /tmp/b1689
```

2. derive the row; it is printed with the new library's sha256, together with a report on stderr:

```console
tools/find_offsets.py --ref-so /tmp/b1682/libbyond.so --ref-build 1682 --new-so /tmp/b1689/libbyond.so --new-build 1689
```

3. if it passes, run it again with `--write`: this inserts the row into `offsets/linux.h` in build order and raises `BYOND_MAX_BUILD` when the new build is the highest. it refuses to overwrite a different existing row.

4. build `libprof.so` (see building), load it in a test server of the new build, start and stop a capture, and check that the decoded capture has proc names, files and lines. add the build to the table under supported byond versions.

5. the row is valid only for the exact `libbyond.so` it was derived from. before using it on a server, compare that server's `libbyond.so` sha256 with the one the script printed.

how the fields are found, and when the script gives up:

- the six globals (strings, miscs, procdefs and their lengths): every instruction in the reference build that uses the old address is looked up in the new build by its surrounding bytes, and the new address is read from the same place. it needs at least 5 agreeing sites and 90 % agreement.
- the three hooked functions (exec_proc, server_tick, send_maps): two independent methods must give the same address: the calls and references to the function, found by their surrounding bytes, and the function's own first bytes compared with every function start in the new build.
- the procdef layout is carried over from the reference row after a check that the procdef size still appears next to the procdefs uses. the path and bytecode offsets inside a procdef cannot be checked this way: a wrong bytecode offset shows up as missing files and lines in the capture (step 4).
- the prologue sizes are carried over only when the first bytes of each new function equal the reference function's, except 4-byte absolute data addresses inside an instruction (such as `mov eax, [global]`), which may differ when both builds' values point into data sections.

if any check fails, the script prints why, prints no row and exits with 1. it does not guess: a wrong row crashes the server when a capture starts. then pick a closer reference build, or find the failed field by hand (`--objdump` prints the first instructions of the functions it found).

`tools/test_find_offsets.sh [dir]` is the self-test: it rebuilds the rows of 516.1680, 1681, 1682, 1689 and 1694 from the build before each, checks that a wrong reference row is refused, and checks `--write`. `dir` holds `<build>/libbyond.so`; missing builds are downloaded.

windows (`byondcore.dll`, `offsets/windows.h`) is not covered.

## remarks

byond-tracy is in its infancy and is not production ready for live servers.
