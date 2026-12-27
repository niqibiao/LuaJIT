# LuaJIT (Android ARM64 MCode Pool Fork)

> **Note:** The original upstream notice remains untouched in [`README`](README), and full LuaJIT HTML documentation remains in [`doc/luajit.html`](doc/luajit.html).

## What This Fork Is

This fork tracks official LuaJIT `v2.1` (baseline commit [`b82d612fe6d4d9901e63cb9fb9d7ddd201b03180`](https://github.com/LuaJIT/LuaJIT/commit/b82d612fe6d4d9901e63cb9fb9d7ddd201b03180)) and focuses on enabling LuaJIT's JIT compiler reliably on Android ARM64. In a nutshell, it prevents machine-code (mcode) virtual address exhaustion and fragmentation in large host processes, retains reserved virtual addresses across `lj_trace_flushall()` and `lua_close()`, ensures Android 15 16KB page-size compatibility, avoids NDK `libunwind` CIE/FDE crashes, and degrades gracefully to the interpreter instead of terminating the process when restricted ROMs or SELinux policies deny anonymous `execmem`.

## What Changed vs Upstream

### Modified and Added Files

- `src/lj_mcode.c`, `src/lj_mcode.h`: Adds the constructor-time static `PROT_NONE` mcode VA pool, startup `execmem` probe, in-place page reclamation (`lj_mcode_reset`), pool acquisition/stats helpers (`lj_mcode_acquire`, `lj_mcode_exec_allowed`, `lj_mcode_pool_stats`), non-fatal `mcode_protfail()` / `lj_mcode_abort()` handling, and `mcodeal_cnt` circuit breaker (~630 lines added).
- `src/lj_trace.c`: Switches `lj_trace_flushall()` from `lj_mcode_free(J)` to `lj_mcode_reset(J)`, and reorders `trace_stop()` to patch parent side-trace exits and call `lj_mcode_commit()` before publishing JIT bytecodes (`BC_JLOOP`, `BC_JFORI`, `BC_JFUNCF`) and trace links.
- `src/lib_jit.c`, `src/lj_dispatch.c`: Gates `JIT_F_ON` in `jit_init()` and `luaJIT_setmode()` on `lj_mcode_exec_allowed()`, and calls `lj_mcode_acquire(J)` during VM initialization.
- `src/lj_jit.h`: Adds `mcodeal_cnt` and `mcpool_owned` fields to `jit_State`.
- `src/lj_arch.h`: Defaults `LJ_PAGESIZE` to `16384` and `LJ_NO_UNWIND` to `1` when `__ANDROID__` is defined.
- `tools/android/build_android.sh`, `tools/android/test_mcode_pool.c`, `tools/android/test_mcode_pool_v5.c`, `tools/android/test_mcode_dlopen.c`, `.gitattributes`: Adds the Android `arm64-v8a` 16KB-aligned build script (with LF line endings enforced) and automated V1–V6 plus `dlopen` verification harnesses.

### Key Mechanisms

- **Constructor-time `PROT_NONE` static VA pool (near-first, far-fallback):** An `__attribute__((constructor(101)))` initializer performs a `malloc`-free scan of `/proc/self/maps` and reserves a contiguous `PROT_NONE` mapping (default `4 MiB`, falling back through `2 MiB`, `1 MiB`, and `512 KiB`) via `MAP_FIXED_NOREPLACE` within direct-branch range (`±62 MiB` on ARM64) of `lj_vm_exit_handler`. If no nearby gap is available, it falls back to an anywhere `PROT_NONE` reservation compatible with upstream indirect exit stubs. Idle reservation uses `0 kB` physical RSS, and a destructor unmaps the pool on library unload if unowned.
- **64KB chunking and runtime page-size alignment:** `mcode_chunk_size()` aligns `sizemcode` (default `64 KiB`) and `maxmcode` (default `2048 KiB`, clamped to pool size when owned) to `max(sysconf(_SC_PAGESIZE), LJ_PAGESIZE)` and hands out sequential chunks inside the pool via `mprotect(RW)`/`mprotect(RX)` without calling `mmap()`/`munmap()`.
- **In-place reset on `lj_trace_flushall()`:** `lj_mcode_reset()` deregisters mcode and reclaims physical pages via `mprotect(PROT_NONE)` + `madvise(MADV_DONTNEED)` while keeping both the VA reservation and VM ownership intact.
- **Physical-page reclamation on `lua_close()`:** `lj_mcode_free()` runs `PROT_NONE` + `MADV_DONTNEED` (returning pool RSS to `0 kB`) and releases ownership without calling `munmap()`, so subsequent `luaL_newstate()` cycles (such as hot relogin) reuse the exact same near VA range.
- **`J->mcmin` / `J->mcmax` synchronization:** Keeps `J->mcmin` and `J->mcmax` synchronized to `[pool.base, pool.base + pool.size)` on acquire, chunk allocation, and in-place reset.
- **Startup `execmem` probe and non-fatal `mcode_protfail()`:** Probes an anonymous `RW -> RX` transition once at startup; if denied at startup or on any later `mprotect()` (`EACCES`/`EPERM`), disables `JIT_F_ON`, blocks `jit.on()` from re-enabling JIT, and falls back to interpreter execution via `LJ_TRERR_MCODEAL` instead of calling `exit(EXIT_FAILURE)`, with reentrancy and Lua stack-balance guards in `lj_mcode_abort()`.
- **Commit-before-publish in `trace_stop()`:** Patches parent side-trace exits and commits `mprotect(RX)` before writing JIT bytecodes (`BC_JLOOP`/`BC_JFORI`/`BC_JFUNCF`), preventing half-published executable references if `mprotect(RX)` fails.
- **`mcodeal_cnt` circuit breaker:** Automatically turns off `JIT_F_ON` after `LJ_MCODEAL_MAX` (`3`) consecutive OS mcode allocation failures so VA-exhausted states stop thrashing the trace compiler.
- **Android 15 & NDK defaults:** Sets `LJ_PAGESIZE=16384` and `LJ_NO_UNWIND=1` by default on `__ANDROID__` to support 16KB-page devices and prevent NDK `libunwind` CIE/FDE crashes across JIT frames.

### Platform Scope and Compile-Time Switches

- The pool is gated by `LJ_TARGET_MCODE_POOL` (`!defined(LUAJIT_DISABLE_MCODE_POOL) && LJ_TARGET_LINUX && defined(LJ_TARGET_JUMPRANGE) && !LJ_TARGET_MIPS`), restricting it to Linux/Android non-MIPS targets with bounded jump ranges.
- **Windows, macOS, and iOS remain untouched on the upstream mcode path.**
- Define `-DLUAJIT_DISABLE_MCODE_POOL` to disable the pool and revert Linux/Android builds to the upstream allocator.
- Define `-DLJ_MCODE_POOL_SIZE=<bytes>` (default `4u * 1024u * 1024u`) to adjust the reserved pool capacity at compile time.

## Comparison with Upstream's Approach

Upstream LuaJIT commit [`68354f44`](https://github.com/LuaJIT/LuaJIT/commit/68354f444728ef99bb51bb4d86e8f1b40853a898) (*"Allow mcode allocations outside of the jump range to the support code"*) is included in our `b82d612f` baseline and solves ARM64's classic `±128 MiB` failure by emitting indirect exit stubs (`ldr lr, [gl, K64_VXH]; blr lr` / `br lr`) whenever mcode is mapped too far from `lj_vm_exit_handler` / `lj_vm_exit_interp`. This fork builds on top of `68354f44` rather than replacing it, targeting long-lived mobile host processes with heavy VA churn and strict ROM policies.

| Dimension | Upstream (`68354f44` / `b82d612f`) | This Fork (`MCodeVAPool`) |
| :--- | :--- | :--- |
| Placement & exit branches | Allocates via `mmap` with pseudo-random 64KB hints inside `[mcmin, mcmax]`; falls back to `mmap(0, sz)` with indirect exit stubs when near space is full. | Deterministically reserves a contiguous `PROT_NONE` pool near `lj_vm_exit_handler` at library load time, keeping direct branch exits; falls back to a far `PROT_NONE` pool using `68354f44` indirect stubs if no near gap exists. |
| Inter-trace range constraint | All simultaneously live mcode areas in one VM must still fit within `[mcmin, mcmax]`; when hint probing fails, VM must flush and move to a new range. | All chunks for the owning VM come sequentially from the single contiguous pool (`[mcmin, mcmax]` fixed to pool bounds), never failing hint probes. |
| `lj_trace_flushall()` & `lua_close()` | Calls `munmap()` on every mcode area; repeated flushes/relogins expose VA holes to host allocations and fragment VMAs. | Reclaims physical pages in place via `PROT_NONE` + `MADV_DONTNEED` (`0 kB` RSS after close) without calling `munmap()`, preserving the VA range across flushes and hot relogins. |
| Behavior under `±62 MiB` fragmentation + 28x `flushall` (`W6`) | Survives via `68354f44`, but drifts to **3 fragmented `r-xp` VMAs** up to **`~10.3 GiB`** (`10,530–10,543 MiB`) from anchor; 10x hot relogin takes `0.86 ms`. | Stays locked to **1 contiguous VMA at `~4.2 MiB`** (`4.18–4.22 MiB`) from anchor; 10x hot relogin takes `0.72 ms` (**`15.7%` faster**). |
| Steady-state JIT performance (`W1–W5`) | Baseline (`0%`). | No measurable overhead (`-3.35%` to `+1.15%`, within per-process ASLR variance). |
| Restricted ROM / SELinux `execmem` denial | `mcode_protfail()` invokes panic handler or `exit(EXIT_FAILURE)`, terminating the host app. | Startup probe and non-fatal `mcode_protfail()` cleanly disable JIT and fall back to interpreter mode. |
| Startup VA footprint & multi-VM support | `0 B` startup VA; every concurrent `lua_State` uses the same dynamic allocator. | Reserves `4 MiB` VA at process/library load (`0 kB` idle RSS); single-owner pool (a second concurrent `lua_State` falls back cleanly to upstream `mcode_alloc()`). |
| `maxmcode` limit & portability | `maxmcode` only bounded by OS VA and jump range; portable across all LuaJIT targets. | Owning VM's effective `maxmcode` is clamped to pool size (default `4 MiB`, configurable via `LJ_MCODE_POOL_SIZE`); relies on GCC/Clang `constructor`/`destructor` and `__atomic_*` builtins (Linux/Android only). |
| C++ exception unwinding on Android | Follows build flags (`LJ_NO_UNWIND` off unless `-DLUAJIT_NO_UNWIND` is passed). | Defaults `LJ_NO_UNWIND=1` on Android to prevent NDK `libunwind` crashes; C++ exceptions cannot unwind across Lua frames. |
| Maintenance & upstreaming | Upstream mainline; zero rebase cost. | Adds ~600 lines of C code requiring ongoing rebase against `upstream/v2.1`; pragmatic process-global design is not intended for direct upstream submission as-is. |

### Summary of Trade-Offs

- **Why choose upstream `v2.1` as-is:** Minimal complexity, zero rebase maintenance, no startup VA reservation, uniform behavior for multi-VM processes, and `68354f44` already prevents hard JIT failure when nearby VA is unavailable.
- **Why choose this fork:** Deterministic near-branch placement on ARM64, zero VMA fragmentation across `flushall` and hot relogins, non-fatal `execmem` fallback on restricted Android ROMs, zero steady-state overhead vs upstream, and ~15.7% faster hot-relogin recovery under severe VA fragmentation.
- **Costs to keep in mind:** `4 MiB` startup virtual address reservation (`0 kB` physical memory when idle), single-owner pool with upstream fallback for concurrent secondary VMs, `maxmcode` capped at `LJ_MCODE_POOL_SIZE` for the pool owner, GCC/Clang constructor/atomic dependency on Linux/Android, no C++ exception unwinding across Lua frames on Android (`LJ_NO_UNWIND=1`), and ongoing rebase effort (~600 lines of C).

## Benchmarks

Measured on an **Android 15 (API 35) ARM64 phone (Snapdragon 8+ Gen 1, Linux 5.10 GKI kernel, 4KB page size, SELinux enforcing)**. Each workload ran 2 independent full passes (Run 1 and Run 2, each taking the `CLOCK_MONOTONIC` median of 5 timed iterations after warmup) to average out per-process ASLR layout variance. All configurations produced identical numerical checksums on every workload.

- **Legacy Off:** legacy LuaJIT 2.1.0-beta3 interpreter (`jit.off()`).
- **New Off:** this fork (`49606e41`) with `jit.off()` (stayed within `-3.8%` to `+5.1%` of Legacy Off, confirming that speedups come from JIT rather than interpreter changes).
- **Upstream On:** clean upstream `b82d612f` with `jit.on()` (built with identical flags: `-O2 -DLUAJIT_ENABLE_LUA52COMPAT -DLUAJIT_NO_UNWIND -Wl,-z,max-page-size=16384`).
- **Fork On (Near):** this fork with `jit.on()`, static pool locked near anchor (`4.17–4.50 MiB`).
- **Fork On (Far):** same fork binary forced into the far fallback pool (`~1,023.9 MiB` from anchor) via `LD_PRELOAD`, verifying indirect exit stub performance.

### W1–W5 Two-Run Mean Latency & Speedup

| Workload | Legacy Off (`ms`) | Upstream On (`ms`) | Fork Near (`ms`) | Fork Far (`ms`) | Fork Near vs Legacy Off | Fork Near vs Upstream On | Fork Far vs Fork Near |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `W1 TableArith` | 218.00 | 14.55 | 14.55 | 14.57 | **14.98x** | `+0.00%` | `+0.17%` |
| `W2 Math3D` | 63.55 | 1.19 | 1.16 | 1.16 | **55.02x** | `-3.35%` | `+0.00%` |
| `W3 OOP StateTick` | 20.06 | 3.46 | 3.50 | 3.55 | **5.72x** | `+1.15%` | `+1.43%` |
| `W4 StringTableHash` | 198.62 | 38.03 | 37.80 | 39.89 | **5.25x** | `-0.60%` | `+5.54%` |
| `W5 CBridgeMix` | 44.89 | 18.52 | 18.63 | 18.61 | **2.41x** | `+0.62%` | `-0.13%` |

- **Allocation sinking (`W2 Math3D`):** Sampled over one iteration with `collectgarbage('stop')`, temporary Lua heap allocations drop from **`62,500.6 KB`** (both legacy and new interpreters) to **`0.9 KB`** (all JIT configurations), eliminating **99.999%** of temporary GC garbage.

### W6 Fragmentation + 28x Full-Pool `flushall` Stress Comparison

Pre-fills `±62 MiB` around the exit handler anchor with 64KB anonymous mappings to simulate long-running host VA fragmentation, sets `maxmcode=256, sizemcode=64`, compiles 3,800 fat closures (triggering 28 full-pool `flushall` cycles on both builds), then runs `W1` and 10 hot-relogin (`lua_close` + `luaL_newstate` + trace compile) cycles.

| Metric | Upstream `b82d612f` (R1 / R2) | This Fork `49606e41` (R1 / R2) | Comparison |
| :--- | :--- | :--- | :--- |
| Pre-fill `±62 MiB` filler blocks | 989 (61.81 MB) / 990 (61.88 MB) | 924 (57.75 MB) / 926 (57.88 MB) | ~4 MiB delta is the constructor-reserved pool |
| Compiles / aborts / flushes | 3,805 / 28 / 28 | 3,805 / 28 / 28 | Identical trace behavior |
| Stress phase (`pressure_ms`) | 253.85 / 259.44 (mean 256.64 ms) | 257.62 / 253.76 (mean 255.69 ms) | `-0.37%` (no in-place reset overhead) |
| Post-stress `W1` (`post_w1_ms`) | 14.60 / 14.56 ms | 14.51 / 14.68 ms | Full JIT throughput maintained |
| Active anonymous `r-xp` VMAs | **3 / 3** | **1 / 1** | Zero VMA fragmentation |
| Max mcode distance from anchor | **10,543.20 / 10,530.07 MiB (~10.3 GiB)** | **4.22 / 4.18 MiB (~4.2 MiB)** | Locked inside `±128 MiB` direct-branch window |
| 10x hot relogin (`relogin10_ms`) | 0.86 / 0.86 ms (mean 0.86 ms) | **0.74 / 0.71 ms (mean 0.72 ms)** | **`15.70%` faster** (`10/10` traces compiled) |
| Pool RSS after `lua_close` | N/A (`munmap`) | **0 kB / 0 kB** | Physical pages returned while VA stays reserved |

## Build

### Android (`arm64-v8a`)

Android NDK r27+ is recommended (NDK r23–r26 also support `-Wl,-z,max-page-size=16384`). The helper script builds `libluajit.a` and `libluajit.so` (`BUILDMODE=mixed`, `TARGET_SONAME=libluajit.so`) with `-DLUAJIT_NO_UNWIND` and `-Wl,-z,max-page-size=16384`, then prints ELF `LOAD` alignment (`0x4000`) and `INIT_ARRAY` checks:

```bash
ANDROID_NDK_HOME=/path/to/android-ndk bash tools/android/build_android.sh
```

Optional environment overrides: `API_LEVEL` (default `21`), `OUT_DIR` (default `build/android/arm64-v8a`), `HOST_CC` (default `gcc`), `JOBS`, and `BUILD_CLEAN` (default `1`). To customize flags (for example `-DLUAJIT_ENABLE_LUA52COMPAT`, `-DLJ_MCODE_POOL_SIZE=...`, or `-DLUAJIT_DISABLE_MCODE_POOL`), append them to `XCFLAGS` in `tools/android/build_android.sh` or invoke `make -C src` directly.

**Android 15 16KB packaging note:** Ensure your Gradle configuration sets `android.packaging.jniLibs.useLegacyPackaging = false` (or `packagingOptions { jniLibs { useLegacyPackaging = false } }` on older AGP versions) so uncompressed 16KB-aligned `.so` libraries load directly from the APK on 16KB-page devices.

### Linux

```bash
make -C src -j"$(nproc)"
# Optional: disable the static pool or override pool size
make -C src clean && make -C src -j"$(nproc)" XCFLAGS="-DLUAJIT_DISABLE_MCODE_POOL"
make -C src clean && make -C src -j"$(nproc)" XCFLAGS="-DLJ_MCODE_POOL_SIZE=8388608"
```

### Windows (MSVC)

Open a **Visual Studio Developer Command Prompt** (x64 or x86) and run `src\msvcbuild.bat` (Windows uses the unmodified upstream mcode allocator):

```cmd
cd src
msvcbuild.bat
```

See the header of `src/msvcbuild.bat` for optional arguments (`nogc64`, `lua52compat`, `debug`, `amalg`, `static`, `mixed`).

## Testing

The verification harnesses under `tools/android/` run both on native Linux x86_64/ARM64 hosts and cross-compiled for Android ARM64 devices (via NDK `clang --target=aarch64-linux-android21` and pushed to `/data/local/tmp`).

### Building and Running on Linux

```bash
# Build static + shared libraries first
make -C src -j"$(nproc)" BUILDMODE=mixed libluajit.a libluajit.so

# 1. Core pool, lifecycle, multi-VM, unwind, and A/B sanity suite (V1-V4, V6a, V6b)
cc -O2 -Isrc tools/android/test_mcode_pool.c src/libluajit.a -lm -ldl -o /tmp/test_mcode_pool
/tmp/test_mcode_pool

# 2. mprotect(PROT_EXEC) EACCES fault-injection suite (V5a-V5d)
cc -O2 -Isrc tools/android/test_mcode_pool_v5.c src/libluajit.a -Wl,--wrap=mprotect -lm -ldl -o /tmp/test_mcode_pool_v5
TEST_FAIL_EXEC_AT=1 /tmp/test_mcode_pool_v5 v5a
TEST_FAIL_EXEC_AT=2 /tmp/test_mcode_pool_v5 v5b
TEST_FAIL_EXEC_AT=4 /tmp/test_mcode_pool_v5 v5c
TEST_FAIL_EXEC_AT=2 /tmp/test_mcode_pool_v5 v5d

# 3. Dynamic library constructor/destructor lifecycle test (dlopen / lua_close / dlclose)
cc -O2 tools/android/test_mcode_dlopen.c -ldl -o /tmp/test_mcode_dlopen
/tmp/test_mcode_dlopen src/libluajit.so
```

For Android ARM64, replace `cc` with `$NDK/toolchains/llvm/prebuilt/<host>/bin/clang --target=aarch64-linux-android21` and link against `build/android/arm64-v8a/libluajit.a` (or pass `libluajit.so` to `test_mcode_dlopen`).

### Test Coverage Summary

- `tools/android/test_mcode_pool.c`:
  - **V1:** Constructor-time `PROT_NONE` (`---p`) reservation within direct-branch range of `lj_vm_exit_handler` and `0 kB` idle RSS in `/proc/self/smaps`.
  - **V2:** 25+ full-pool rollover in-place resets (`maxmcode=256, sizemcode=64`), `maxtrace=32` rollover flush, and explicit `jit.flush()` with pool base unchanged and `jit.status() == true`.
  - **V3:** 50x hot-relogin (`lua_close` + `luaL_newstate`) VA reuse under surrounding `mmap` fragmentation, verifying unchanged base, `---p` protection, and `0 kB` post-close RSS.
  - **V4:** Concurrent primary + secondary `lua_State` isolation (primary owns pool, secondary falls back to upstream allocator, independent flushes, pool re-acquisition by a third VM after primary closes).
  - **V6a:** Unwind stability across 2,000 `pcall` + 200 `xpcall` mixed JIT and C `luaL_error` throws with zero crashes.
  - **V6b:** Pure Lua A/B benchmark (20.48M table+add operations) verifying identical checksums and JIT speedup over `jit.off()`.
- `tools/android/test_mcode_pool_v5.c`: Uses `-Wl,--wrap=mprotect` to inject `EACCES` on `PROT_EXEC` transitions across `v5a` (startup probe denied), `v5b` (first runtime trace commit denied), `v5c` (mid-run denial after live traces exist), and `v5d` (abort-path reentrancy and zero Lua stack delta).
- `tools/android/test_mcode_dlopen.c`: Loads `libluajit.so` via `dlopen()`, checks constructor `---p` reservation with `0 kB` RSS, confirms active RSS `> 0` after JIT compilation, verifies `---p` + `0 kB` RSS after `lua_close()`, and confirms no VA leak if `dlclose()` unloads the library.

## Integration Notes

- **Enable selectively with a kill switch:** Enable JIT on Android `arm64-v8a` only (where 64-bit GC64 and this pool are validated) and keep a runtime kill switch (`jit.off()` or `luaJIT_setmode(L, 0, LUAJIT_MODE_ENGINE | LUAJIT_MODE_OFF)`) controlled by host configuration.
- **Do not enable `LUAJIT_USE_SYSMALLOC`:** On Android 11+, the system allocator (Scudo) can return pointers with top-byte tags (TBI/MTE), which are corrupted by LuaJIT's GC64 47-bit pointer representation (`LJ_GCVMASK`). Keep the built-in `lj_alloc` allocator, which obtains memory directly via `mmap()` and is unaffected.
- **Match bytecode tool version and GC64 mode:** Precompiled Lua bytecode must be generated by a `luajit -b` binary built from the **same LuaJIT version, GC64 mode, and compatibility flags** (such as `LUAJIT_ENABLE_LUA52COMPAT` if enabled in the host).
- **Serialize worker-thread GC and host calls with JIT compilation/flush:** A `lua_State` is strictly single-threaded; never allow background threads to trigger GC steps, C API calls, trace compilation, or `lj_trace_flushall()` concurrently with execution or `mprotect()` transitions.

## Syncing with Upstream

Fork changes are concentrated in `src/lj_mcode.c`, `src/lj_mcode.h`, minimal hooks in `src/lj_trace.c`, `src/lib_jit.c`, `src/lj_dispatch.c`, `src/lj_jit.h`, and `src/lj_arch.h`, plus `tools/android/` and `README.md`. Because `v2.1` is published history, sync with official LuaJIT `v2.1` by merging rather than rebasing:

```bash
git remote add upstream https://github.com/LuaJIT/LuaJIT.git   # once
git fetch upstream
git checkout v2.1
git merge upstream/v2.1
```

Conflicts are typically confined to `src/lj_mcode.c`; after resolving them, rebuild and re-run `tools/android/test_mcode_pool.c`, `tools/android/test_mcode_pool_v5.c`, and `tools/android/test_mcode_dlopen.c`. If you want to maintain a single-commit patch series, rebase on a separate branch instead of rewriting `v2.1`.

## License

LuaJIT is free software released under the MIT license. Copyright (C) 2005-2026 Mike Pall (with Lua 5.1/5.2 components Copyright (C) 1994-2012 Lua.org, PUC-Rio, and dlmalloc released to the public domain). Fork modifications are released under the same MIT license. See [`COPYRIGHT`](COPYRIGHT) and `src/luajit.h` for the full copyright notice.
