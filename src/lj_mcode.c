/*
** Machine code management.
** Copyright (C) 2005-2026 Mike Pall. See Copyright Notice in luajit.h
*/

#define lj_mcode_c
#define LUA_CORE

#include "lj_obj.h"
#if LJ_HASJIT
#include "lj_gc.h"
#include "lj_err.h"
#include "lj_jit.h"
#include "lj_mcode.h"
#include "lj_trace.h"
#include "lj_dispatch.h"
#include "lj_prng.h"
#endif
#if LJ_HASJIT || LJ_HASFFI
#include "lj_vm.h"
#endif

/* -- OS-specific functions ----------------------------------------------- */

#if LJ_HASJIT || LJ_HASFFI

/* Define this if you want to run LuaJIT with Valgrind. */
#ifdef LUAJIT_USE_VALGRIND
#include <valgrind/valgrind.h>
#endif

#if LJ_TARGET_WINDOWS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#endif

#if LJ_TARGET_IOS
void sys_icache_invalidate(void *start, size_t len);
#endif

/* Synchronize data/instruction cache. */
void lj_mcode_sync(void *start, void *end)
{
#ifdef LUAJIT_USE_VALGRIND
  VALGRIND_DISCARD_TRANSLATIONS(start, (char *)end-(char *)start);
#endif
#if LJ_TARGET_X86ORX64
  UNUSED(start); UNUSED(end);
#elif LJ_TARGET_WINDOWS
  FlushInstructionCache(GetCurrentProcess(), start, (char *)end-(char *)start);
#elif LJ_TARGET_IOS
  sys_icache_invalidate(start, (char *)end-(char *)start);
#elif LJ_TARGET_PPC
  lj_vm_cachesync(start, end);
#elif defined(__GNUC__) || defined(__clang__)
  __clear_cache(start, end);
#else
#error "Missing builtin to flush instruction cache"
#endif
}

#endif

#if LJ_HASJIT

#if !defined(LUAJIT_DISABLE_MCODE_POOL) && LJ_TARGET_LINUX && defined(LJ_TARGET_JUMPRANGE) && !LJ_TARGET_MIPS
#define LJ_TARGET_MCODE_POOL	1
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE	0x100000
#endif
#ifndef LJ_MCODE_POOL_SIZE
#define LJ_MCODE_POOL_SIZE	(4u * 1024u * 1024u)
#endif
#define LJ_MCODEAL_MAX		3u
static void mcpool_disable_exec(void);
#else
#define LJ_TARGET_MCODE_POOL	0
#endif

#if LUAJIT_SECURITY_MCODE != 0 || LJ_TARGET_MCODE_POOL
/* Protection twiddling failed. Probably due to kernel security. */
static LJ_NORET LJ_NOINLINE void mcode_protfail(jit_State *J)
{
#if LJ_TARGET_MCODE_POOL
  mcpool_disable_exec();
  J->flags &= ~(uint32_t)JIT_F_ON;
  lj_dispatch_update(J2G(J), 0);
  if (J->state != LJ_TRACE_IDLE)
    lj_trace_err(J, LJ_TRERR_MCODEAL);
#endif
  {
    lua_CFunction panic = J2G(J)->panic;
    if (panic) {
      lua_State *L = J->L;
      setstrV(L, L->top++, lj_err_str(L, LJ_ERR_JITPROT));
      panic(L);
    }
    exit(EXIT_FAILURE);
  }
}
#endif

#if LJ_TARGET_WINDOWS

#define MCPROT_RW	PAGE_READWRITE
#define MCPROT_RX	PAGE_EXECUTE_READ
#define MCPROT_RWX	PAGE_EXECUTE_READWRITE

static void *mcode_alloc_at(uintptr_t hint, size_t sz, DWORD prot)
{
  return LJ_WIN_VALLOC((void *)hint, sz,
		       MEM_RESERVE|MEM_COMMIT|MEM_TOP_DOWN, prot);
}

static void mcode_free(void *p, size_t sz)
{
  UNUSED(sz);
  VirtualFree(p, 0, MEM_RELEASE);
}

static void mcode_setprot(jit_State *J, void *p, size_t sz, DWORD prot)
{
#if LUAJIT_SECURITY_MCODE != 0
  DWORD oprot;
  if (!LJ_WIN_VPROTECT(p, sz, prot, &oprot)) mcode_protfail(J);
#else
  UNUSED(J); UNUSED(p); UNUSED(sz); UNUSED(prot);
#endif
}

#elif LJ_TARGET_POSIX

#include <sys/mman.h>

#ifndef MAP_ANONYMOUS
#define MAP_ANONYMOUS	MAP_ANON
#endif

/* Check for macOS hardened runtime. */
#if defined(LUAJIT_ENABLE_OSX_HRT) && LUAJIT_SECURITY_MCODE != 0 && defined(MAP_JIT) && __ENVIRONMENT_MAC_OS_X_VERSION_MIN_REQUIRED__ >= 110000
#include <pthread.h>
#define MCMAP_CREATE	MAP_JIT
#else
#define MCMAP_CREATE	0
#endif

#define MCPROT_RW	(PROT_READ|PROT_WRITE)
#define MCPROT_RX	(PROT_READ|PROT_EXEC)
#define MCPROT_RWX	(PROT_READ|PROT_WRITE|PROT_EXEC)
#ifdef PROT_MPROTECT
#define MCPROT_CREATE	(PROT_MPROTECT(MCPROT_RWX))
#elif MCMAP_CREATE
#define MCPROT_CREATE	PROT_EXEC
#else
#define MCPROT_CREATE	0
#endif

static void *mcode_alloc_at(uintptr_t hint, size_t sz, int prot)
{
  void *p = mmap((void *)hint, sz, prot|MCPROT_CREATE, MAP_PRIVATE|MAP_ANONYMOUS|MCMAP_CREATE, -1, 0);
  if (p == MAP_FAILED) return NULL;
#if MCMAP_CREATE
  pthread_jit_write_protect_np(0);
#endif
  return p;
}

static void mcode_free(void *p, size_t sz)
{
  munmap(p, sz);
}

static void mcode_setprot(jit_State *J, void *p, size_t sz, int prot)
{
#if LUAJIT_SECURITY_MCODE != 0
#if MCMAP_CREATE
  UNUSED(J); UNUSED(p); UNUSED(sz);
  pthread_jit_write_protect_np((prot & PROT_EXEC));
  return 0;
#else
  if (mprotect(p, sz, prot)) mcode_protfail(J);
#endif
#else
  UNUSED(J); UNUSED(p); UNUSED(sz); UNUSED(prot);
#endif
}

#else

#error "Missing OS support for explicit placement of executable memory"

#endif

/* -- Runtime page size and static VA reservation pool -------------------- */

#if LJ_TARGET_MCODE_POOL

typedef struct MCodeVAPool {
  void *base;
  size_t size;
  size_t used;
  size_t active_hi;
  jit_State *owner;
  uint32_t resets;
  int init_state;	/* 0 = uninit, 1 = reserved, -1 = unavailable. */
  int exec_probed;	/* 0 = unprobed, 1 = allowed, -1 = denied. */
} MCodeVAPool;

static size_t g_mcode_pgsz;
static MCodeVAPool g_mcpool;
static int g_mcpool_once;	/* 0 = uninit, 1 = initializing, 2 = done. */

static size_t mcode_pagesize(void)
{
  size_t pg = __atomic_load_n(&g_mcode_pgsz, __ATOMIC_RELAXED);
  if (LJ_UNLIKELY(!pg)) {
    long s = sysconf(_SC_PAGESIZE);
    pg = (s > 0 && ((size_t)s & ((size_t)s - 1)) == 0) ? (size_t)s : (size_t)LJ_PAGESIZE;
    if (pg < (size_t)LJ_PAGESIZE)
      pg = (size_t)LJ_PAGESIZE;
    __atomic_store_n(&g_mcode_pgsz, pg, __ATOMIC_RELAXED);
  }
  return pg;
}

static uintptr_t mcode_jump_target(void)
{
  return (uintptr_t)(void *)lj_vm_exit_handler & ~(uintptr_t)0xffff;
}

static uintptr_t mcode_jump_range(void)
{
  return ((uintptr_t)1u << (LJ_TARGET_JUMPRANGE - 1)) - ((uintptr_t)1u << 21);
}

static int mcpool_in_range(uintptr_t addr, size_t sz,
			   uintptr_t target, uintptr_t range)
{
  uintptr_t end;
  if (!addr || !sz || addr > ~(uintptr_t)0 - sz)
    return 0;
  end = addr + sz;
  if (addr >= target)
    return (end - target) <= range;
  if (end <= target)
    return (target - addr) <= range;
  return (target - addr) <= range && (end - target) <= range;
}

/* Probe whether anonymous RW -> RX transitions are allowed by kernel/SELinux. */
static int mcpool_probe_exec(void)
{
  size_t pg = mcode_pagesize();
  void *p = mmap(NULL, pg, MCPROT_RW | MCPROT_CREATE,
		 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  int ok = -1;
  if (p != MAP_FAILED) {
    if (mprotect(p, pg, MCPROT_RX) == 0)
      ok = 1;
    (void)munmap(p, pg);
  }
  return ok;
}

static int mcpool_parse_hex(const char *s, const char *end, uintptr_t *out,
			    const char **next)
{
  uintptr_t v = 0;
  int digits = 0;
  while (s < end) {
    unsigned char c = (unsigned char)*s;
    uintptr_t d;
    if (c >= '0' && c <= '9') d = (uintptr_t)(c - '0');
    else if (c >= 'a' && c <= 'f') d = (uintptr_t)(c - 'a' + 10);
    else if (c >= 'A' && c <= 'F') d = (uintptr_t)(c - 'A' + 10);
    else break;
    if (v > (~(uintptr_t)0 >> 4))
      return 0;
    v = (v << 4) | d;
    digits++;
    s++;
  }
  if (!digits)
    return 0;
  *out = v;
  *next = s;
  return 1;
}

static void mcpool_consider_gap(uintptr_t gap_lo, uintptr_t gap_hi,
				uintptr_t target, uintptr_t range,
				size_t sz, size_t align,
				uintptr_t *cands, uintptr_t *dists,
				int *ncands, int max_cands)
{
  uintptr_t lo, hi, max_start, cand, dist;
  int i, pos;
  if (gap_lo > ~(uintptr_t)0 - (align - 1))
    return;
  lo = (gap_lo + align - 1) & ~(align - 1);
  hi = gap_hi & ~(align - 1);
  if (hi <= lo || hi - lo < sz)
    return;
  max_start = hi - sz;
  if (target <= lo) {
    cand = lo;
  } else if (target >= max_start) {
    cand = max_start;
  } else {
    cand = target & ~(align - 1);
    if (cand < lo) cand = lo;
    if (cand > max_start) cand = max_start;
  }
  if (!mcpool_in_range(cand, sz, target, range))
    return;
  dist = (cand >= target) ? (cand - target) : (target - cand);
  for (i = 0; i < *ncands; i++) {
    if (cands[i] == cand)
      return;
  }
  if (*ncands == max_cands && dist >= dists[max_cands - 1])
    return;
  pos = (*ncands < max_cands) ? (*ncands)++ : (max_cands - 1);
  while (pos > 0 && dist < dists[pos - 1]) {
    cands[pos] = cands[pos - 1];
    dists[pos] = dists[pos - 1];
    pos--;
  }
  cands[pos] = cand;
  dists[pos] = dist;
}

/* Malloc-free /proc/self/maps scan for constructor-time safety. */
static int mcpool_find_gaps(uintptr_t target, uintptr_t range,
			    size_t sz, size_t align,
			    uintptr_t *cands, int max_cands)
{
  uintptr_t dists[16];
  uintptr_t min_addr = 0x100000u;
  uintptr_t max_addr = LJ_64 ? ~(uintptr_t)0 : (uintptr_t)0xffff0000u;
  uintptr_t win_lo = (target > range + min_addr) ? (target - range) : min_addr;
  uintptr_t win_hi = (max_addr - target > range) ? (target + range) : max_addr;
  char buf[4096];
  size_t len = 0;
  int fd, skip = 0, ncands = 0;
  uintptr_t prev_end = win_lo;
  if (max_cands > 16) max_cands = 16;
  if (win_hi <= win_lo || win_hi - win_lo < sz)
    return 0;
  fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
  if (fd < 0)
    return 0;
  for (;;) {
    ssize_t n = read(fd, buf + len, sizeof(buf) - len);
    char *cur, *end;
    if (n <= 0) {
      if (n < 0 && errno == EINTR)
	continue;
      break;
    }
    len += (size_t)n;
    cur = buf;
    end = buf + len;
    while (cur < end) {
      char *nl = (char *)memchr(cur, '\n', (size_t)(end - cur));
      if (!nl)
	break;
      if (skip) {
	skip = 0;
      } else {
	uintptr_t seg_lo = 0, seg_hi = 0;
	const char *p = NULL;
	if (mcpool_parse_hex(cur, nl, &seg_lo, &p) && p < nl && *p == '-' &&
	    mcpool_parse_hex(p + 1, nl, &seg_hi, &p) && seg_hi > prev_end) {
	  if (seg_lo > win_hi) {
	    mcpool_consider_gap(prev_end, win_hi, target, range, sz, align,
				cands, dists, &ncands, max_cands);
	    prev_end = win_hi;
	    close(fd);
	    return ncands;
	  }
	  if (seg_lo > prev_end)
	    mcpool_consider_gap(prev_end, seg_lo, target, range, sz, align,
				cands, dists, &ncands, max_cands);
	  prev_end = seg_hi;
	  if (prev_end >= win_hi) {
	    close(fd);
	    return ncands;
	  }
	}
      }
      cur = nl + 1;
    }
    if (cur == buf && len == sizeof(buf)) {
      /* Discard overlong line without allocating memory. */
      skip = 1;
      len = 0;
    } else if (cur < end) {
      len = (size_t)(end - cur);
      memmove(buf, cur, len);
    } else {
      len = 0;
    }
  }
  close(fd);
  if (!skip && prev_end < win_hi)
    mcpool_consider_gap(prev_end, win_hi, target, range, sz, align,
			cands, dists, &ncands, max_cands);
  return ncands;
}

static void *mcpool_try_map(uintptr_t cand, size_t sz, int prot,
			    uintptr_t target, uintptr_t range)
{
  void *p = mmap((void *)cand, sz, prot | MCPROT_CREATE,
		 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
  if (p == MAP_FAILED && (errno == EINVAL || errno == EOPNOTSUPP)) {
    p = mmap((void *)cand, sz, prot | MCPROT_CREATE,
	     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  }
  if (p == MAP_FAILED)
    return NULL;
  if (!mcpool_in_range((uintptr_t)p, sz, target, range)) {
    (void)munmap(p, sz);
    return NULL;
  }
  return p;
}

static void *mcpool_find_and_map(size_t sz, int prot, size_t *out_sz)
{
  uintptr_t target = mcode_jump_target();
  uintptr_t range = mcode_jump_range();
  size_t pgsz = mcode_pagesize();
  size_t align = pgsz > 65536u ? pgsz : 65536u;
  uintptr_t cands[16];
  int ncands, i;
  sz = (sz + align - 1) & ~(align - 1);
  if (!sz || sz >= range)
    return NULL;
  ncands = mcpool_find_gaps(target, range, sz, align, cands, 16);
  for (i = 0; i < ncands; i++) {
    void *p = mcpool_try_map(cands[i], sz, prot, target, range);
    if (p) {
      if (out_sz) *out_sz = sz;
      return p;
    }
  }
  if (ncands == 0) {
    /* Fallback if /proc/self/maps is unreadable: deterministic nearby probes. */
    uintptr_t k;
    for (k = 1; k <= 16; k++) {
      uintptr_t off = k * sz;
      void *p;
      if (off >= range)
	break;
      if (~(uintptr_t)0 - target >= off) {
	p = mcpool_try_map(target + off, sz, prot, target, range);
	if (p) {
	  if (out_sz) *out_sz = sz;
	  return p;
	}
      }
      if (target > off) {
	p = mcpool_try_map(target - off, sz, prot, target, range);
	if (p) {
	  if (out_sz) *out_sz = sz;
	  return p;
	}
      }
    }
  }
  return NULL;
}

static void mcpool_set_reserved(void *p, size_t sz)
{
  g_mcpool.base = p;
  g_mcpool.size = sz;
  g_mcpool.used = 0;
  g_mcpool.active_hi = 0;
  g_mcpool.resets = 0;
  __atomic_store_n(&g_mcpool.init_state, 1, __ATOMIC_RELEASE);
}

static void mcpool_init_impl(void)
{
  static const size_t try_sizes[] = {
    LJ_MCODE_POOL_SIZE,
    2u * 1024u * 1024u,
    1u * 1024u * 1024u,
    512u * 1024u
  };
  size_t pgsz = mcode_pagesize();
  size_t align = pgsz > 65536u ? pgsz : 65536u;
  int probed = mcpool_probe_exec();
  size_t i;
  __atomic_store_n(&g_mcpool.exec_probed, probed, __ATOMIC_RELEASE);
  if (probed < 0) {
    __atomic_store_n(&g_mcpool.init_state, -1, __ATOMIC_RELEASE);
    return;
  }
  /* Prefer a reservation near lj_vm_exit_handler for direct branch exits. */
  for (i = 0; i < sizeof(try_sizes) / sizeof(try_sizes[0]); i++) {
    size_t sz = try_sizes[i];
    size_t actual_sz = 0;
    void *p;
    if (sz > LJ_MCODE_POOL_SIZE)
      continue;
    if (i > 0 && sz == try_sizes[i - 1])
      continue;
    p = mcpool_find_and_map(sz, PROT_NONE, &actual_sz);
    if (p) {
      mcpool_set_reserved(p, actual_sz);
      return;
    }
  }
  /* Fallback: reserve anywhere; indirect exit stubs handle far support code. */
  for (i = 0; i < sizeof(try_sizes) / sizeof(try_sizes[0]); i++) {
    size_t sz = try_sizes[i];
    void *p;
    if (sz > LJ_MCODE_POOL_SIZE)
      continue;
    if (i > 0 && sz == try_sizes[i - 1])
      continue;
    sz = (sz + align - 1) & ~(align - 1);
    p = mmap(NULL, sz, PROT_NONE | MCPROT_CREATE,
	     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p != MAP_FAILED && ((uintptr_t)p & (align - 1)) == 0 &&
	(uintptr_t)p <= ~(uintptr_t)0 - sz) {
      mcpool_set_reserved(p, sz);
      return;
    }
    if (p != MAP_FAILED)
      (void)munmap(p, sz);
  }
  __atomic_store_n(&g_mcpool.init_state, -1, __ATOMIC_RELEASE);
}

static void mcpool_ensure_init(void)
{
  int state = __atomic_load_n(&g_mcpool_once, __ATOMIC_ACQUIRE);
  if (LJ_LIKELY(state == 2))
    return;
  state = 0;
  if (__atomic_compare_exchange_n(&g_mcpool_once, &state, 1, 0,
				  __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
    mcpool_init_impl();
    __atomic_store_n(&g_mcpool_once, 2, __ATOMIC_RELEASE);
  } else {
    while (__atomic_load_n(&g_mcpool_once, __ATOMIC_ACQUIRE) != 2)
      ;
  }
}

static void __attribute__((constructor(101), used)) mcpool_init(void)
{
  mcpool_ensure_init();
}

static void __attribute__((destructor, used)) mcpool_fini(void)
{
  if (__atomic_load_n(&g_mcpool.owner, __ATOMIC_ACQUIRE) == NULL &&
      g_mcpool.base != NULL) {
    (void)munmap(g_mcpool.base, g_mcpool.size);
    g_mcpool.base = NULL;
    g_mcpool.size = 0;
    g_mcpool.used = 0;
    g_mcpool.active_hi = 0;
    __atomic_store_n(&g_mcpool.init_state, 0, __ATOMIC_RELEASE);
  }
}

static void mcpool_disable_exec(void)
{
  __atomic_store_n(&g_mcpool.exec_probed, -1, __ATOMIC_RELEASE);
}

/* Reclaim physical pages inside the pool while keeping the VA range reserved. */
static void mcpool_reclaim_pages(void)
{
  if (g_mcpool.active_hi > 0 && g_mcpool.base != NULL) {
    (void)mprotect(g_mcpool.base, g_mcpool.active_hi, PROT_NONE);
    (void)madvise(g_mcpool.base, g_mcpool.active_hi, MADV_DONTNEED);
    g_mcpool.active_hi = 0;
  }
  g_mcpool.used = 0;
}

int lj_mcode_exec_allowed(void)
{
  mcpool_ensure_init();
  return __atomic_load_n(&g_mcpool.exec_probed, __ATOMIC_ACQUIRE) > 0;
}

void lj_mcode_acquire(jit_State *J)
{
  jit_State *expected = NULL;
  mcpool_ensure_init();
  if (J->mcpool_owned)
    return;
  if (__atomic_load_n(&g_mcpool.init_state, __ATOMIC_ACQUIRE) != 1 ||
      !g_mcpool.base)
    return;
  if (__atomic_compare_exchange_n(&g_mcpool.owner, &expected, J, 0,
				  __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
    J->mcpool_owned = 1;
    J->mcmin = (uintptr_t)g_mcpool.base;
    J->mcmax = (uintptr_t)g_mcpool.base + g_mcpool.size;
    g_mcpool.used = 0;
    g_mcpool.active_hi = 0;
  }
}

void lj_mcode_pool_stats(MCodePoolStats *st)
{
  st->base = g_mcpool.base;
  st->size = g_mcpool.size;
  st->used = g_mcpool.used;
  st->active_hi = g_mcpool.active_hi;
  st->owner = __atomic_load_n(&g_mcpool.owner, __ATOMIC_ACQUIRE);
  st->resets = g_mcpool.resets;
  st->exec_probed = __atomic_load_n(&g_mcpool.exec_probed, __ATOMIC_ACQUIRE);
}

#else

#define mcode_pagesize()	((size_t)LJ_PAGESIZE)

int lj_mcode_exec_allowed(void)
{
  return 1;
}

void lj_mcode_acquire(jit_State *J)
{
  UNUSED(J);
}

void lj_mcode_pool_stats(MCodePoolStats *st)
{
  memset(st, 0, sizeof(*st));
  st->exec_probed = 1;
}

#endif

#ifdef LUAJIT_MCODE_TEST
/* Test wrapper for mcode allocation. DO NOT ENABLE in production! Try:
**   LUAJIT_MCODE_TEST=hhhhhhhhhhhhhhhh luajit -jv main.lua
**   LUAJIT_MCODE_TEST=F luajit -jv main.lua
*/
static void *mcode_alloc_at_TEST(jit_State *J, uintptr_t hint, size_t sz, int prot)
{
  static int test_ofs = 0;
  static const char *test_str;
  if (!test_str) {
    test_str = getenv("LUAJIT_MCODE_TEST");
    if (!test_str) test_str = "";
  }
  switch (test_str[test_ofs]) {
  case 'a':  /* OK for one allocation. */
    test_ofs++;
    /* fallthrough */
  case '\0':  /* EOS: OK for any further allocations. */
    break;
  case 'h':  /* Ignore one hint. */
    test_ofs++;
    /* fallthrough */
  case 'H':  /* Ignore any further hints. */
    hint = 0u;
    break;
  case 'r':  /* Randomize one hint. */
    test_ofs++;
    /* fallthrough */
  case 'R':  /* Randomize any further hints. */
    hint = lj_prng_u64(&J2G(J)->prng) & ~(uintptr_t)0xffffu;
    hint &= ((uintptr_t)1 << (LJ_64 ? 47 : 31)) - 1;
    break;
  case 'f':  /* Fail one allocation. */
    test_ofs++;
    /* fallthrough */
  default:  /* 'F' or unknown: Fail any further allocations. */
    return NULL;
  }
  return mcode_alloc_at(hint, sz, prot);
}
#define mcode_alloc_at(hint, sz, prot)	mcode_alloc_at_TEST(J, hint, sz, prot)
#endif

/* -- MCode area protection ----------------------------------------------- */

#if LUAJIT_SECURITY_MCODE == 0

/* Define this ONLY if page protection twiddling becomes a bottleneck.
**
** It's generally considered to be a potential security risk to have
** pages with simultaneous write *and* execute access in a process.
**
** Do not even think about using this mode for server processes or
** apps handling untrusted external data.
**
** The security risk is not in LuaJIT itself -- but if an adversary finds
** any *other* flaw in your C application logic, then any RWX memory pages
** simplify writing an exploit considerably.
*/
#define MCPROT_GEN	MCPROT_RWX
#define MCPROT_RUN	MCPROT_RWX

static void mcode_protect(jit_State *J, int prot)
{
  UNUSED(J); UNUSED(prot);
}

#else

/* This is the default behaviour and much safer:
**
** Most of the time the memory pages holding machine code are executable,
** but NONE of them is writable.
**
** The current memory area is marked read-write (but NOT executable) only
** during the short time window while the assembler generates machine code.
*/
#define MCPROT_GEN	MCPROT_RW
#define MCPROT_RUN	MCPROT_RX

/* Change protection of MCode area. */
static void mcode_protect(jit_State *J, int prot)
{
  if (J->mcprot != prot) {
    mcode_setprot(J, J->mcarea, J->szmcarea, prot);
    J->mcprot = prot;
  }
}

#endif

/* -- MCode area allocation ----------------------------------------------- */

#ifdef LJ_TARGET_JUMPRANGE

#define MCODE_RANGE64	((1u << LJ_TARGET_JUMPRANGE) - 0x10000u)

/* Set a memory range for mcode allocation with addr in the middle. */
static void mcode_setrange(jit_State *J, uintptr_t addr)
{
#if LJ_TARGET_MIPS
  /* Use the whole 256MB-aligned region. */
  J->mcmin = addr & ~(uintptr_t)((1u << LJ_TARGET_JUMPRANGE) - 1);
  J->mcmax = J->mcmin + (1u << LJ_TARGET_JUMPRANGE);
#else
  /* Every address in the 64KB-aligned range should be able to reach
  ** any other, so MCODE_RANGE64 is only half the (signed) branch range.
  */
  J->mcmin = (addr - (MCODE_RANGE64 >> 1) + 0xffffu) & ~(uintptr_t)0xffffu;
  J->mcmax = J->mcmin + MCODE_RANGE64;
#endif
  /* Avoid wrap-around and the 64KB corners. */
  if (addr < J->mcmin || !J->mcmin) J->mcmin = 0x10000u;
  if (addr > J->mcmax) J->mcmax = ~(uintptr_t)0xffffu;
}

/* Check if an address is in range of the mcode allocation range. */
static LJ_AINLINE int mcode_inrange(jit_State *J, uintptr_t addr, size_t sz)
{
  /* Take care of unsigned wrap-around of addr + sz, too. */
  return addr >= J->mcmin && addr + sz >= J->mcmin && addr + sz <= J->mcmax;
}

/* Get memory within a specific jump range in 64 bit mode. */
static void *mcode_alloc(jit_State *J, size_t sz)
{
  uintptr_t hint;
  int i = 0, j;
  if (!J->mcmin)  /* Place initial range near the interpreter code. */
#if LJ_TARGET_OSX
    goto newrange;  /* But macOS doesn't give us enough space there. */
#else
    mcode_setrange(J, (uintptr_t)(void *)lj_vm_exit_handler);
#endif
  else if (!J->mcmax)  /* Switch to a new range (already flushed). */
    goto newrange;
  /* First try a contiguous area below the last one (if in range). */
  hint = (uintptr_t)J->mcarea - sz;
  if (!mcode_inrange(J, hint, sz))  /* Also takes care of NULL J->mcarea. */
    goto probe;
  for (; i < 16; i++) {
    void *p = mcode_alloc_at(hint, sz, MCPROT_GEN);
    if (mcode_inrange(J, (uintptr_t)p, sz))
      return p;  /* Success. */
    else if (p)
      mcode_free(p, sz);  /* Free badly placed area. */
  probe:
    /* Next try probing 64KB-aligned pseudo-random addresses. */
    j = 0;
    do {
      hint = J->mcmin + (lj_prng_u64(&J2G(J)->prng) & MCODE_RANGE64);
      if (++j > 15) goto fail;
    } while (!mcode_inrange(J, hint, sz));
  }
fail:
  if (!J->mcarea) {  /* Switch to a new range now. */
    void *p;
  newrange:
#if LJ_TARGET_OSX
    /* Start at a random address guaranteed to be elsewhere. */
    hint = ((uintptr_t)(void *)lj_vm_exit_handler & U64x(00000fff,ffff0000)) ^
	   (lj_prng_u64(&J2G(J)->prng) & U64x(000000ff,ffff0000)) ^
	   U64x(00004c4a,00000000);
    p = mcode_alloc_at(hint, sz, MCPROT_GEN);
    if (!p)  /* If this fails, then anywhere. */
#endif
    p = mcode_alloc_at(0, sz, MCPROT_GEN);
    if (p) {
      mcode_setrange(J, (uintptr_t)p + (sz >> 1));
      return p;  /* Success. */
    }
  } else {
    J->mcmax = 0;  /* Switch to a new range after the flush. */
  }
#if LJ_TARGET_MCODE_POOL
  if (++J->mcodeal_cnt >= LJ_MCODEAL_MAX) {
    J->flags &= ~(uint32_t)JIT_F_ON;
    lj_dispatch_update(J2G(J), 0);
  }
#endif
  lj_trace_err(J, LJ_TRERR_MCODEAL);  /* Give up. OS probably ignores hints? */
  return NULL;
}

#else

/* All memory addresses are reachable by relative jumps. */
static void *mcode_alloc(jit_State *J, size_t sz)
{
#if defined(__OpenBSD__) || defined(__NetBSD__) || LJ_TARGET_UWP
  /* Allow better executable memory allocation for OpenBSD W^X mode. */
  void *p = mcode_alloc_at(0, sz, MCPROT_RUN);
  if (p) mcode_setprot(J, p, sz, MCPROT_GEN);
#else
  void *p = mcode_alloc_at(0, sz, MCPROT_GEN);
#endif
  if (!p) lj_trace_err(J, LJ_TRERR_MCODEAL);
  return p;
}

#endif

/* -- MCode area management ----------------------------------------------- */

/* Compute page-aligned sizemcode and effective maxmcode for this state. */
static size_t mcode_chunk_size(jit_State *J, size_t *maxmcode_out)
{
  size_t pgsz = mcode_pagesize();
  int32_t ps = J->param[JIT_P_sizemcode];
  int32_t pm = J->param[JIT_P_maxmcode];
  size_t sz = ps > 0 ? ((size_t)ps << 10) : pgsz;
  size_t maxsz = pm > 0 ? ((size_t)pm << 10) : pgsz;
  if (sz < pgsz) sz = pgsz;
  sz = (sz + pgsz - 1) & ~(pgsz - 1);
  if (maxsz < pgsz) maxsz = pgsz;
  maxsz = (maxsz + pgsz - 1) & ~(pgsz - 1);
#if LJ_TARGET_MCODE_POOL
  if (J->mcpool_owned && maxsz > g_mcpool.size)
    maxsz = g_mcpool.size;
#endif
  if (sz > maxsz) sz = maxsz;
  if (maxmcode_out) *maxmcode_out = maxsz;
  return sz;
}

/* Allocate a new MCode area. */
static void mcode_allocarea(jit_State *J)
{
  MCode *oldarea = J->mcarea;
  MCode *area;
  size_t sz;
#if LJ_TARGET_MCODE_POOL
  if (!J->mcpool_owned && !oldarea)
    lj_mcode_acquire(J);
#endif
  sz = mcode_chunk_size(J, NULL);
#if LJ_TARGET_MCODE_POOL
  if (J->mcpool_owned) {
    /* Normal rollover: caller flushes and resets the pool. */
    if (sz > g_mcpool.size || g_mcpool.used > g_mcpool.size - sz)
      lj_trace_err(J, LJ_TRERR_MCODEAL);
    area = (MCode *)((char *)g_mcpool.base + g_mcpool.used);
    if (LJ_UNLIKELY(mprotect(area, sz, MCPROT_GEN))) {
      if (errno == EACCES || errno == EPERM)
	mcode_protfail(J);
      if (++J->mcodeal_cnt >= LJ_MCODEAL_MAX) {
	J->flags &= ~(uint32_t)JIT_F_ON;
	lj_dispatch_update(J2G(J), 0);
      }
      lj_trace_err(J, LJ_TRERR_MCODEAL);
    }
    g_mcpool.used += sz;
    if (g_mcpool.used > g_mcpool.active_hi)
      g_mcpool.active_hi = g_mcpool.used;
    J->mcmin = (uintptr_t)g_mcpool.base;
    J->mcmax = (uintptr_t)g_mcpool.base + g_mcpool.size;
  } else
#endif
  {
    area = (MCode *)mcode_alloc(J, sz);
  }
  J->mcodeal_cnt = 0;
  J->mcarea = area;
  J->szmcarea = sz;
  J->mcprot = MCPROT_GEN;
  J->mctop = (MCode *)((char *)J->mcarea + J->szmcarea);
  J->mcbot = (MCode *)((char *)J->mcarea + sizeof(MCLink));
  ((MCLink *)J->mcarea)->next = oldarea;
  ((MCLink *)J->mcarea)->size = sz;
  J->szallmcarea += sz;
  J->mcbot = (MCode *)lj_err_register_mcode(J->mcarea, sz, (uint8_t *)J->mcbot);
}

/* Reset all MCode areas in place when backed by the static VA pool. */
void lj_mcode_reset(jit_State *J)
{
#if LJ_TARGET_MCODE_POOL
  if (J->mcpool_owned) {
    MCode *mc = J->mcarea;
    J->mcarea = NULL;
    J->mctop = NULL;
    J->mcbot = NULL;
    J->szmcarea = 0;
    J->szallmcarea = 0;
    J->mcprot = 0;
    while (mc) {
      MCode *next = ((MCLink *)mc)->next;
      size_t sz = ((MCLink *)mc)->size;
      UNUSED(sz);
      lj_err_deregister_mcode(mc, sz, (uint8_t *)mc + sizeof(MCLink));
      mc = next;
    }
    mcpool_reclaim_pages();
    J->mcmin = (uintptr_t)g_mcpool.base;
    J->mcmax = (uintptr_t)g_mcpool.base + g_mcpool.size;
    g_mcpool.resets++;
    return;
  }
#endif
  lj_mcode_free(J);
}

/* Free all MCode areas (or return the static VA pool to PROT_NONE). */
void lj_mcode_free(jit_State *J)
{
  MCode *mc = J->mcarea;
  J->mcarea = NULL;
  J->mctop = NULL;
  J->mcbot = NULL;
  J->szmcarea = 0;
  J->szallmcarea = 0;
  J->mcprot = 0;
  while (mc) {
    MCode *next = ((MCLink *)mc)->next;
    size_t sz = ((MCLink *)mc)->size;
    lj_err_deregister_mcode(mc, sz, (uint8_t *)mc + sizeof(MCLink));
#if LJ_TARGET_MCODE_POOL
    if (!J->mcpool_owned)
      mcode_free(mc, sz);
#else
    mcode_free(mc, sz);
#endif
    mc = next;
  }
#if LJ_TARGET_MCODE_POOL
  if (J->mcpool_owned) {
    mcpool_reclaim_pages();
    J->mcpool_owned = 0;
    J->mcmin = 0;
    J->mcmax = 0;
    __atomic_store_n(&g_mcpool.owner, NULL, __ATOMIC_RELEASE);
  }
#endif
}

/* -- MCode transactions -------------------------------------------------- */

/* Reserve the remainder of the current MCode area. */
MCode *lj_mcode_reserve(jit_State *J, MCode **lim)
{
  if (!J->mcarea)
    mcode_allocarea(J);
  else
    mcode_protect(J, MCPROT_GEN);
  *lim = J->mcbot;
  return J->mctop;
}

/* Commit the top part of the current MCode area. */
void lj_mcode_commit(jit_State *J, MCode *top)
{
  J->mctop = top;
  mcode_protect(J, MCPROT_RUN);
}

/* Abort the reservation. */
void lj_mcode_abort(jit_State *J)
{
  if (J->mcarea && (J->flags & JIT_F_ON)) {
#if LJ_TARGET_MCODE_POOL && LUAJIT_SECURITY_MCODE != 0
    if (J->mcprot != MCPROT_RUN) {
      if (LJ_UNLIKELY(mprotect(J->mcarea, J->szmcarea, MCPROT_RUN))) {
	mcpool_disable_exec();
	J->flags &= ~(uint32_t)JIT_F_ON;
	lj_dispatch_update(J2G(J), 0);
	if (J->state == LJ_TRACE_ERR) {
	  /* Already inside trace_abort(): overwrite error slot in place. */
	  setintV(J->L->top - 1, (int32_t)LJ_TRERR_MCODEAL);
	  return;
	}
	if (J->state != LJ_TRACE_IDLE)
	  lj_trace_err(J, LJ_TRERR_MCODEAL);
	mcode_protfail(J);
      }
      J->mcprot = MCPROT_RUN;
    }
#else
    mcode_protect(J, MCPROT_RUN);
#endif
  }
}

/* Set/reset protection to allow patching of MCode areas. */
MCode *lj_mcode_patch(jit_State *J, MCode *ptr, int finish)
{
  if (finish) {
    if (J->mcarea == ptr)
      mcode_protect(J, MCPROT_RUN);
    else
      mcode_setprot(J, ptr, ((MCLink *)ptr)->size, MCPROT_RUN);
    return NULL;
  } else {
    uintptr_t base = (uintptr_t)J->mcarea, addr = (uintptr_t)ptr;
    /* Try current area first to use the protection cache. */
    if (addr >= base && addr < base + J->szmcarea) {
      mcode_protect(J, MCPROT_GEN);
      return (MCode *)base;
    }
    /* Otherwise search through the list of MCode areas. */
    for (;;) {
      base = (uintptr_t)(((MCLink *)base)->next);
      lj_assertJ(base != 0, "broken MCode area chain");
      if (addr >= base && addr < base + ((MCLink *)base)->size) {
	mcode_setprot(J, (MCode *)base, ((MCLink *)base)->size, MCPROT_GEN);
	return (MCode *)base;
      }
    }
  }
}

/* Limit of MCode reservation reached. */
void lj_mcode_limiterr(jit_State *J, size_t need)
{
  size_t sizemcode, maxmcode;
  lj_mcode_abort(J);
  sizemcode = mcode_chunk_size(J, &maxmcode);
  if (need * sizeof(MCode) > sizemcode)
    lj_trace_err(J, LJ_TRERR_MCODEOV);  /* Too long for any area. */
  if (J->szallmcarea + sizemcode > maxmcode)
    lj_trace_err(J, LJ_TRERR_MCODEAL);
  mcode_allocarea(J);
  lj_trace_err(J, LJ_TRERR_MCODELM);  /* Retry with new area. */
}

#endif
