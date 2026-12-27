/*
** Automated verification harness for static MCode VA pool (V1-V4, V6a, V6b).
** Links statically against libluajit.a built with LJ_TARGET_MCODE_POOL=1.
*/

#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>

#include "lua.h"
#include "lauxlib.h"
#include "lualib.h"
#include "luajit.h"

#include "lj_obj.h"
#include "lj_jit.h"
#include "lj_dispatch.h"
#include "lj_mcode.h"
#include "lj_vm.h"

#define CHECK(cond, ...) do { \
  if (!(cond)) { \
    fprintf(stderr, "FAIL [%s:%d]: ", __FILE__, __LINE__); \
    fprintf(stderr, __VA_ARGS__); \
    fprintf(stderr, "\n"); \
    exit(1); \
  } \
} while (0)

static double now_ms(void)
{
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

static int find_maps_entry(uintptr_t addr, size_t sz, char perms[8])
{
  FILE *fp = fopen("/proc/self/maps", "r");
  char line[1024];
  uintptr_t target_end = addr + sz;
  uintptr_t covered = addr;
  int found = 0, mixed = 0;
  perms[0] = '\0';
  CHECK(fp != NULL, "cannot open /proc/self/maps");
  while (fgets(line, sizeof(line), fp)) {
    unsigned long lo = 0, hi = 0;
    char p[8] = {0};
    if (sscanf(line, "%lx-%lx %7s", &lo, &hi, p) == 3) {
      if ((uintptr_t)lo <= covered && (uintptr_t)hi > covered) {
	if (!found) {
	  strncpy(perms, p, 7);
	  perms[7] = '\0';
	  found = 1;
	} else if (strcmp(perms, p) != 0) {
	  mixed = 1;
	  strncpy(perms, p, 7);
	  perms[7] = '\0';
	}
	covered = (uintptr_t)hi;
	if (covered >= target_end)
	  break;
      } else if ((uintptr_t)lo > covered && (uintptr_t)lo < target_end) {
	found = 0;
	break;
      }
    }
  }
  fclose(fp);
  if (!found || covered < target_end || mixed) {
    if (mixed)
      strncpy(perms, "MIXED", 7);
    return found && covered >= target_end;
  }
  return 1;
}

/* Sum Rss (in kB) for all smaps VMAs overlapping [addr, addr + sz). */
static long read_range_rss_kb(uintptr_t addr, size_t sz)
{
  FILE *fp = fopen("/proc/self/smaps", "r");
  char line[1024];
  uintptr_t target_end = addr + sz;
  int in_range = 0;
  long total_rss = 0;
  if (!fp)
    return -1;
  while (fgets(line, sizeof(line), fp)) {
    unsigned long lo = 0, hi = 0;
    char p[8] = {0};
    if (sscanf(line, "%lx-%lx %7s", &lo, &hi, p) == 3 && strchr(line, '-')) {
      in_range = ((uintptr_t)lo < target_end && (uintptr_t)hi > addr);
    } else if (in_range && strncmp(line, "Rss:", 4) == 0) {
      long kb = 0;
      if (sscanf(line + 4, "%ld", &kb) == 1)
	total_rss += kb;
    }
  }
  fclose(fp);
  return total_rss;
}

static int ptr_in_pool(const void *p, const MCodePoolStats *st)
{
  uintptr_t a = (uintptr_t)p;
  uintptr_t b = (uintptr_t)st->base;
  return st->base && a >= b && a < b + st->size;
}

static int get_jit_status(lua_State *L)
{
  int res;
  CHECK(luaL_dostring(L, "return (jit.status())") == 0,
	"jit.status failed: %s", lua_tostring(L, -1));
  res = lua_toboolean(L, -1);
  lua_pop(L, 1);
  return res;
}

static void check_distance(const MCodePoolStats *st)
{
  uintptr_t target = (uintptr_t)(void *)lj_vm_exit_handler & ~(uintptr_t)0xffff;
  uintptr_t base = (uintptr_t)st->base;
  uintptr_t end = base + st->size;
  uintptr_t range = ((uintptr_t)1u << (LJ_TARGET_JUMPRANGE - 1)) - ((uintptr_t)1u << 21);
  double dist_lo = (double)((base >= target) ? (base - target) : (target - base)) / (1024.0 * 1024.0);
  double dist_hi = (double)((end >= target) ? (end - target) : (target - end)) / (1024.0 * 1024.0);
  printf("  exit_handler=%p pool=[%p, %p) size=%zu KiB dist=(%.2f..%.2f MiB) limit=+-%.2f MiB\n",
	 (void *)target, st->base, (void *)end, st->size / 1024,
	 dist_lo, dist_hi, (double)range / (1024.0 * 1024.0));
  CHECK(base >= target ? (end - target <= range)
		       : (end <= target ? (target - base <= range)
					: (target - base <= range && end - target <= range)),
	"pool outside +-range of lj_vm_exit_handler");
}

static void test_v1(void)
{
  MCodePoolStats st;
  char perms[8];
  long rss;
  printf("[V1] Constructor VA reservation & zero idle RSS\n");
  lj_mcode_pool_stats(&st);
  CHECK(st.exec_probed == 1, "exec_probed expected 1, got %d", st.exec_probed);
  CHECK(st.base != NULL, "pool base is NULL");
  CHECK(st.size >= 512u * 1024u, "pool size too small: %zu", st.size);
  CHECK(st.used == 0 && st.active_hi == 0, "pool not empty before luaL_newstate");
  CHECK(st.owner == NULL, "pool owner should be NULL before luaL_newstate");
  check_distance(&st);
  CHECK(find_maps_entry((uintptr_t)st.base, st.size, perms),
	"pool range missing from /proc/self/maps");
  CHECK(strcmp(perms, "---p") == 0, "expected PROT_NONE (---p), got %s", perms);
  rss = read_range_rss_kb((uintptr_t)st.base, st.size);
  printf("  maps_perms=%s smaps_rss=%ld kB\n", perms, rss);
  CHECK(rss == 0, "expected 0 kB RSS before luaL_newstate, got %ld kB", rss);
  printf("[V1] PASS\n");
}

static void test_v2(void)
{
  lua_State *L;
  jit_State *J;
  MCodePoolStats st0, st1;
  void *orig_base;
  int i, inside_checks = 0;
  printf("[V2] Full-pool rollover in-place reset, maxtrace flush & jit.flush\n");
  lj_mcode_pool_stats(&st0);
  orig_base = st0.base;

  L = luaL_newstate();
  CHECK(L != NULL, "luaL_newstate failed");
  luaL_openlibs(L);
  J = L2J(L);
  CHECK(J->mcpool_owned == 1, "expected primary VM to own pool");
  CHECK(J->mcmin == (uintptr_t)st0.base && J->mcmax == (uintptr_t)st0.base + st0.size,
	"V2 mcmin/mcmax mismatch");
  CHECK(get_jit_status(L) == 1, "expected jit.status() == true");
  CHECK(luaL_dostring(L, "jit.opt.start('maxmcode=256', 'sizemcode=64')") == 0,
	"jit.opt.start failed: %s", lua_tostring(L, -1));

  /* Compile distinct fat hot closures until >= 25 full-pool MCODEAL resets occur. */
  {
    int max_iters = 4000;
    for (i = 1; i <= max_iters; i++) {
      char big[2048];
      int off, u, k;
      long expected = 0, got;
      MCodePoolStats cur;
      off = snprintf(big, sizeof(big),
		     "local function f%d(t, n) local s=0 for j=1,n do ", i);
      for (u = 1; u <= 24; u++) {
	int mul = ((i + u) % 7) + 1;
	int add = (i * 3 + u) % 13;
	off += snprintf(big + off, sizeof(big) - (size_t)off,
			"local v%d=(t[%d]+j*%d+%d) s=s+v%d ", u, u, mul, add, u);
      }
      snprintf(big + off, sizeof(big) - (size_t)off,
	       "end return s end local t={1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24} return f%d(t, 120)", i);
      for (k = 1; k <= 120; k++) {
	for (u = 1; u <= 24; u++)
	  expected += (u + k * (((i + u) % 7) + 1) + ((i * 3 + u) % 13));
      }
      CHECK(luaL_dostring(L, big) == 0, "V2 chunk %d failed: %s", i, lua_tostring(L, -1));
      got = (long)lua_tonumber(L, -1);
      lua_pop(L, 1);
      CHECK(got == expected, "V2 chunk %d mismatch: got %ld expected %ld", i, got, expected);
      if (J->mcarea) {
	CHECK(ptr_in_pool(J->mcarea, &st0),
	      "V2 J->mcarea %p escaped pool [%p, %p)",
	      (void *)J->mcarea, st0.base, (void *)((char *)st0.base + st0.size));
	inside_checks++;
      }
      CHECK(J->mcodeal_cnt == 0, "V2 unexpected mcodeal_cnt=%u on rollover", J->mcodeal_cnt);
      CHECK(get_jit_status(L) == 1, "V2 jit turned off at iter %d", i);
      lj_mcode_pool_stats(&cur);
      if (cur.resets >= 25 && i >= 600)
	break;
    }
    lj_mcode_pool_stats(&st1);
    printf("  after %d fat closures: base=%p resets=%u inside_checks=%d used=%zu active_hi=%zu mcodeal_cnt=%u\n",
	   i <= max_iters ? i : max_iters, st1.base, st1.resets, inside_checks, st1.used, st1.active_hi, J->mcodeal_cnt);
  }
  CHECK(st1.base == orig_base, "V2 pool base changed!");
  CHECK(inside_checks > 0, "V2 never observed active J->mcarea");
  CHECK(st1.resets >= 20, "V2 expected >= 20 resets, got %u", st1.resets);

  /* Also force maxtrace rollover flushall with live referenced closures. */
  {
    lua_State *Lm = luaL_newstate();
    MCodePoolStats stm0, stm1;
    CHECK(Lm != NULL, "maxtrace luaL_newstate failed");
    lua_close(L);
    L = Lm;
    luaL_openlibs(L);
    J = L2J(L);
    lj_mcode_pool_stats(&stm0);
    CHECK(luaL_dostring(L, "jit.opt.start('maxtrace=32')") == 0, "maxtrace opt failed");
    CHECK(luaL_dostring(L,
	    "local keep = {} "
	    "for i = 1, 80 do "
	    "  local fn = loadstring('local s=0 for j=1,120 do s=s+j+'..i..' end return s') "
	    "  keep[i] = fn "
	    "  assert(fn() == 7260 + 120 * i) "
	    "end "
	    "return #keep") == 0,
	  "maxtrace batch failed: %s", lua_tostring(L, -1));
    lua_pop(L, 1);
    lj_mcode_pool_stats(&stm1);
    printf("  maxtrace=32 live batch: resets %u -> %u\n", stm0.resets, stm1.resets);
    CHECK(stm1.resets > stm0.resets, "V2 maxtrace did not trigger flushall reset");
    CHECK(stm1.base == orig_base, "V2 base changed after maxtrace flush");
    st1 = stm1;
  }

  /* Explicit jit.flush(). */
  {
    uint32_t resets_before = st1.resets;
    CHECK(luaL_dostring(L, "jit.flush()") == 0, "jit.flush failed");
    lj_mcode_pool_stats(&st1);
    CHECK(st1.resets == resets_before + 1, "V2 jit.flush did not reset pool");
    CHECK(st1.used == 0 && st1.active_hi == 0, "V2 pool not reclaimed after jit.flush");
    CHECK(get_jit_status(L) == 1, "V2 jit off after jit.flush");
  }
  lua_close(L);
  printf("  after maxtrace+flush: resets=%u jit_ok=1\n", st1.resets);
  printf("[V2] PASS\n");
}

static void test_v3(void)
{
  MCodePoolStats st0, st;
  void *frags[100];
  int nfrags = 0, round;
  printf("[V3] 50x hot-relogin VA reuse under surrounding fragmentation\n");
  lj_mcode_pool_stats(&st0);
  for (round = 1; round <= 50; round++) {
    lua_State *L = luaL_newstate();
    jit_State *J;
    char perms[8];
    long rss;
    void *mc_seen;
    CHECK(L != NULL, "V3 round %d luaL_newstate failed", round);
    luaL_openlibs(L);
    J = L2J(L);
    CHECK(J->mcpool_owned == 1, "V3 round %d did not acquire pool", round);
    CHECK(J->mcmin == (uintptr_t)st0.base && J->mcmax == (uintptr_t)st0.base + st0.size,
	  "V3 round %d mcmin/mcmax mismatch", round);
    CHECK(get_jit_status(L) == 1, "V3 round %d jit off", round);
    CHECK(luaL_dostring(L,
	    "local s=0 for i=1,500 do s=s+i end return s") == 0,
	  "V3 round %d lua failed: %s", round, lua_tostring(L, -1));
    CHECK((long)lua_tonumber(L, -1) == 125250, "V3 round %d bad sum", round);
    lua_pop(L, 1);
    mc_seen = J->mcarea;
    CHECK(mc_seen != NULL && ptr_in_pool(mc_seen, &st0),
	  "V3 round %d mcarea %p not in pool", round, mc_seen);

    /* Allocate persistent surrounding mappings to fragment VA space. */
    if (nfrags < 100) {
      void *f = mmap(NULL, 64u * 1024u, PROT_READ | PROT_WRITE,
		     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
      if (f != MAP_FAILED) {
	*(volatile char *)f = (char)round;
	frags[nfrags++] = f;
      }
    }
    if (nfrags < 100) {
      uintptr_t hint = (uintptr_t)st0.base + st0.size + (uintptr_t)round * 65536u;
      void *f = mmap((void *)hint, 64u * 1024u, PROT_READ | PROT_WRITE,
		     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
      if (f != MAP_FAILED) {
	*(volatile char *)f = (char)round;
	frags[nfrags++] = f;
      }
    }

    lua_close(L);
    lj_mcode_pool_stats(&st);
    CHECK(st.base == st0.base, "V3 round %d base shifted", round);
    CHECK(st.owner == NULL, "V3 round %d owner not released", round);
    CHECK(st.used == 0 && st.active_hi == 0, "V3 round %d pool not reclaimed", round);
    CHECK(find_maps_entry((uintptr_t)st.base, st.size, perms), "V3 pool missing");
    CHECK(strcmp(perms, "---p") == 0, "V3 round %d perms=%s expected ---p", round, perms);
    rss = read_range_rss_kb((uintptr_t)st.base, st.size);
    CHECK(rss == 0, "V3 round %d RSS after close=%ld kB (expected 0)", round, rss);
  }
  while (nfrags > 0)
    munmap(frags[--nfrags], 64u * 1024u);
  printf("  50 rounds completed: base=%p unchanged, post-close perms=---p rss=0 kB\n", st0.base);
  printf("[V3] PASS\n");
}

static void test_v4(void)
{
  MCodePoolStats st0, st;
  lua_State *L1, *L2, *L3;
  jit_State *J1, *J2, *J3;
  uint32_t resets_before;
  printf("[V4] Concurrent primary + secondary lua_State isolation\n");
  lj_mcode_pool_stats(&st0);
  L1 = luaL_newstate();
  L2 = luaL_newstate();
  CHECK(L1 && L2, "V4 state alloc failed");
  luaL_openlibs(L1);
  luaL_openlibs(L2);
  J1 = L2J(L1);
  J2 = L2J(L2);
  CHECK(J1->mcpool_owned == 1, "V4 L1 should own pool");
  CHECK(J2->mcpool_owned == 0, "V4 L2 should NOT own pool");
  CHECK(get_jit_status(L1) == 1 && get_jit_status(L2) == 1, "V4 both VMs should have JIT on");

  CHECK(luaL_dostring(L1, "local s=0 for i=1,500 do s=s+i end return s") == 0, "L1 failed");
  CHECK((long)lua_tonumber(L1, -1) == 125250, "L1 bad sum");
  lua_pop(L1, 1);
  CHECK(luaL_dostring(L2, "local s=0 for i=1,500 do s=s+i*2 end return s") == 0, "L2 failed");
  CHECK((long)lua_tonumber(L2, -1) == 250500, "L2 bad sum");
  lua_pop(L2, 1);

  CHECK(J1->mcarea && ptr_in_pool(J1->mcarea, &st0), "V4 L1 mcarea not in pool");
  CHECK(J2->mcarea && !ptr_in_pool(J2->mcarea, &st0), "V4 L2 mcarea should be outside pool");

  lj_mcode_pool_stats(&st);
  resets_before = st.resets;
  CHECK(luaL_dostring(L2, "jit.flush()") == 0, "L2 flush failed");
  lj_mcode_pool_stats(&st);
  CHECK(st.resets == resets_before && st.owner == J1, "V4 L2 flush disturbed L1 pool");

  CHECK(luaL_dostring(L1, "jit.flush()") == 0, "L1 flush failed");
  lj_mcode_pool_stats(&st);
  CHECK(st.resets == resets_before + 1, "V4 L1 flush did not increment resets");

  /* Close L1 first; L2 must keep running cleanly. */
  lua_close(L1);
  lj_mcode_pool_stats(&st);
  CHECK(st.owner == NULL && st.base == st0.base, "V4 L1 close did not return pool");
  CHECK(luaL_dostring(L2, "local s=0 for i=1,500 do s=s+i*3 end return s") == 0, "L2 post-L1 failed");
  CHECK((long)lua_tonumber(L2, -1) == 375750, "L2 post-L1 bad sum");
  lua_pop(L2, 1);
  CHECK(luaL_dostring(L2, "jit.flush()") == 0, "L2 post-L1 flush failed");
  lua_close(L2);

  /* New L3 should cleanly re-acquire the same pool. */
  L3 = luaL_newstate();
  luaL_openlibs(L3);
  J3 = L2J(L3);
  CHECK(J3->mcpool_owned == 1, "V4 L3 did not re-acquire pool");
  CHECK(luaL_dostring(L3, "local s=0 for i=1,500 do s=s+i end return s") == 0, "L3 failed");
  lua_pop(L3, 1);
  CHECK(ptr_in_pool(J3->mcarea, &st0), "V4 L3 mcarea not in pool");
  lua_close(L3);
  printf("  L1 owned->flush->close, L2 fallback->flush->close, L3 reacquired same base=%p\n", st0.base);
  printf("[V4] PASS\n");
}

static int c_thrower(lua_State *L)
{
  return luaL_error(L, "boom_%d", (int)lua_tointeger(L, 1));
}

static void test_v6a_unwind(void)
{
  lua_State *L = luaL_newstate();
  const char *script =
    "local function inner(i) "
    "  local s = 0 "
    "  for j = 1, 100 do s = s + j end "
    "  if i % 2 == 0 then c_thrower(i) else error('lua_boom_'..i) end "
    "  return s "
    "end "
    "local ok_cnt = 0 "
    "for i = 1, 2000 do "
    "  local ok, err = pcall(inner, i) "
    "  assert(not ok) "
    "  if i % 2 == 0 then "
    "    assert(type(err) == 'string' and err:find('boom_'..i, 1, true), err) "
    "  else "
    "    assert(type(err) == 'string' and err:find('lua_boom_'..i, 1, true), err) "
    "  end "
    "  ok_cnt = ok_cnt + 1 "
    "end "
    "local xp_ok = 0 "
    "for i = 1, 200 do "
    "  local ok, msg = xpcall(function() c_thrower(i) end, function(e) return 'XP:'..e end) "
    "  assert(not ok and msg:find('XP:', 1, true) and msg:find('boom_'..i, 1, true)) "
    "  xp_ok = xp_ok + 1 "
    "end "
    "return ok_cnt, xp_ok";
  printf("[V6a] Unwind stability across 2200 pcall/xpcall JIT+C throws\n");
  luaL_openlibs(L);
  lua_pushcfunction(L, c_thrower);
  lua_setglobal(L, "c_thrower");
  CHECK(luaL_dostring(L, script) == 0, "V6a failed: %s", lua_tostring(L, -1));
  CHECK((int)lua_tointeger(L, -2) == 2000 && (int)lua_tointeger(L, -1) == 200,
	"V6a unexpected counts");
  lua_close(L);
  printf("  2000 pcall + 200 xpcall caught cleanly with zero crashes\n");
  printf("[V6a] PASS\n");
}

static void test_v6b_perf(void)
{
  const char *bench =
    "local t = {} "
    "for i = 1, 1024 do t[i] = i end "
    "local s = 0 "
    "for r = 1, 20000 do "
    "  for i = 1, 1024 do "
    "    s = s + t[i] "
    "  end "
    "end "
    "return s";
  lua_State *L1, *L2;
  double t0, t1, ms_jit, ms_interp;
  double sum_jit, sum_interp;
  printf("[V6b] Pure Lua A/B benchmark (20.48M table+add ops): JIT vs Interpreter\n");

  L1 = luaL_newstate();
  luaL_openlibs(L1);
  CHECK(get_jit_status(L1) == 1, "V6b JIT should be ON");
  t0 = now_ms();
  CHECK(luaL_dostring(L1, bench) == 0, "V6b JIT failed: %s", lua_tostring(L1, -1));
  t1 = now_ms();
  sum_jit = lua_tonumber(L1, -1);
  ms_jit = t1 - t0;
  lua_close(L1);

  L2 = luaL_newstate();
  luaL_openlibs(L2);
  CHECK(luaL_dostring(L2, "jit.off()") == 0, "V6b jit.off failed");
  CHECK(get_jit_status(L2) == 0, "V6b JIT should be OFF");
  t0 = now_ms();
  CHECK(luaL_dostring(L2, bench) == 0, "V6b interp failed: %s", lua_tostring(L2, -1));
  t1 = now_ms();
  sum_interp = lua_tonumber(L2, -1);
  ms_interp = t1 - t0;
  lua_close(L2);

  CHECK(sum_jit == sum_interp, "V6b checksum mismatch: %.0f vs %.0f", sum_jit, sum_interp);
  printf("  checksum=%.0f interp=%.2f ms jit=%.2f ms speedup=%.2fx\n",
	 sum_jit, ms_interp, ms_jit, ms_interp / (ms_jit > 0.001 ? ms_jit : 0.001));
  CHECK(ms_interp > ms_jit * 2.0, "V6b speedup unexpectedly low: %.2fx",
	ms_interp / (ms_jit > 0.001 ? ms_jit : 0.001));
  printf("[V6b] PASS\n");
}

int main(void)
{
  setvbuf(stdout, NULL, _IONBF, 0);
  test_v1();
  test_v2();
  test_v3();
  test_v4();
  test_v6a_unwind();
  test_v6b_perf();
  printf("ALL_MCODE_POOL_TESTS_PASSED\n");
  return 0;
}
