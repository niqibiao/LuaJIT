/*
** Fault-injection test (V5) for mprotect(PROT_EXEC) EACCES denial.
** Link statically against libluajit.a with -Wl,--wrap=mprotect.
*/

#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#include "lua.h"
#include "lauxlib.h"
#include "lualib.h"
#include "luajit.h"

#include "lj_obj.h"
#include "lj_jit.h"
#include "lj_mcode.h"

extern int __real_mprotect(void *addr, size_t len, int prot);

static int g_exec_calls = 0;
static int g_fail_at = 0;
static int g_injections = 0;

static void init_fail_config(void)
{
  if (g_fail_at == 0) {
    const char *env = getenv("TEST_FAIL_EXEC_AT");
    g_fail_at = env ? atoi(env) : 1;
  }
}

int __wrap_mprotect(void *addr, size_t len, int prot)
{
  init_fail_config();
  if ((prot & PROT_EXEC) != 0) {
    g_exec_calls++;
    if (g_fail_at > 0 && g_exec_calls >= g_fail_at) {
      g_injections++;
      errno = EACCES;
      return -1;
    }
  }
  return __real_mprotect(addr, len, prot);
}

#define CHECK(cond, ...) do { \
  if (!(cond)) { \
    fprintf(stderr, "FAIL [%s:%d]: ", __FILE__, __LINE__); \
    fprintf(stderr, __VA_ARGS__); \
    fprintf(stderr, "\n"); \
    exit(1); \
  } \
} while (0)

static int get_jit_status(lua_State *L)
{
  int res;
  CHECK(luaL_dostring(L, "return (jit.status())") == 0,
	"jit.status failed: %s", lua_tostring(L, -1));
  res = lua_toboolean(L, -1);
  lua_pop(L, 1);
  return res;
}

static void run_v5a(void)
{
  MCodePoolStats st;
  lua_State *L;
  long got;
  printf("[V5a] Startup execmem probe denied (TEST_FAIL_EXEC_AT=%d)\n", g_fail_at);
  lj_mcode_pool_stats(&st);
  CHECK(st.exec_probed == -1, "expected exec_probed==-1, got %d", st.exec_probed);
  CHECK(st.base == NULL, "expected NULL pool base when execmem denied");
  L = luaL_newstate();
  luaL_openlibs(L);
  CHECK(get_jit_status(L) == 0, "expected jit.status()==false when probe denied");
  CHECK(luaL_dostring(L, "jit.on()") == 0, "jit.on() should not throw");
  CHECK(get_jit_status(L) == 0, "jit.on() must stay false when probe denied");
  CHECK(luaL_dostring(L, "local s=0 for i=1,1000 do s=s+i end return s") == 0, "lua failed");
  got = (long)lua_tonumber(L, -1);
  CHECK(got == 500500, "unexpected sum %ld", got);
  lua_close(L);
  printf("  exec_calls=%d injections=%d sum=%ld\n", g_exec_calls, g_injections, got);
  printf("[V5a] PASS\n");
}

static void run_v5b(void)
{
  MCodePoolStats st;
  lua_State *L;
  long got;
  printf("[V5b] First runtime trace commit mprotect(RX) denied (TEST_FAIL_EXEC_AT=%d)\n", g_fail_at);
  lj_mcode_pool_stats(&st);
  CHECK(st.exec_probed == 1 && st.base != NULL, "expected startup probe to pass");
  L = luaL_newstate();
  luaL_openlibs(L);
  CHECK(get_jit_status(L) == 1, "expected jit.status()==true initially");
  CHECK(luaL_dostring(L,
	  "local function f(n) local s=0 for i=1,n do s=s+i end return s end "
	  "local total=0 for k=1,5 do total=total+f(200) end return total") == 0,
	"V5b lua failed: %s", lua_tostring(L, -1));
  got = (long)lua_tonumber(L, -1);
  lua_pop(L, 1);
  CHECK(got == 5 * 20100, "V5b bad total %ld", got);
  CHECK(g_injections >= 1, "V5b expected >=1 EACCES injection");
  CHECK(get_jit_status(L) == 0, "V5b expected jit.status()==false after EACCES");
  CHECK(luaL_dostring(L, "jit.on()") == 0, "V5b jit.on() threw");
  CHECK(get_jit_status(L) == 0, "V5b jit.on() must stay false after EACCES");
  lj_mcode_pool_stats(&st);
  CHECK(st.exec_probed == -1, "V5b expected exec_probed==-1 after EACCES");
  lua_close(L);
  printf("  exec_calls=%d injections=%d sum=%ld\n", g_exec_calls, g_injections, got);
  printf("[V5b] PASS\n");
}

static void run_v5c(void)
{
  MCodePoolStats st;
  lua_State *L;
  long got;
  printf("[V5c] Mid-run mprotect(RX) denied after live traces (TEST_FAIL_EXEC_AT=%d)\n", g_fail_at);
  lj_mcode_pool_stats(&st);
  CHECK(st.exec_probed == 1 && st.base != NULL, "expected startup probe to pass");
  L = luaL_newstate();
  luaL_openlibs(L);
  CHECK(luaL_dostring(L,
	  "local sum = 0 "
	  "for c = 1, 20 do "
	  "  local fn = loadstring('local s=0 for i=1,200 do s=s+i+'..c..' end return s') "
	  "  sum = sum + fn() "
	  "end "
	  "return sum") == 0,
	"V5c lua failed: %s", lua_tostring(L, -1));
  got = (long)lua_tonumber(L, -1);
  lua_pop(L, 1);
  CHECK(got == 20 * 20100 + 200 * 210, "V5c bad sum %ld", got);
  CHECK(g_injections >= 1, "V5c expected >=1 EACCES injection");
  CHECK(get_jit_status(L) == 0, "V5c expected jit.status()==false");
  lj_mcode_pool_stats(&st);
  CHECK(st.exec_probed == -1, "V5c expected exec_probed==-1");
  lua_close(L);
  printf("  exec_calls=%d injections=%d sum=%ld\n", g_exec_calls, g_injections, got);
  printf("[V5c] PASS\n");
}

static void run_v5d(void)
{
  MCodePoolStats st;
  lua_State *L;
  int top_before, top_after;
  long got;
  printf("[V5d] Abort-path reentrancy & stack balance under EACCES (TEST_FAIL_EXEC_AT=%d)\n", g_fail_at);
  lj_mcode_pool_stats(&st);
  CHECK(st.exec_probed == 1 && st.base != NULL, "expected startup probe to pass");
  L = luaL_newstate();
  luaL_openlibs(L);
  top_before = lua_gettop(L);
  /* Trigger repeated trace aborts (pcall/loadstring/yield/C) while EACCES fires. */
  CHECK(luaL_dostring(L,
	  "local function f(n) "
	  "  local s = 0 "
	  "  for i = 1, n do "
	  "    if i % 50 == 0 then local co = coroutine.create(function() end) coroutine.resume(co) end "
	  "    s = s + i "
	  "  end "
	  "  return s "
	  "end "
	  "return f(500)") == 0,
	"V5d lua failed: %s", lua_tostring(L, -1));
  got = (long)lua_tonumber(L, -1);
  lua_pop(L, 1);
  top_after = lua_gettop(L);
  CHECK(top_before == top_after, "V5d stack imbalance: before=%d after=%d", top_before, top_after);
  CHECK(got == 125250, "V5d bad sum %ld", got);
  CHECK(g_injections >= 1, "V5d expected >=1 EACCES injection");
  CHECK(get_jit_status(L) == 0, "V5d expected jit.status()==false");
  lj_mcode_pool_stats(&st);
  CHECK(st.exec_probed == -1, "V5d expected exec_probed==-1");
  lua_close(L);
  printf("  exec_calls=%d injections=%d stack_delta=0 sum=%ld\n", g_exec_calls, g_injections, got);
  printf("[V5d] PASS\n");
}

int main(int argc, char **argv)
{
  const char *mode = argc > 1 ? argv[1] : "v5a";
  setvbuf(stdout, NULL, _IONBF, 0);
  if (strcmp(mode, "v5a") == 0) run_v5a();
  else if (strcmp(mode, "v5b") == 0) run_v5b();
  else if (strcmp(mode, "v5c") == 0) run_v5c();
  else if (strcmp(mode, "v5d") == 0) run_v5d();
  else {
    fprintf(stderr, "Usage: %s [v5a|v5b|v5c|v5d]\n", argv[0]);
    return 2;
  }
  return 0;
}
