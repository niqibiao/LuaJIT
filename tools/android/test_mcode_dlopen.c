/*
** Dynamic-load test for libluajit.so constructor reservation and destructor cleanup.
*/

#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct lua_State lua_State;
typedef lua_State *(*fn_newstate)(void);
typedef void (*fn_openlibs)(lua_State *);
typedef void (*fn_close)(lua_State *);
typedef int (*fn_loadstring)(lua_State *, const char *);
typedef int (*fn_pcall)(lua_State *, int, int, int);
typedef double (*fn_tonumber)(lua_State *, int);
typedef int (*fn_toboolean)(lua_State *, int);
typedef void (*fn_settop)(lua_State *, int);

#define CHECK(cond, ...) do { \
  if (!(cond)) { \
    fprintf(stderr, "FAIL [%s:%d]: ", __FILE__, __LINE__); \
    fprintf(stderr, __VA_ARGS__); \
    fprintf(stderr, "\n"); \
    exit(1); \
  } \
} while (0)

static int find_prot_none_pool(uintptr_t anchor, uintptr_t max_dist,
			       uintptr_t *out_lo, size_t *out_sz)
{
  FILE *fp = fopen("/proc/self/maps", "r");
  char line[1024];
  int found = 0;
  CHECK(fp != NULL, "cannot open /proc/self/maps");
  while (fgets(line, sizeof(line), fp)) {
    unsigned long lo = 0, hi = 0;
    char perms[8] = {0};
    if (sscanf(line, "%lx-%lx %7s", &lo, &hi, perms) == 3) {
      size_t sz = (size_t)(hi - lo);
      if (strcmp(perms, "---p") == 0 && sz >= 512u * 1024u && sz <= 4u * 1024u * 1024u) {
	uintptr_t d_lo = (lo >= anchor) ? (lo - anchor) : (anchor - lo);
	uintptr_t d_hi = (hi >= anchor) ? (hi - anchor) : (anchor - hi);
	if (d_lo <= max_dist && d_hi <= max_dist) {
	  *out_lo = (uintptr_t)lo;
	  *out_sz = sz;
	  found = 1;
	  break;
	}
      }
    }
  }
  fclose(fp);
  return found;
}

static int range_present(uintptr_t lo, size_t sz, char perms[8])
{
  FILE *fp = fopen("/proc/self/maps", "r");
  char line[1024];
  uintptr_t hi = lo + sz;
  uintptr_t covered = lo;
  int found = 0, mixed = 0;
  perms[0] = '\0';
  CHECK(fp != NULL, "cannot open /proc/self/maps");
  while (fgets(line, sizeof(line), fp)) {
    unsigned long mlo = 0, mhi = 0;
    char p[8] = {0};
    if (sscanf(line, "%lx-%lx %7s", &mlo, &mhi, p) == 3) {
      if ((uintptr_t)mlo < hi && (uintptr_t)mhi > lo) {
	if (!found) {
	  strncpy(perms, p, 7);
	  perms[7] = '\0';
	  found = 1;
	} else if (strcmp(perms, p) != 0) {
	  mixed = 1;
	}
	if ((uintptr_t)mlo <= covered && (uintptr_t)mhi > covered)
	  covered = (uintptr_t)mhi;
      }
    }
  }
  fclose(fp);
  if (mixed)
    memcpy(perms, "MIXED", 6);
  else if (found && covered < hi)
    memcpy(perms, "PARTIAL", 8);
  return found;
}

static long read_range_rss_kb(uintptr_t addr, size_t sz)
{
  FILE *fp = fopen("/proc/self/smaps", "r");
  char line[1024];
  uintptr_t end = addr + sz;
  int in_range = 0;
  long total = 0;
  if (!fp) return -1;
  while (fgets(line, sizeof(line), fp)) {
    unsigned long lo = 0, hi = 0;
    char p[8] = {0};
    if (sscanf(line, "%lx-%lx %7s", &lo, &hi, p) == 3 && strchr(line, '-')) {
      in_range = ((uintptr_t)lo < end && (uintptr_t)hi > addr);
    } else if (in_range && strncmp(line, "Rss:", 4) == 0) {
      long kb = 0;
      if (sscanf(line + 4, "%ld", &kb) == 1)
	total += kb;
    }
  }
  fclose(fp);
  return total;
}

static int so_still_loaded(const char *needle)
{
  FILE *fp = fopen("/proc/self/maps", "r");
  char line[1024];
  int found = 0;
  if (!fp) return 0;
  while (fgets(line, sizeof(line), fp)) {
    if (strstr(line, needle)) {
      found = 1;
      break;
    }
  }
  fclose(fp);
  return found;
}

int main(int argc, char **argv)
{
  const char *lib = argc > 1 ? argv[1] : "./libluajit.so";
  void *h, *sym;
  uintptr_t pool_lo = 0, anchor;
  size_t pool_sz = 0;
  char perms[8];
  long rss;
  fn_newstate p_newstate;
  fn_openlibs p_openlibs;
  fn_close p_close;
  fn_loadstring p_loadstring;
  fn_pcall p_pcall;
  fn_tonumber p_tonumber;
  fn_toboolean p_toboolean;
  fn_settop p_settop;
  lua_State *L;

  setvbuf(stdout, NULL, _IONBF, 0);
  printf("[DLOPEN] Loading %s\n", lib);
  h = dlopen(lib, RTLD_NOW);
  CHECK(h != NULL, "dlopen failed: %s", dlerror());
  sym = dlsym(h, "luaJIT_setmode");
  CHECK(sym != NULL, "dlsym luaJIT_setmode failed");
  anchor = (uintptr_t)sym;
  /* ARM64 limit +-62 MiB; x86_64 limit +-1022 MiB. */
#if defined(__aarch64__)
  CHECK(find_prot_none_pool(anchor, 64u * 1024u * 1024u, &pool_lo, &pool_sz),
	"no PROT_NONE pool near luaJIT_setmode=%p", sym);
#else
  CHECK(find_prot_none_pool(anchor, 1024u * 1024u * 1024u, &pool_lo, &pool_sz),
	"no PROT_NONE pool near luaJIT_setmode=%p", sym);
#endif
  rss = read_range_rss_kb(pool_lo, pool_sz);
  printf("  after dlopen: pool=[%p, %p) size=%zu KiB rss=%ld kB\n",
	 (void *)pool_lo, (void *)(pool_lo + pool_sz), pool_sz / 1024, rss);
  CHECK(rss == 0, "expected 0 kB RSS after dlopen, got %ld kB", rss);

  p_newstate = (fn_newstate)dlsym(h, "luaL_newstate");
  p_openlibs = (fn_openlibs)dlsym(h, "luaL_openlibs");
  p_close = (fn_close)dlsym(h, "lua_close");
  p_loadstring = (fn_loadstring)dlsym(h, "luaL_loadstring");
  p_pcall = (fn_pcall)dlsym(h, "lua_pcall");
  p_tonumber = (fn_tonumber)dlsym(h, "lua_tonumber");
  p_toboolean = (fn_toboolean)dlsym(h, "lua_toboolean");
  p_settop = (fn_settop)dlsym(h, "lua_settop");
  CHECK(p_newstate && p_openlibs && p_close && p_loadstring &&
	p_pcall && p_tonumber && p_toboolean && p_settop, "missing lua symbols");

  L = p_newstate();
  p_openlibs(L);
  CHECK(p_loadstring(L, "local s=0 for i=1,500 do s=s+i end return jit.status(), s") == 0,
	"loadstring failed");
  CHECK(p_pcall(L, 0, 2, 0) == 0, "pcall failed");
  CHECK(p_toboolean(L, -2) == 1, "expected jit.status()==true");
  CHECK((long)p_tonumber(L, -1) == 125250, "bad sum");
  p_settop(L, 0);
  rss = read_range_rss_kb(pool_lo, pool_sz);
  printf("  after hot JIT: pool rss=%ld kB\n", rss);
  CHECK(rss > 0, "expected active pool RSS > 0 after JIT compile");

  p_close(L);
  CHECK(range_present(pool_lo, pool_sz, perms) && strcmp(perms, "---p") == 0,
	"pool not restored to ---p after lua_close (perms=%s)", perms);
  rss = read_range_rss_kb(pool_lo, pool_sz);
  printf("  after lua_close: perms=%s rss=%ld kB\n", perms, rss);
  CHECK(rss == 0, "expected 0 kB RSS after lua_close, got %ld kB", rss);

  dlclose(h);
  if (!so_still_loaded("libluajit.so")) {
    int still = range_present(pool_lo, pool_sz, perms);
    printf("  after dlclose (unloaded): pool_present=%d\n", still);
    CHECK(!still, "pool mapping leaked after libluajit.so unloaded");
  } else {
    printf("  after dlclose (still pinned by bionic/glibc loader)\n");
  }
  printf("[DLOPEN] PASS\n");
  return 0;
}
