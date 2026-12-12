#define _GNU_SOURCE

#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <malloc.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "derive.h"
#include "proc.h"
#include "fnwalk.h"
#include "mem.h"
#include "memscan.h"
#include "multihook.h"
#include "proc.h"

#ifndef PR_SET_VMA
#define PR_SET_VMA 0x53564d41
#endif
#ifndef PR_SET_VMA_ANON_NAME
#define PR_SET_VMA_ANON_NAME 0
#endif

#define SAMPLE_CAP 16384
#define SCAN_PATTERNS 10
#define SCAN_PAT_LEN 32
#define HOOK_BATCHES 20

typedef struct {
	long nfuncs;
	long calls;
	long threads;
	long scans;
	long derives;
	long memops;
	long corpus_mb;
	long phase_timeout;
	long soak;
} config;

typedef struct {
	void *dl;
	void **table;
	void **stubs;
	const char **names;
	const int *salt;
	const int *count;
} victim;

typedef struct {
	uint64_t *v;
	size_t n;
	size_t cap;
	size_t stride;
} sampler;

static config C;
static victim V;
static long NFUNCS;
static hook_handle **g_handles;
static void **g_orig;
static int g_failures;
static int g_printed;
static pthread_mutex_t g_fail_mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_phase_mtx = PTHREAD_MUTEX_INITIALIZER;
static char g_phase_name[32];
static uint64_t g_phase_start;
static long g_phase_budget;
static int g_phase_active;
static int g_phase_fail_base;

static uint8_t *g_corpus;
static size_t g_corpus_len;
static char g_corpus_name[96];
static char g_corpus_path[512];
static int g_corpus_file = -1;
static int g_corpus_named_file;
static uint8_t g_pat[SCAN_PATTERNS][SCAN_PAT_LEN];
static uintptr_t g_first[SCAN_PATTERNS];
static uintptr_t g_planted[SCAN_PATTERNS];
static uint8_t *g_page;
static size_t g_pagesz;

static uint64_t now_ns(void) {
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static void failf(const char *fmt, ...) {
	va_list ap;

	pthread_mutex_lock(&g_fail_mtx);
	g_failures++;
	if (g_printed < 40) {
		va_start(ap, fmt);
		fprintf(stderr, "FAIL: ");
		vfprintf(stderr, fmt, ap);
		fputc('\n', stderr);
		va_end(ap);
		g_printed++;
		if (g_printed == 40)
			fprintf(stderr, "FAIL: further messages suppressed\n");
	}
	pthread_mutex_unlock(&g_fail_mtx);
}

static void metric_u64(const char *name, uint64_t value);
static void metric_long(const char *name, long value);
static void metric_double(const char *name, double value);
static long read_rss_kb(void);

static void *phase_watchdog(void *unused) {
	(void)unused;
	for (;;) {
		char name[32];
		long budget;

		sleep(1);
		pthread_mutex_lock(&g_phase_mtx);
		if (g_phase_active && g_phase_budget > 0 &&
			now_ns() - g_phase_start >
			(uint64_t)g_phase_budget * 1000000000ull) {
			snprintf(name, sizeof(name), "%s", g_phase_name);
			budget = g_phase_budget;
			pthread_mutex_unlock(&g_phase_mtx);
			dprintf(STDERR_FILENO,
				"FAIL: phase %s timeout after %lds\n", name,
				budget);
			dprintf(STDOUT_FILENO,
				"METRIC phase_%s_timeout=1\n", name);
			dprintf(STDOUT_FILENO, "METRIC stress_pass=0\n");
			_exit(124);
		}
		pthread_mutex_unlock(&g_phase_mtx);
	}
	return NULL;
}

static void phase_begin(const char *name) {
	pthread_mutex_lock(&g_phase_mtx);
	snprintf(g_phase_name, sizeof(g_phase_name), "%s", name);
	g_phase_start = now_ns();
	g_phase_budget = C.phase_timeout;
	g_phase_fail_base = g_failures;
	g_phase_active = 1;
	pthread_mutex_unlock(&g_phase_mtx);
}

static void phase_end(void) {
	char name[32];
	char metric[96];
	uint64_t elapsed;
	int fails;

	pthread_mutex_lock(&g_phase_mtx);
	snprintf(name, sizeof(name), "%s", g_phase_name);
	elapsed = now_ns() - g_phase_start;
	g_phase_active = 0;
	pthread_mutex_unlock(&g_phase_mtx);
	pthread_mutex_lock(&g_fail_mtx);
	fails = g_failures - g_phase_fail_base;
	pthread_mutex_unlock(&g_fail_mtx);
	snprintf(metric, sizeof(metric), "phase_%s_seconds", name);
	metric_double(metric, (double)elapsed / 1e9);
	snprintf(metric, sizeof(metric), "phase_%s_failures", name);
	metric_long(metric, fails);
	snprintf(metric, sizeof(metric), "phase_%s_ok", name);
	metric_long(metric, fails == 0 ? 1 : 0);
	snprintf(metric, sizeof(metric), "phase_%s_rss_kb", name);
	metric_long(metric, read_rss_kb());
}

static void metric_u64(const char *name, uint64_t value) {
	printf("METRIC %s=%" PRIu64 "\n", name, value);
}

static void metric_long(const char *name, long value) {
	printf("METRIC %s=%ld\n", name, value);
}

static void metric_double(const char *name, double value) {
	if (value < 0)
		value = 0;
	printf("METRIC %s=%.3f\n", name, value);
}

static int cmp_u64(const void *a, const void *b) {
	uint64_t x = *(const uint64_t *)a;
	uint64_t y = *(const uint64_t *)b;

	return (x > y) - (x < y);
}

static void sampler_init(sampler *s, size_t total, size_t cap) {
	size_t want = total < cap ? total : cap;

	if (want < 1)
		want = 1;
	s->v = calloc(want, sizeof(uint64_t));
	s->n = 0;
	s->cap = want;
	s->stride = total > want ? total / want : 1;
	if (s->stride < 1)
		s->stride = 1;
	if (!s->v) {
		failf("calloc sampler failed");
		s->cap = 0;
	}
}

static inline void sampler_add(sampler *s, size_t index, uint64_t value) {
	if (!s->v || s->n >= s->cap)
		return;
	if (s->stride > 1 && index % s->stride != 0)
		return;
	s->v[s->n++] = value;
}

static uint64_t sampler_pct(sampler *s, double p) {
	size_t i;

	if (!s->v || s->n == 0)
		return 0;
	qsort(s->v, s->n, sizeof(uint64_t), cmp_u64);
	i = (size_t)(p * (double)(s->n - 1));
	return s->v[i];
}

static void report_latency(const char *prefix, sampler *s) {
	char name[96];

	snprintf(name, sizeof(name), "%s_samples", prefix);
	metric_u64(name, (uint64_t)s->n);
	snprintf(name, sizeof(name), "%s_p50_ns", prefix);
	metric_u64(name, sampler_pct(s, 0.50));
	snprintf(name, sizeof(name), "%s_p99_ns", prefix);
	metric_u64(name, sampler_pct(s, 0.99));
}

static long env_long(const char *name, long def, long lo, long hi) {
	const char *text = getenv(name);
	char *end = NULL;
	long value;

	if (!text || !*text)
		return def;
	errno = 0;
	value = strtol(text, &end, 10);
	if (errno || !end || *end || value < lo || value > hi) {
		fprintf(stderr, "bad %s=%s\n", name, text);
		exit(2);
	}
	return value;
}

static void trim_heap(void)
{
#if defined(__GLIBC__)
	malloc_trim(0);
#endif
}

static long read_rss_kb(void) {
	FILE *f = fopen("/proc/self/status", "r");
	char line[256];
	long kb = -1;

	if (!f)
		return -1;
	while (fgets(line, sizeof(line), f)) {
		if (strncmp(line, "VmRSS:", 6) == 0) {
			sscanf(line + 6, "%ld", &kb);
			break;
		}
	}
	fclose(f);
	return kb;
}

static int read_fd_count(void) {
	DIR *dir = opendir("/proc/self/fd");
	struct dirent *ent;
	int n = 0;

	if (!dir)
		return -1;
	while ((ent = readdir(dir)) != NULL) {
		if (ent->d_name[0] != '.')
			n++;
	}
	closedir(dir);
	return n;
}

static void *need_sym(void *dl, const char *name) {
	const char *err;
	void *p;

	dlerror();
	p = dlsym(dl, name);
	err = dlerror();
	if (err) {
		failf("dlsym %s: %s", name, err);
		return NULL;
	}
	return p;
}

static int victim_load(victim *v, const char *path) {
	memset(v, 0, sizeof(*v));
	v->dl = dlopen(path, RTLD_NOW | RTLD_LOCAL);
	if (!v->dl) {
		fprintf(stderr, "dlopen %s: %s\n", path, dlerror());
		return -1;
	}
	v->table = need_sym(v->dl, "stress_table");
	v->stubs = need_sym(v->dl, "stress_stub_table");
	v->names = (const char **)need_sym(v->dl, "stress_name");
	v->salt = need_sym(v->dl, "stress_salt");
	v->count = need_sym(v->dl, "stress_count");
	if (!v->table || !v->stubs || !v->names || !v->salt || !v->count) {
		fprintf(stderr, "victim %s is missing stress symbols\n", path);
		return -1;
	}
	if (*v->count < 1 || *v->count > 100000) {
		fprintf(stderr, "victim stress_count=%d is invalid\n", *v->count);
		return -1;
	}
	return 0;
}

static int baseline_value(long i, int x) {
	return x + (int)i + *V.salt;
}

static inline int call_victim(long i, int x) {
	int (*volatile fp)(int) = (int (*)(int))V.table[i];

	return fp(x);
}

static int fake(int x) {
	return x * 3 + 0x1234;
}

static void phase_baseline(void) {
	long bad = 0;
	long i;

	for (i = 0; i < NFUNCS; i++) {
		int xs[4] = { 0, 1, -7, 12345 };
		int k;

		for (k = 0; k < 4; k++) {
			int got = call_victim(i, xs[k]);

			if (got != baseline_value(i, xs[k]))
				bad++;
		}
		char want[32];

		snprintf(want, sizeof(want), "fn_%ld", i);
		if (strcmp(V.names[i], want) != 0)
			bad++;
	}
	if (bad)
		failf("baseline verification failed on %ld checks", bad);
	metric_long("victim_baseline_checks", NFUNCS * 4);
	metric_long("victim_baseline_bad", bad);
}

static void phase_hooks(void) {
	sampler install;
	uint64_t sum = 0;
	long installed = 0;
	long i;

	sampler_init(&install, (size_t)NFUNCS, SAMPLE_CAP);
	for (i = 0; i < NFUNCS; i++) {
		uint64_t t0 = now_ns();
		uint64_t dt;

		g_handles[i] = multi_hook((void *)V.table[i], (void *)fake,
			&g_orig[i], 0);
		dt = now_ns() - t0;
		sum += dt;
		sampler_add(&install, (size_t)i, dt);
		if (!g_handles[i]) {
			failf("multi_hook failed for fn_%ld errno=%d", i, errno);
			continue;
		}
		installed++;
		if (multi_total((void *)V.table[i]) != 1)
			failf("multi_total fn_%ld != 1", i);
		if (g_orig[i] &&
			((int (*)(int))g_orig[i])(7) != baseline_value(i, 7))
			failf("trampoline fn_%ld wrong", i);
		if (call_victim(i, 7) != fake(7))
			failf("hooked call fn_%ld wrong", i);
	}
	metric_long("hooks_installed", installed);
	metric_double("hook_install_ops_s",
		sum ? (double)installed * 1e9 / (double)sum : 0);
	report_latency("hook_install", &install);
	free(install.v);
}

typedef struct {
	int t;
	long bad;
} call_arg;

static void *call_worker(void *p) {
	call_arg *a = p;
	long i;

	for (i = a->t; i < NFUNCS; i += C.threads) {
		long k;

		for (k = 0; k < C.calls; k++) {
			int x = (int)((i * 131 + k * 17 + a->t) & 0x7fff);
			int got = call_victim(i, x);
			int exp = fake(x);

			if (got != exp) {
				a->bad++;
				if (a->bad == 1)
					failf("thread %d fn_%ld x=%d got=%d exp=%d",
						a->t, i, x, got, exp);
			}
		}
	}
	return NULL;
}

static void phase_calls(void) {
	pthread_t th[256];
	call_arg args[256];
	long total = NFUNCS * C.calls;
	uint64_t t0;
	uint64_t dt;
	long bad = 0;
	int t;
	int nt = (int)C.threads;

	if (nt > 256)
		nt = 256;
	t0 = now_ns();
	for (t = 0; t < nt; t++) {
		args[t].t = t;
		args[t].bad = 0;
		th[t] = 0;
		if (pthread_create(&th[t], NULL, call_worker, &args[t]) != 0) {
			failf("pthread_create call worker %d", t);
			th[t] = 0;
		}
	}
	for (t = 0; t < nt; t++) {
		if (th[t])
			pthread_join(th[t], NULL);
	}
	dt = now_ns() - t0;
	for (t = 0; t < nt; t++)
		bad += args[t].bad;
	metric_long("hook_calls", total);
	metric_double("hook_call_ops_s",
		dt ? (double)total * 1e9 / (double)dt : 0);
	metric_long("hook_call_threads", nt);
	if (bad)
		failf("%ld hooked calls returned the wrong value", bad);
}

static void phase_batches(void) {
	long batch = NFUNCS / HOOK_BATCHES;
	long churn = 0;
	uint64_t t0;
	uint64_t dt;
	long b;

	if (batch < 1)
		batch = 1;
	t0 = now_ns();
	for (b = 0; b < NFUNCS; b += batch) {
		long e = b + batch;
		long i;

		if (e > NFUNCS)
			e = NFUNCS;
		for (i = b; i < e; i++) {
			if (!g_handles[i])
				continue;
			if (!multi_disable(g_handles[i]))
				failf("multi_disable fn_%ld", i);
			churn++;
		}
		for (i = b; i < e; i++) {
			if (g_handles[i] && call_victim(i, 11) != baseline_value(i, 11))
				failf("disabled fn_%ld not restored", i);
		}
		if (e < NFUNCS && g_handles[e] && call_victim(e, 11) != fake(11))
			failf("fn_%ld disabled by neighbour batch", e);
		for (i = b; i < e; i++) {
			if (!g_handles[i])
				continue;
			if (!multi_enable(g_handles[i]))
				failf("multi_enable fn_%ld", i);
			churn++;
			if (call_victim(i, 11) != fake(11))
				failf("re-enabled fn_%ld wrong", i);
		}
		for (i = b; i < e; i++) {
			if (!g_handles[i])
				continue;
			if (!multi_delete(g_handles[i]))
				failf("multi_delete fn_%ld", i);
			churn++;
			g_handles[i] = NULL;
			if (multi_total((void *)V.table[i]) != 0)
				failf("multi_total fn_%ld after delete", i);
			if (call_victim(i, 11) != baseline_value(i, 11))
				failf("fn_%ld not restored after delete", i);
		}
	}
	dt = now_ns() - t0;
	metric_long("hook_churn_ops", churn);
	metric_double("hook_churn_ops_s",
		dt ? (double)churn * 1e9 / (double)dt : 0);
	for (b = 0; b < NFUNCS; b++) {
		if (call_victim(b, 3) != baseline_value(b, 3)) {
			failf("final baseline fn_%ld wrong", b);
			break;
		}
	}
}

static void phase_soak(long cycles) {
	long start_rss;
	long end_rss;
	int start_fds;
	int end_fds;
	long cycle;
	uint64_t t0 = now_ns();

	if (cycles <= 0)
		return;
	start_rss = read_rss_kb();
	start_fds = read_fd_count();
	for (cycle = 0; cycle < cycles; cycle++) {
		long i;

		for (i = 0; i < NFUNCS; i++) {
			g_handles[i] = multi_hook((void *)V.table[i], (void *)fake,
				&g_orig[i], 0);
			if (!g_handles[i])
				failf("soak hook %ld failed", i);
		}
		for (i = 0; i < NFUNCS; i++) {
			if (call_victim(i, 9) != fake(9))
				failf("soak call %ld wrong", i);
			if (multi_total((void *)V.table[i]) != 1)
				failf("soak total %ld wrong", i);
		}
		for (i = 0; i < NFUNCS; i++) {
			if (g_handles[i] && !multi_delete(g_handles[i]))
				failf("soak delete %ld failed", i);
			g_handles[i] = 0;
		}
		if (1)
			trim_heap();
	}
	end_rss = read_rss_kb();
	end_fds = read_fd_count();
	metric_long("soak_cycles", cycles);
	metric_long("soak_rss_start_kb", start_rss);
	metric_long("soak_rss_end_kb", end_rss);
	metric_long("soak_fds_start", start_fds);
	metric_long("soak_fds_end", end_fds);
	metric_long("soak_fds_delta", end_fds - start_fds);
	metric_double("soak_seconds", (double)(now_ns() - t0) / 1e9);
	if (start_rss > 0 && end_rss > 0) {
		double growth = ((double)end_rss - (double)start_rss) * 100.0 /
			(double)start_rss;

		metric_double("soak_rss_growth_pct", growth);
		if (growth > 5.0)
			failf("soak rss grew %.2f%%", growth);
	}
	if (start_fds >= 0 && end_fds != start_fds)
		failf("soak fd count %d -> %d", start_fds, end_fds);
	printf("METRIC soak_pass=%d\n", g_failures == 0 ? 1 : 0);
}

static void phase_derive(void) {
	sampler s;
	long ok = 0;
	long bad = 0;
	long k;

	sampler_init(&s, (size_t)C.derives, SAMPLE_CAP);
	for (k = 0; k < C.derives; k++) {
		long i = k % NFUNCS;
		void *fn = V.table[i];
		void *stub = V.stubs[i];
		void *impl = nano_target(stub, 64, GPWN_ISA_HOST);
		uint32_t pat;
		gpwn_derive_ctx ctx;
		gpwn_derive_report rep;
		gpwn_slot slots[5];
		gpwn_derive_rule rules[3];
		uint64_t t0;
		uint64_t dt;
		int rc;

		if (!impl || impl != fn) {
			if (bad++ == 0)
				failf("nano_target stub_%ld -> %p expected %p",
					i, impl, fn);
			continue;
		}
		memcpy(&pat, fn, sizeof(pat));
		memset(slots, 0, sizeof(slots));
		slots[0].name = "stub";
		slots[0].addr = (uintptr_t)stub;
		slots[0].flags = GPWN_SLOT_HAND | GPWN_SLOT_HIT;
		slots[1].name = "fn";
		slots[1].addr = (uintptr_t)fn;
		slots[1].flags = GPWN_SLOT_HAND | GPWN_SLOT_HIT;
		slots[2].name = "impl";
		slots[3].name = "start";
		slots[4].name = "hit";
		memset(rules, 0, sizeof(rules));
		rules[0].op = GPWN_DRV_NANO;
		rules[0].flags = GPWN_DRV_F_REQ;
		rules[0].out = "impl";
		rules[0].in = "stub";
		rules[0].max_fwd = 64;
		rules[1].op = GPWN_DRV_FN_START;
		rules[1].flags = GPWN_DRV_F_REQ;
		rules[1].out = "start";
		rules[1].in = "impl";
		rules[1].max_back = 256;
		rules[2].op = GPWN_DRV_FIND_BYTES;
		rules[2].flags = GPWN_DRV_F_REQ;
		rules[2].out = "hit";
		rules[2].in = "fn";
		rules[2].pat = &pat;
		rules[2].plen = sizeof(pat);
		rules[2].max_fwd = 4096;
		memset(&ctx, 0, sizeof(ctx));
		ctx.isa = GPWN_ISA_HOST;
		ctx.fn_span = 4096;
		ctx.max_back = 256;
		memset(&rep, 0, sizeof(rep));
		t0 = now_ns();
		rc = derive_run(&ctx, slots, 5, rules, 3, &rep);
		dt = now_ns() - t0;
		sampler_add(&s, (size_t)k, dt);
		if (rc != 0 || !rep.ok || slots[2].addr != (uintptr_t)fn ||
			slots[3].addr != (uintptr_t)fn ||
			slots[4].addr != (uintptr_t)fn) {
			if (bad++ == 0)
				failf("derive chain %ld failed rc=%d ok=%d rule=%u msg=%s",
					k, rc, rep.ok, rep.rule_i,
					rep.msg ? rep.msg : "-");
			continue;
		}
		ok++;
	}
	uint64_t sum = 0;
	size_t j;

	for (j = 0; j < s.n; j++)
		sum += s.v[j];
	metric_long("derive_ops", C.derives);
	metric_long("derive_ok", ok);
	metric_long("derive_bad", bad);
	metric_double("derive_ops_s",
		sum ? (double)ok * 1e9 / (double)sum : 0);
	report_latency("derive", &s);
	free(s.v);
}

static int build_corpus(long mb) {
	size_t want = (size_t)mb * 1024u * 1024u;
	size_t off;
	uint64_t state = 0x9e3779b97f4a7c15ull;
	int p;

	g_pagesz = (size_t)sysconf(_SC_PAGESIZE);
	want = (want + g_pagesz - 1) & ~(g_pagesz - 1);
	g_corpus = mmap(NULL, want, PROT_READ | PROT_WRITE,
		MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (g_corpus == MAP_FAILED) {
		g_corpus = NULL;
		failf("corpus mmap failed errno=%d", errno);
		return -1;
	}
	g_corpus_len = want;
	snprintf(g_corpus_name, sizeof(g_corpus_name), "gpwn-stress-%ld",
		(long)getpid());
	if (prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, (unsigned long)g_corpus,
			want, g_corpus_name) != 0) {
		munmap(g_corpus, want);
		g_corpus = NULL;
		snprintf(g_corpus_path, sizeof(g_corpus_path),
			"/tmp/%s-XXXXXX", g_corpus_name);
		g_corpus_file = mkstemp(g_corpus_path);
		if (g_corpus_file < 0 ||
			ftruncate(g_corpus_file, (off_t)want) != 0) {
			failf("corpus file fallback failed errno=%d", errno);
			if (g_corpus_file >= 0)
				close(g_corpus_file);
			g_corpus_file = -1;
			return -1;
		}
		g_corpus = mmap(NULL, want, PROT_READ | PROT_WRITE,
			MAP_SHARED, g_corpus_file, 0);
		close(g_corpus_file);
		g_corpus_file = -1;
		g_corpus_named_file = 1;
		if (g_corpus == MAP_FAILED) {
			g_corpus = NULL;
			failf("corpus file mmap failed errno=%d", errno);
			return -1;
		}
		printf("METRIC corpus_kind=file\n");
	} else {
		printf("METRIC corpus_kind=anon\n");
	}
	uint64_t *words = (uint64_t *)g_corpus;
	size_t nw = want / sizeof(uint64_t);
	size_t wi;

	for (wi = 0; wi < nw; wi++) {
		uint64_t z;

		state += 0x9e3779b97f4a7c15ull;
		z = state;
		z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
		z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
		words[wi] = z ^ (z >> 31);
	}
	for (p = 0; p < SCAN_PATTERNS; p++) {
		size_t i;

		for (i = 0; i < SCAN_PAT_LEN; i++) {
			uint64_t z;

			state += 0x9e3779b97f4a7c15ull;
			z = state;
			z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
			z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
			g_pat[p][i] = (uint8_t)(z >> 24);
		}
		g_pat[p][0] = (uint8_t)(0x80 | p);
		off = (size_t)(p + 1) * (want / (SCAN_PATTERNS + 1));
		off &= ~(size_t)63;
		memcpy(g_corpus + off, g_pat[p], SCAN_PAT_LEN);
		g_planted[p] = (uintptr_t)(g_corpus + off);
		off += want / (SCAN_PATTERNS * 2 + 3);
		off &= ~(size_t)63;
		if (off + SCAN_PAT_LEN + 64 >= want)
			off = want - SCAN_PAT_LEN - 64;
		memcpy(g_corpus + off, g_pat[p], SCAN_PAT_LEN);
	}
	for (p = 0; p < SCAN_PATTERNS; p++) {
		void *hit = NULL;
		uintptr_t first = 0;
		int count = 0;

		while ((hit = bytes_find(g_corpus, g_corpus_len, g_pat[p],
				SCAN_PAT_LEN, hit)) != NULL) {
			if (!count)
				first = (uintptr_t)hit;
			count++;
			if (count > 4)
				break;
		}
		g_first[p] = first;
		if (count != 2)
			failf("corpus pattern %d count=%d expected 2", p, count);
		if (first != g_planted[p])
			failf("corpus pattern %d first=%" PRIxPTR " planted=%" PRIxPTR,
				p, first, g_planted[p]);
	}
	printf("METRIC corpus_bytes=%zu\n", g_corpus_len);
	printf("METRIC corpus_patterns=%d\n", SCAN_PATTERNS);
	return 0;
}

static void phase_sysscan(void) {
	Dl_info info;
	void *m = dlsym(RTLD_DEFAULT, "malloc");
	const char *base;
	uint8_t sig[SCAN_PAT_LEN];
	uint8_t mask[SCAN_PAT_LEN];
	sigscan_handle *h;
	void *r;
	int hits = 0;
	int found = 0;
	int i;

	if (!m) {
		failf("dlsym malloc failed");
		return;
	}
	if (!dladdr(m, &info) || !info.dli_fname) {
		failf("dladdr malloc failed");
		return;
	}
	base = strrchr(info.dli_fname, '/');
	base = base ? base + 1 : info.dli_fname;
	memcpy(sig, m, sizeof(sig));
	memset(mask, 0xff, sizeof(mask));
	h = sigscan_setup_raw(sig, mask, sizeof(sig), base, 0);
	if (!h) {
		failf("sysscan setup failed for %s", base);
		return;
	}
	for (i = 0; i < 64; i++) {
		r = get_sigscan_result(h);
		if (r == (void *)-1)
			break;
		hits++;
		if (r == m)
			found = 1;
	}
	if (!found)
		failf("sysscan in %s did not find malloc", base);
	metric_long("sysscan_hits", hits);
	metric_long("sysscan_ok", found);
	sigscan_cleanup(h);
}

typedef struct {
	int t;
	long ops;
	sigscan_handle *h[SCAN_PATTERNS];
	long hits[SCAN_PATTERNS];
	long bad;
	uint64_t bytes;
	sampler s;
} scan_arg;

static void *scan_worker(void *p) {
	scan_arg *a = p;
	long k;
	int pat;

	a->s.v = NULL;
	sampler_init(&a->s, (size_t)(a->ops / (C.threads ? C.threads : 1)),
		SAMPLE_CAP);
	for (pat = 0; pat < SCAN_PATTERNS; pat++) {
		uint8_t sig[SCAN_PAT_LEN];
		uint8_t mask[SCAN_PAT_LEN];

		memcpy(sig, g_pat[pat], sizeof(sig));
		memset(mask, 0xff, sizeof(mask));
		a->h[pat] = sigscan_setup_raw(sig, mask, sizeof(sig),
			g_corpus_named_file ? g_corpus_path : g_corpus_name, 0);
		if (!a->h[pat]) {
			failf("scan setup failed thread=%d pat=%d", a->t, pat);
			return NULL;
		}
		a->h[pat]->next = NULL;
		void *warm = get_sigscan_result(a->h[pat]);

		if (warm != (void *)g_first[pat])
			failf("scan warmup thread=%d pat=%d", a->t, pat);
	}
	for (k = a->t; k < a->ops; k += C.threads) {
		uint64_t t0;
		uint64_t dt;
		void *r;
		size_t index = (size_t)(k / C.threads);

		pat = (int)(k % SCAN_PATTERNS);
		a->h[pat]->next = NULL;
		t0 = now_ns();
		r = get_sigscan_result(a->h[pat]);
		dt = now_ns() - t0;
		sampler_add(&a->s, index, dt);
		a->hits[pat]++;
		if (r == (void *)g_first[pat]) {
			a->bytes += (uint64_t)((uintptr_t)r -
				(uintptr_t)g_corpus) + SCAN_PAT_LEN;
		} else {
			a->bytes += g_corpus_len;
			a->bad++;
			if (a->bad == 1)
				failf("scan thread=%d pat=%d got=%p want=%p",
					a->t, pat, r, (void *)g_first[pat]);
		}
	}
	return NULL;
}

static void phase_scan(void) {
	pthread_t th[256];
	scan_arg args[256];
	uint64_t t0;
	uint64_t dt;
	uint64_t bytes = 0;
	uint64_t samples = 0;
	uint64_t *merged = NULL;
	long bad = 0;
	long hits[SCAN_PATTERNS];
	long sum_hits = 0;
	int nt = (int)C.threads;
	int t;
	int p;

	if (nt > 256)
		nt = 256;
	for (p = 0; p < SCAN_PATTERNS; p++)
		hits[p] = 0;
	t0 = now_ns();
	for (t = 0; t < nt; t++) {
		memset(&args[t], 0, sizeof(args[t]));
		args[t].t = t;
		args[t].ops = C.scans;
		th[t] = 0;
		if (pthread_create(&th[t], NULL, scan_worker, &args[t]) != 0) {
			failf("pthread_create scan worker %d", t);
			th[t] = 0;
		}
	}
	for (t = 0; t < nt; t++) {
		if (th[t])
			pthread_join(th[t], NULL);
	}
	dt = now_ns() - t0;
	for (t = 0; t < nt; t++) {
		bytes += args[t].bytes;
		bad += args[t].bad;
		samples += args[t].s.n;
		for (p = 0; p < SCAN_PATTERNS; p++) {
			hits[p] += args[t].hits[p];
			if (args[t].h[p])
				sigscan_cleanup(args[t].h[p]);
		}
	}
	for (p = 0; p < SCAN_PATTERNS; p++) {
		long want = C.scans / SCAN_PATTERNS +
			(p < C.scans % SCAN_PATTERNS ? 1 : 0);

		sum_hits += hits[p];
		if (C.scans >= SCAN_PATTERNS && hits[p] != want)
			failf("scan pattern %d hits=%ld expected=%ld",
				p, hits[p], want);
	}
	merged = malloc((size_t)samples * sizeof(uint64_t));
	if (merged) {
		size_t at = 0;

		for (t = 0; t < nt; t++) {
			if (args[t].s.n)
				memcpy(merged + at, args[t].s.v,
					args[t].s.n * sizeof(uint64_t));
			at += args[t].s.n;
			free(args[t].s.v);
		}
		sampler all = { merged, samples, samples, 1 };

		report_latency("scan", &all);
		free(merged);
	}
	metric_long("scan_ops", C.scans);
	metric_long("scan_hits", sum_hits);
	metric_long("scan_errors", bad);
	metric_double("scan_ops_s",
		dt ? (double)C.scans * 1e9 / (double)dt : 0);
	metric_double("scan_gbps",
		dt ? (double)bytes / 1e9 / ((double)dt / 1e9) : 0);
}

static void phase_mem(void) {
	sampler rs;
	sampler ws;
	uint64_t rt0;
	uint64_t wt0;
	uint64_t rdt;
	uint64_t wdt;
	long rbad = 0;
	long wbad = 0;
	long k;

	sampler_init(&rs, (size_t)C.memops, SAMPLE_CAP);
	sampler_init(&ws, (size_t)C.memops, SAMPLE_CAP);
	memcpy(g_page + 64, "read", 4);
	rt0 = now_ns();
	for (k = 0; k < C.memops; k++) {
		size_t off = (size_t)((k * 64) % (g_pagesz - 128));
		uint32_t got = 0;
		uint32_t want;
		uint64_t t0 = now_ns();
		bool ok = read_mem(&got, g_page + off, 4);
		uint64_t dt = now_ns() - t0;

		sampler_add(&rs, (size_t)k, dt);
		memcpy(&want, g_page + off, 4);
		if (!ok || got != want)
			rbad++;
	}
	rdt = now_ns() - rt0;
	wt0 = now_ns();
	for (k = 0; k < C.memops; k++) {
		size_t off = (size_t)((k * 64 + 32) % (g_pagesz - 128));
		uint32_t val = (uint32_t)(k * 2654435761u);
		uint32_t got = 0;
		uint64_t t0 = now_ns();
		bool ok = write_mem(g_page + off, &val, 4);
		uint64_t dt = now_ns() - t0;

		sampler_add(&ws, (size_t)k, dt);
		memcpy(&got, g_page + off, 4);
		if (!ok || got != val)
			wbad++;
	}
	wdt = now_ns() - wt0;
	if (rbad)
		failf("read_mem bad results=%ld", rbad);
	if (wbad)
		failf("write_mem bad results=%ld", wbad);
	if (get_prot((uintptr_t)g_page) != (PROT_READ | PROT_WRITE))
		failf("page protection changed by mem ops: %d",
			get_prot((uintptr_t)g_page));
	metric_long("read_mem_ops", C.memops);
	metric_double("read_mem_ops_s",
		rdt ? (double)C.memops * 1e9 / (double)rdt : 0);
	report_latency("read_mem", &rs);
	metric_long("write_mem_ops", C.memops);
	metric_double("write_mem_ops_s",
		wdt ? (double)C.memops * 1e9 / (double)wdt : 0);
	report_latency("write_mem", &ws);
	free(rs.v);
	free(ws.v);
}

static void cleanup(void) {
	long i;

	if (g_handles) {
		for (i = 0; i < NFUNCS; i++) {
			if (g_handles[i])
				multi_delete(g_handles[i]);
		}
	}
	if (g_page && g_page != MAP_FAILED)
		munmap(g_page, g_pagesz);
	if (g_corpus && g_corpus != MAP_FAILED)
		munmap(g_corpus, g_corpus_len);
	if (g_corpus_path[0])
		unlink(g_corpus_path);
	if (V.dl)
		dlclose(V.dl);
	free(g_handles);
	free(g_orig);
}

static int apply_arg(const char *flag, const char *value) {
	char *end = NULL;
	long n;

	if (!flag || !value)
		return -1;
	errno = 0;
	n = strtol(value, &end, 10);
	if (errno || !end || *end || n < 0)
		return -1;
	if (strcmp(flag, "--scans") == 0)
		C.scans = n;
	else if (strcmp(flag, "--derives") == 0)
		C.derives = n;
	else if (strcmp(flag, "--memops") == 0)
		C.memops = n;
	else if (strcmp(flag, "--calls") == 0)
		C.calls = n > 0 ? n : 1;
	else if (strcmp(flag, "--threads") == 0)
		C.threads = n > 0 ? n : 1;
	else if (strcmp(flag, "--corpus-mb") == 0)
		C.corpus_mb = n > 0 ? n : 1;
	else if (strcmp(flag, "--nfuncs") == 0)
		C.nfuncs = n > 0 ? n : 1;
	else if (strcmp(flag, "--phase-timeout") == 0)
		C.phase_timeout = n;
	else if (strcmp(flag, "--soak") == 0)
		C.soak = n;
	else
		return -1;
	return 0;
}

static void usage(const char *name) {
	fprintf(stderr,
		"usage: %s <libgamepwnage.a> <stress_victim.so> [options]\n"
		"  --scans N --derives N --memops N --calls N --threads N\n"
		"  --corpus-mb N --nfuncs N --phase-timeout N --soak CYCLES\n", name);
}

int main(int argc, char **argv) {
	struct stat st;
	long rss_start;
	long rss_end;
	long rss_peak;
	int fds_start;
	int fds_end;
	uint64_t t_all;

	setvbuf(stdout, NULL, _IOLBF, 0);
	if (argc < 3) {
		usage(argv[0]);
		return 2;
	}
	if (stat(argv[1], &st) != 0 || !S_ISREG(st.st_mode)) {
		fprintf(stderr, "library path %s is not a regular file\n", argv[1]);
		return 2;
	}
	printf("METRIC lib_bytes=%lld\n", (long long)st.st_size);
	t_all = now_ns();
	if (victim_load(&V, argv[2]) != 0) {
		fprintf(stderr, "cannot load victim %s\n", argv[2]);
		return 2;
	}
	NFUNCS = *V.count;
	C.nfuncs = env_long("GPWN_STRESS_NFUNCS", 2000, 1, 100000);
	C.calls = env_long("GPWN_STRESS_CALLS", 100, 1, 1000000);
	C.threads = env_long("GPWN_STRESS_THREADS", 8, 1, 256);
	C.scans = env_long("GPWN_STRESS_SCANS", 10000, 0, 1000000000);
	C.derives = env_long("GPWN_STRESS_DERIVES", 10000, 0, 100000000);
	C.memops = env_long("GPWN_STRESS_MEMOPS", 1000000, 0, 1000000000);
	C.corpus_mb = env_long("GPWN_STRESS_CORPUS_MB", 64, 1, 2048);
	C.phase_timeout = env_long("GPWN_STRESS_PHASE_TIMEOUT", 300, 0, 86400);
	C.soak = env_long("GPWN_STRESS_SOAK", 0, 0, 1000000);
	int a;

	for (a = 3; a < argc; a += 2) {
		if (a + 1 >= argc || apply_arg(argv[a], argv[a + 1]) != 0) {
			usage(argv[0]);
			return 2;
		}
	}
	if (C.nfuncs < NFUNCS)
		NFUNCS = C.nfuncs;
	g_handles = calloc((size_t)NFUNCS, sizeof(*g_handles));
	g_orig = calloc((size_t)NFUNCS, sizeof(*g_orig));
	if (!g_handles || !g_orig) {
		fprintf(stderr, "out of memory\n");
		return 2;
	}
	g_pagesz = (size_t)sysconf(_SC_PAGESIZE);
	g_page = mmap(NULL, g_pagesz, PROT_READ | PROT_WRITE,
		MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (g_page == MAP_FAILED) {
		fprintf(stderr, "page mmap failed\n");
		return 2;
	}
	memset(g_page, 0x5a, g_pagesz);
	pthread_t wd;

	if (pthread_create(&wd, NULL, phase_watchdog, NULL) != 0)
		fprintf(stderr, "phase watchdog unavailable\n");
	else
		pthread_detach(wd);
	metric_long("stress_functions", NFUNCS);
	metric_long("stress_threads", C.threads);
	metric_long("stress_calls_per_fn", C.calls);
	metric_long("stress_scan_ops_target", C.scans);
	metric_long("stress_derive_ops_target", C.derives);
	metric_long("stress_mem_ops_target", C.memops);
	phase_begin("baseline");
	phase_baseline();
	phase_end();
	phase_begin("sysscan");
	phase_sysscan();
	phase_end();
	phase_begin("corpus");
	if (build_corpus(C.corpus_mb) != 0)
		failf("corpus setup failed");
	proc_maps_invalidate();
	phase_end();
	rss_start = read_rss_kb();
	fds_start = read_fd_count();
	phase_begin("hooks");
	phase_hooks();
	phase_end();
	rss_peak = read_rss_kb();
	phase_begin("calls");
	phase_calls();
	phase_end();
	phase_begin("batches");
	phase_batches();
	phase_end();
	trim_heap();
	if (C.soak > 0) {
		phase_begin("soak");
		phase_soak(C.soak);
		phase_end();
	}
	long now = read_rss_kb();

	if (now > rss_peak)
		rss_peak = now;
	phase_begin("derive");
	phase_derive();
	phase_end();
	phase_begin("scan");
	phase_scan();
	phase_end();
	trim_heap();
	phase_begin("mem");
	phase_mem();
	phase_end();
	trim_heap();
	rss_end = read_rss_kb();
	if (rss_end > rss_peak)
		rss_peak = rss_end;
	fds_end = read_fd_count();
	metric_long("rss_start_kb", rss_start);
	metric_long("rss_end_kb", rss_end);
	metric_long("rss_kb", rss_end);
	metric_long("rss_peak_kb", rss_peak);
	if (rss_start > 0 && rss_end > 0) {
		double growth = ((double)rss_end - (double)rss_start) * 100.0 /
			(double)rss_start;

		metric_double("rss_growth_pct", growth);
		if (growth > 5.0)
			failf("rss grew %.2f%% (start=%ld end=%ld)",
				growth, rss_start, rss_end);
	}
	metric_long("fds_start", fds_start);
	metric_long("fds_end", fds_end);
	metric_long("fds", fds_end);
	metric_long("fds_delta", fds_end - fds_start);
	if (fds_start >= 0 && fds_end != fds_start)
		failf("fd count grew %d -> %d", fds_start, fds_end);
	metric_double("elapsed_s", (double)(now_ns() - t_all) / 1e9);
	metric_long("checks_failed", g_failures);
	printf("METRIC stress_pass=%d\n", g_failures == 0 ? 1 : 0);
	cleanup();
	return g_failures == 0 ? 0 : 1;
}
