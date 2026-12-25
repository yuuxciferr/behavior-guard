/* Loaded into the package's programs in the "later" phase (with LD_PRELOAD).
 *
 * When a program only waits, we cut the wait short and move its clock forward
 * by the time it thinks it waited. "Sleep one day, then steal" takes half a
 * second, and the program's own clock agrees that a day has passed.
 *
 * Programs that ask the kernel directly, such as Go programs, are not fooled.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <semaphore.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <sys/epoll.h>
#include <sys/select.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define SECOND 1000000000LL
#define MILLI 1000000LL

static _Atomic long long skipped;    /* nanoseconds we jumped over so far */
static _Atomic int quiet;            /* waits in a row in which nothing happened */
static long long head_start;         /* nanoseconds added to the date from the start */

__attribute__((constructor)) static void start(void) {
    const char *days = getenv("SKIPWAIT_DAYS");
    head_start = days ? atoll(days) * 86400 * SECOND : 0;
}

static long long real_now(void) {
    struct timespec t;
    syscall(SYS_clock_gettime, CLOCK_MONOTONIC, &t);
    return t.tv_sec * SECOND + t.tv_nsec;
}

static long long now(void) { return real_now() + atomic_load(&skipped); }

/* How long we really wait before we call it "only waiting". Network answers
 * arrive well within half a second. After a few quiet waits we speed up. */
static long long patience(void) {
    return atomic_load(&quiet) < 5 ? 500 * MILLI : 50 * MILLI;
}

/* Nothing happened, so move the clock to the moment the program waited for. */
static void jump_to(long long target) {
    long long missing = target - now();
    if (missing > 0) atomic_fetch_add(&skipped, missing);
    atomic_fetch_add(&quiet, 1);
}

static struct timespec spec(long long ns) {
    return (struct timespec){ns / SECOND, ns % SECOND};
}

/* ---- clocks ---- */

int clock_gettime(clockid_t clock, struct timespec *t) {
    int result = syscall(SYS_clock_gettime, clock, t);
    int wall = clock == CLOCK_REALTIME || clock == CLOCK_REALTIME_COARSE;
    if (result == 0 && (wall || clock == CLOCK_MONOTONIC || clock == CLOCK_MONOTONIC_RAW ||
                        clock == CLOCK_MONOTONIC_COARSE || clock == CLOCK_BOOTTIME)) {
        long long ns = t->tv_sec * SECOND + t->tv_nsec + atomic_load(&skipped);
        *t = spec(ns + (wall ? head_start : 0));
    }
    return result;
}

int gettimeofday(struct timeval *restrict t, void *restrict zone) {
    (void)zone;
    struct timespec s;
    clock_gettime(CLOCK_REALTIME, &s);
    *t = (struct timeval){s.tv_sec, s.tv_nsec / 1000};
    return 0;
}

time_t time(time_t *out) {
    struct timespec s;
    clock_gettime(CLOCK_REALTIME, &s);
    if (out) *out = s.tv_sec;
    return s.tv_sec;
}

/* ---- sleeping ---- */

static int doze(long long ns) {
    long long target = now() + ns, limit = 100 * MILLI;
    struct timespec t = spec(ns < limit ? ns : limit);
    int result = syscall(SYS_clock_nanosleep, CLOCK_MONOTONIC, 0, &t, NULL);
    if (result < 0) return errno;
    if (ns > limit) jump_to(target);
    return 0;
}

int clock_nanosleep(clockid_t clock, int flags, const struct timespec *want, struct timespec *left) {
    long long ns = want->tv_sec * SECOND + want->tv_nsec;
    if (left) *left = (struct timespec){0, 0};
    if (flags & TIMER_ABSTIME) {
        struct timespec t;
        clock_gettime(clock, &t);
        ns -= t.tv_sec * SECOND + t.tv_nsec;
    }
    return ns > 0 ? doze(ns) : 0;
}

int nanosleep(const struct timespec *want, struct timespec *left) {
    int error = clock_nanosleep(CLOCK_MONOTONIC, 0, want, left);
    if (error) errno = error;
    return error ? -1 : 0;
}

unsigned int sleep(unsigned int seconds) { doze(seconds * SECOND); return 0; }
int usleep(useconds_t micro) { doze(micro * 1000LL); return 0; }

/* ---- waiting for something, with a time limit ---- */

#define REAL(name) \
    static __typeof__(name) *real; \
    if (!real) real = (__typeof__(name) *)dlsym(RTLD_NEXT, #name)

/* Runs CALL with a shorter limit in `ms`, and jumps ahead if nothing came. */
#define IMPATIENT(timeout, CALL) \
    int most = patience() / MILLI, ms = timeout; \
    if (timeout < 0 || timeout <= most) { \
        int got = (CALL); \
        if (got > 0) atomic_store(&quiet, 0); \
        return got; \
    } \
    long long target = now() + timeout * MILLI; \
    ms = most; \
    int got = (CALL); \
    if (got > 0) atomic_store(&quiet, 0); \
    if (got == 0) jump_to(target); \
    return got

int epoll_wait(int fd, struct epoll_event *events, int max, int timeout) {
    REAL(epoll_wait);
    IMPATIENT(timeout, real(fd, events, max, ms));
}

int epoll_pwait(int fd, struct epoll_event *events, int max, int timeout, const sigset_t *mask) {
    REAL(epoll_pwait);
    IMPATIENT(timeout, real(fd, events, max, ms, mask));
}

int poll(struct pollfd *fds, nfds_t count, int timeout) {
    REAL(poll);
    IMPATIENT(timeout, real(fds, count, ms));
}

/* These get a deadline on the program's own clock, so turn it into a real one. */
static int deadline_wait(int (*wait)(void *, const struct timespec *), void *what,
                         const struct timespec *deadline, clockid_t clock) {
    struct timespec t;
    clock_gettime(clock, &t);
    long long left = (deadline->tv_sec - t.tv_sec) * SECOND + deadline->tv_nsec - t.tv_nsec;
    long long target = now() + left, most = patience();
    syscall(SYS_clock_gettime, clock, &t);
    struct timespec soon = spec(t.tv_sec * SECOND + t.tv_nsec +
                                (left < 0 ? 0 : left < most ? left : most));
    int error = wait(what, &soon);
    if (error == ETIMEDOUT && left > most) jump_to(target);
    return error;
}

struct pair { void *first, *second; clockid_t clock; };

static int wait_semaphore(void *what, const struct timespec *until) {
    static int (*real)(sem_t *, clockid_t, const struct timespec *);
    if (!real) real = dlsym(RTLD_NEXT, "sem_clockwait");
    struct pair *pair = what;
    return real(pair->first, pair->clock, until) == 0 ? 0 : errno;
}

int sem_clockwait(sem_t *restrict s, clockid_t clock, const struct timespec *restrict until) {
    struct pair pair = {s, NULL, clock};
    int error = deadline_wait(wait_semaphore, &pair, until, clock);
    if (error) errno = error;
    return error ? -1 : 0;
}

int sem_timedwait(sem_t *restrict s, const struct timespec *restrict until) {
    return sem_clockwait(s, CLOCK_REALTIME, until);
}
