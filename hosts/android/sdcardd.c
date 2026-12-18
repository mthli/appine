// Guest FUSE daemon and storage setup tool for live /sdcard (android/native).
//
// One static binary is installed under two names:
//   /usr/local/libexec/appine-sdcardd   daemon mode (spawned by the host supervisor)
//   /usr/local/bin/appine-setup-storage setup mode (run by the user in the terminal)
// Dispatch is on argv[0] containing "setup-storage", overridable with argv[1]
// "daemon" or "setup".
//
// The daemon mounts a FUSE filesystem at /sdcard and forwards every operation
// to the Kotlin storage bridge in the Android app over 127.0.0.1 TCP. The
// endpoint (port line, then UUID token line) is read from /etc/appine/storage,
// the same format as /etc/appine/browser used by open-url.c. The guest kernel
// is the FUSE client; this process is the FUSE server on /dev/fuse.
//
// Wire protocol with the bridge: frames of u32 big-endian payload length plus
// payload. Requests are u8 op plus fields; responses are i32 big-endian errno
// (0 = ok) plus fields. Strings are u16 big-endian length plus raw bytes
// (UTF-8 path relative to the storage root, "" is the root, '/' separated, no
// leading slash). Other integers are big-endian u32/u64/i64. Max frame 1 MiB.
//
// The daemon is single-threaded and does not daemonize: the supervisor waits
// on its pid and restarts it if it exits. If the bridge connection dies
// mid-service the daemon exits nonzero so the mount aborts cleanly instead of
// hanging guest processes on a dead filesystem.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#define CONFIG_PATH "/etc/appine/storage"
#define MOUNT_POINT "/sdcard"
#define MAX_FRAME (1024u * 1024u)
#define MAX_PATH 4096
#define IO_SIZE 131072u // negotiated max_read / max_write

// Bridge opcodes.
enum {
    OP_AUTH = 1, OP_STAT, OP_LIST, OP_OPEN, OP_READ, OP_WRITE, OP_RELEASE,
    OP_UNLINK, OP_MKDIR, OP_RMDIR, OP_RENAME, OP_TRUNCATE, OP_UTIMENS,
    OP_FSYNC, OP_STATFS, OP_ACCESS, OP_SETUP, OP_STATUS, OP_CHMOD,
    OP_READLINK, OP_SYMLINK, OP_FLUSH, OP_DIAG
};

// SETUP/STATUS status codes.
enum { ST_GRANTED = 0, ST_MISSING = 1, ST_LOCKED = 2, ST_RESTART = 3 };

static const char *prog = "appine-sdcardd";

// Allocation failure is fatal: sizes are bounded everywhere, so this only
// happens under real memory pressure, where exiting (and supervisor restart
// for the daemon) beats limping on with half-applied state.
static void *xmalloc(size_t n) {
    void *p = malloc(n ? n : 1);
    if (p == NULL) { fprintf(stderr, "%s: out of memory\n", prog); exit(1); }
    return p;
}
static void *xcalloc(size_t n, size_t size) {
    void *p = calloc(n ? n : 1, size ? size : 1);
    if (p == NULL) { fprintf(stderr, "%s: out of memory\n", prog); exit(1); }
    return p;
}
static void *xrealloc(void *p, size_t n) {
    void *q = realloc(p, n ? n : 1);
    if (q == NULL) { fprintf(stderr, "%s: out of memory\n", prog); exit(1); }
    return q;
}
static char *xstrdup(const char *s) {
    size_t n = strlen(s) + 1;
    char *p = xmalloc(n);
    memcpy(p, s, n);
    return p;
}

static int64_t now_ms(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t) != 0) return 0;
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}
static void sleep_ms(int ms) {
    struct timespec t = {ms / 1000, (long)(ms % 1000) * 1000000L};
    while (nanosleep(&t, &t) != 0 && errno == EINTR) { }
}

// --- Growable request buffer (big-endian field appenders) ---

struct buf { uint8_t *data; size_t len, cap; int oom; };

static void buf_reserve(struct buf *b, size_t extra) {
    if (b->oom) return;
    if (b->len + extra > MAX_FRAME) { b->oom = 1; return; }
    if (b->len + extra <= b->cap) return;
    size_t cap = b->cap ? b->cap : 256;
    while (cap < b->len + extra) cap *= 2;
    b->data = xrealloc(b->data, cap);
    b->cap = cap;
}
static void buf_bytes(struct buf *b, const void *p, size_t n) {
    buf_reserve(b, n);
    if (b->oom) return;
    memcpy(b->data + b->len, p, n);
    b->len += n;
}
static void buf_u8(struct buf *b, uint8_t v) { buf_bytes(b, &v, 1); }
static void buf_u32(struct buf *b, uint32_t v) {
    uint8_t t[4] = {(uint8_t)(v >> 24), (uint8_t)(v >> 16), (uint8_t)(v >> 8), (uint8_t)v};
    buf_bytes(b, t, 4);
}
static void buf_u64(struct buf *b, uint64_t v) {
    buf_u32(b, (uint32_t)(v >> 32));
    buf_u32(b, (uint32_t)v);
}
static void buf_i64(struct buf *b, int64_t v) { buf_u64(b, (uint64_t)v); }
static void buf_str(struct buf *b, const char *s) {
    size_t n = strlen(s);
    if (n > 65535) { b->oom = 1; return; }
    uint8_t t[2] = {(uint8_t)(n >> 8), (uint8_t)n};
    buf_bytes(b, t, 2);
    buf_bytes(b, s, n);
}

// --- Response cursor (bounds-checked big-endian readers) ---

struct cursor { const uint8_t *data; size_t len, pos; int bad; };

static uint32_t cur_u32(struct cursor *c) {
    if (c->bad || c->len - c->pos < 4) { c->bad = 1; return 0; }
    const uint8_t *p = c->data + c->pos;
    c->pos += 4;
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static uint64_t cur_u64(struct cursor *c) {
    uint64_t hi = cur_u32(c);
    return (hi << 32) | cur_u32(c);
}
static uint8_t cur_u8(struct cursor *c) {
    if (c->bad || c->pos >= c->len) { c->bad = 1; return 0; }
    return c->data[c->pos++];
}
// Returns a malloc'd NUL-terminated string, or NULL with c->bad set. Embedded
// NUL bytes are rejected: paths and names never contain them.
static char *cur_str(struct cursor *c) {
    if (c->bad || c->len - c->pos < 2) { c->bad = 1; return NULL; }
    size_t n = ((size_t)c->data[c->pos] << 8) | c->data[c->pos + 1];
    c->pos += 2;
    if (c->len - c->pos < n || memchr(c->data + c->pos, 0, n) != NULL) {
        c->bad = 1;
        return NULL;
    }
    char *s = xmalloc(n + 1);
    memcpy(s, c->data + c->pos, n);
    s[n] = 0;
    c->pos += n;
    return s;
}

// --- Config file: decimal port line, UUID token line ---

struct config { int port; char token[37]; };

// Returns 0 on success, -1 on failure with errno set (ENOENT if missing).
static int read_config(struct config *cfg) {
    FILE *f = fopen(CONFIG_PATH, "r");
    if (f == NULL) return -1;
    char port_line[16], token[66];
    int valid = fgets(port_line, sizeof(port_line), f) != NULL &&
                fgets(token, sizeof(token), f) != NULL && fgetc(f) == EOF;
    fclose(f);
    if (!valid) { errno = EINVAL; return -1; }
    char *end;
    errno = 0;
    unsigned long port = strtoul(port_line, &end, 10);
    size_t token_length = strlen(token);
    if (token_length == 37 && token[36] == '\n') token[--token_length] = 0;
    if (errno != 0 || end == port_line || strcmp(end, "\n") != 0 ||
        port == 0 || port > 65535 || token_length != 36) {
        errno = EINVAL;
        return -1;
    }
    for (size_t i = 0; i < 36; i++) {
        char c = token[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
              (c >= 'A' && c <= 'F') || c == '-')) {
            errno = EINVAL;
            return -1;
        }
    }
    cfg->port = (int)port;
    memcpy(cfg->token, token, 37);
    return 0;
}

// --- Bridge connection ---

static struct { int fd; int fatal_exits; } bridge = {-1, 0};

// Transport or protocol failure. In daemon service this exits nonzero so the
// supervisor restarts us and the mount aborts; during connect retries and in
// setup mode it returns -1 so the caller can retry or report.
static int bridge_fatal(const char *what) {
    fprintf(stderr, "%s: storage bridge %s\n", prog, what);
    if (bridge.fatal_exits) exit(1);
    return -1;
}

static int write_all(int fd, const void *p, size_t n) {
    const uint8_t *b = p;
    while (n > 0) {
        ssize_t w = write(fd, b, n);
        if (w > 0) { b += w; n -= (size_t)w; }
        else if (w < 0 && errno == EINTR) continue;
        else return -1;
    }
    return 0;
}
static int read_exact(int fd, void *p, size_t n) {
    uint8_t *b = p;
    while (n > 0) {
        ssize_t r = read(fd, b, n);
        if (r > 0) { b += r; n -= (size_t)r; }
        else if (r < 0 && errno == EINTR) continue;
        else return -1; // EOF or error: the stream is unusable either way
    }
    return 0;
}

// Sends one request frame and reads the response frame. Returns 0 with *cur
// positioned after the errno field and *resp_out owning the frame buffer,
// a positive bridge errno, or -1 on transport/protocol failure.
static int bridge_call(struct buf *req, struct cursor *cur, uint8_t **resp_out) {
    *resp_out = NULL;
    if (req->oom || req->len == 0 || req->len > MAX_FRAME)
        return bridge_fatal("request too large");
    uint8_t hdr[4] = {(uint8_t)(req->len >> 24), (uint8_t)(req->len >> 16),
                      (uint8_t)(req->len >> 8), (uint8_t)req->len};
    if (write_all(bridge.fd, hdr, 4) != 0 ||
        write_all(bridge.fd, req->data, req->len) != 0)
        return bridge_fatal("connection lost");
    if (read_exact(bridge.fd, hdr, 4) != 0)
        return bridge_fatal("connection lost");
    uint32_t len = ((uint32_t)hdr[0] << 24) | ((uint32_t)hdr[1] << 16) |
                   ((uint32_t)hdr[2] << 8) | (uint32_t)hdr[3];
    if (len < 4 || len > MAX_FRAME)
        return bridge_fatal("sent an invalid frame");
    uint8_t *resp = xmalloc(len);
    if (read_exact(bridge.fd, resp, len) != 0) {
        free(resp);
        return bridge_fatal("connection lost");
    }
    cur->data = resp;
    cur->len = len;
    cur->pos = 0;
    cur->bad = 0;
    int32_t e = (int32_t)cur_u32(cur);
    if (e < 0 || e > 4095) {
        free(resp);
        return bridge_fatal("sent an invalid errno");
    }
    *resp_out = resp;
    return (int)e;
}

static void bridge_close(void) {
    if (bridge.fd >= 0) close(bridge.fd);
    bridge.fd = -1;
}

static void set_socket_timeout(int fd, int ms) {
    struct timeval tv = {ms / 1000, (ms % 1000) * 1000};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

// One connect + AUTH attempt. Returns 0 on success, 1 if AUTH was rejected
// (retrying with the same config will not help), -1 on transport failure.
static int bridge_connect_once(const struct config *cfg, int timeout_ms) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    set_socket_timeout(fd, timeout_ms);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)cfg->port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    // Non-blocking connect with a poll deadline, like open-url.c: a plain
    // blocking connect is not bounded by SO_SNDTIMEO.
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
        close(fd);
        return -1;
    }
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        if (errno != EINPROGRESS) { close(fd); return -1; }
        struct pollfd pfd = {fd, POLLOUT, 0};
        int r;
        do { r = poll(&pfd, 1, timeout_ms); } while (r < 0 && errno == EINTR);
        int error = 0;
        socklen_t error_len = sizeof(error);
        if (r <= 0 || getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &error_len) != 0 ||
            error != 0) {
            close(fd);
            return -1;
        }
    }
    if (fcntl(fd, F_SETFL, flags) != 0) { close(fd); return -1; }
    bridge.fd = fd;
    struct buf req = {0};
    buf_u8(&req, OP_AUTH);
    buf_str(&req, cfg->token);
    struct cursor cur;
    uint8_t *resp;
    int e = bridge_call(&req, &cur, &resp);
    free(req.data);
    free(resp);
    if (e == 0) return 0;
    bridge_close();
    return e > 0 ? 1 : -1;
}

// Connects with retries until the deadline (the bridge may start slightly
// after us). Returns 0 on success, 1 on AUTH rejection, -1 on timeout.
static int bridge_connect_retry(const struct config *cfg, int64_t deadline_ms) {
    for (;;) {
        int r = bridge_connect_once(cfg, 2000);
        if (r >= 0) return r;
        if (now_ms() >= deadline_ms) return -1;
        sleep_ms(250);
    }
}

// --- Bridge operation wrappers ---
// Each returns 0 on success, a positive errno from the bridge, or -1 on
// transport/protocol failure (which exits first in daemon service).

struct bridge_attr {
    uint32_t mode;
    uint64_t size, mtime_ms, atime_ms, ctime_ms, ino;
};

static void parse_attr(struct cursor *cur, struct bridge_attr *a) {
    a->mode = cur_u32(cur);
    a->size = cur_u64(cur);
    a->mtime_ms = cur_u64(cur);
    a->atime_ms = cur_u64(cur);
    a->ctime_ms = cur_u64(cur);
    a->ino = cur_u64(cur);
}

// Runs a prepared request; on success the caller parses *cur and frees *resp.
static int bridge_run(struct buf *req, struct cursor *cur, uint8_t **resp) {
    int e = bridge_call(req, cur, resp);
    free(req->data);
    req->data = NULL;
    if (e != 0) { free(*resp); *resp = NULL; }
    return e;
}
// After parsing: frees the frame and converts a short/garbled response into
// a protocol failure (frame alignment can no longer be trusted).
static int bridge_finish(struct cursor *cur, uint8_t *resp) {
    int bad = cur->bad;
    free(resp);
    return bad ? bridge_fatal("sent a malformed response") : 0;
}

static int br_stat(const char *path, struct bridge_attr *a) {
    struct buf req = {0};
    buf_u8(&req, OP_STAT);
    buf_str(&req, path);
    struct cursor cur; uint8_t *resp;
    int e = bridge_run(&req, &cur, &resp);
    if (e != 0) return e;
    parse_attr(&cur, a);
    return bridge_finish(&cur, resp);
}

struct list_entry {
    char *name;
    uint32_t mode;
    uint64_t ino, size, mtime_ms;
};
struct listing { struct list_entry *entries; uint32_t count; };

static void listing_free(struct listing *l) {
    for (uint32_t i = 0; i < l->count; i++) free(l->entries[i].name);
    free(l->entries);
    l->entries = NULL;
    l->count = 0;
}

static int valid_name(const char *name, size_t len) {
    if (len == 0 || len > 255) return 0;
    if (memchr(name, '/', len) != NULL) return 0;
    if (len == 1 && name[0] == '.') return 0;
    if (len == 2 && name[0] == '.' && name[1] == '.') return 0;
    return 1;
}

static int br_list(const char *path, struct listing *out) {
    struct buf req = {0};
    buf_u8(&req, OP_LIST);
    buf_str(&req, path);
    struct cursor cur; uint8_t *resp;
    int e = bridge_run(&req, &cur, &resp);
    if (e != 0) return e;
    uint32_t count = cur_u32(&cur);
    // Each entry needs at least 2+4+8+8+8 bytes; reject impossible counts
    // before allocating based on them.
    if (!cur.bad && count > (cur.len - cur.pos) / 30 + 1) cur.bad = 1;
    struct listing l = {NULL, 0};
    if (!cur.bad) l.entries = xcalloc(count, sizeof(*l.entries));
    for (uint32_t i = 0; i < count && !cur.bad; i++) {
        char *name = cur_str(&cur);
        uint32_t mode = cur_u32(&cur);
        uint64_t ino = cur_u64(&cur);
        uint64_t size = cur_u64(&cur);
        uint64_t mtime = cur_u64(&cur);
        if (cur.bad) { free(name); break; }
        // Skip names the kernel would never accept from readdir.
        if (!valid_name(name, strlen(name))) { free(name); continue; }
        l.entries[l.count].name = name;
        l.entries[l.count].mode = mode;
        l.entries[l.count].ino = ino;
        l.entries[l.count].size = size;
        l.entries[l.count].mtime_ms = mtime;
        l.count++;
    }
    if (cur.bad) listing_free(&l);
    e = bridge_finish(&cur, resp);
    if (e == 0) *out = l;
    return e;
}

static int br_open(const char *path, uint32_t flags, uint32_t mode,
                   uint32_t *handle, struct bridge_attr *a) {
    struct buf req = {0};
    buf_u8(&req, OP_OPEN);
    buf_str(&req, path);
    buf_u32(&req, flags);
    buf_u32(&req, mode);
    struct cursor cur; uint8_t *resp;
    int e = bridge_run(&req, &cur, &resp);
    if (e != 0) return e;
    *handle = cur_u32(&cur);
    parse_attr(&cur, a);
    return bridge_finish(&cur, resp);
}

// On success *data_out is a malloc'd copy of *count_out bytes.
static int br_read(uint32_t handle, uint64_t offset, uint32_t length,
                   uint8_t **data_out, uint32_t *count_out) {
    struct buf req = {0};
    buf_u8(&req, OP_READ);
    buf_u32(&req, handle);
    buf_u64(&req, offset);
    buf_u32(&req, length);
    struct cursor cur; uint8_t *resp;
    int e = bridge_run(&req, &cur, &resp);
    if (e != 0) return e;
    uint32_t count = cur_u32(&cur);
    if (!cur.bad && (count > length || cur.len - cur.pos < count)) cur.bad = 1;
    uint8_t *data = NULL;
    if (!cur.bad) {
        data = xmalloc(count);
        memcpy(data, cur.data + cur.pos, count);
    }
    e = bridge_finish(&cur, resp);
    if (e != 0) { free(data); return e; }
    *data_out = data;
    *count_out = count;
    return 0;
}

static int br_write(uint32_t handle, uint64_t offset, const uint8_t *data,
                    uint32_t count, uint32_t *written) {
    struct buf req = {0};
    buf_u8(&req, OP_WRITE);
    buf_u32(&req, handle);
    buf_u64(&req, offset);
    buf_u32(&req, count);
    buf_bytes(&req, data, count);
    struct cursor cur; uint8_t *resp;
    int e = bridge_run(&req, &cur, &resp);
    if (e != 0) return e;
    *written = cur_u32(&cur);
    if (!cur.bad && *written > count) cur.bad = 1;
    return bridge_finish(&cur, resp);
}

static int br_handle_op(uint8_t op, uint32_t handle) { // RELEASE, FLUSH
    struct buf req = {0};
    buf_u8(&req, op);
    buf_u32(&req, handle);
    struct cursor cur; uint8_t *resp;
    int e = bridge_run(&req, &cur, &resp);
    if (e != 0) return e;
    return bridge_finish(&cur, resp);
}

static int br_path_op(uint8_t op, const char *path) { // UNLINK, RMDIR
    struct buf req = {0};
    buf_u8(&req, op);
    buf_str(&req, path);
    struct cursor cur; uint8_t *resp;
    int e = bridge_run(&req, &cur, &resp);
    if (e != 0) return e;
    return bridge_finish(&cur, resp);
}

static int br_path_mode_op(uint8_t op, const char *path, uint32_t mode) {
    // MKDIR, CHMOD, ACCESS (mode carries the access mask there)
    struct buf req = {0};
    buf_u8(&req, op);
    buf_str(&req, path);
    buf_u32(&req, mode);
    struct cursor cur; uint8_t *resp;
    int e = bridge_run(&req, &cur, &resp);
    if (e != 0) return e;
    return bridge_finish(&cur, resp);
}

static int br_rename(const char *old_path, const char *new_path, uint32_t flags) {
    struct buf req = {0};
    buf_u8(&req, OP_RENAME);
    buf_str(&req, old_path);
    buf_str(&req, new_path);
    buf_u32(&req, flags);
    struct cursor cur; uint8_t *resp;
    int e = bridge_run(&req, &cur, &resp);
    if (e != 0) return e;
    return bridge_finish(&cur, resp);
}

static int br_truncate(int by_handle, uint32_t handle, const char *path, uint64_t size) {
    struct buf req = {0};
    buf_u8(&req, OP_TRUNCATE);
    buf_u8(&req, by_handle ? 1 : 0);
    buf_u32(&req, by_handle ? handle : 0);
    buf_str(&req, by_handle ? "" : path);
    buf_u64(&req, size);
    struct cursor cur; uint8_t *resp;
    int e = bridge_run(&req, &cur, &resp);
    if (e != 0) return e;
    return bridge_finish(&cur, resp);
}

static int br_utimens(const char *path, int64_t atime_ms, int64_t mtime_ms) {
    struct buf req = {0};
    buf_u8(&req, OP_UTIMENS);
    buf_str(&req, path);
    buf_i64(&req, atime_ms);
    buf_i64(&req, mtime_ms);
    struct cursor cur; uint8_t *resp;
    int e = bridge_run(&req, &cur, &resp);
    if (e != 0) return e;
    return bridge_finish(&cur, resp);
}

static int br_fsync(uint32_t handle, uint32_t datasync) {
    struct buf req = {0};
    buf_u8(&req, OP_FSYNC);
    buf_u32(&req, handle);
    buf_u32(&req, datasync);
    struct cursor cur; uint8_t *resp;
    int e = bridge_run(&req, &cur, &resp);
    if (e != 0) return e;
    return bridge_finish(&cur, resp);
}

struct bridge_statfs {
    uint64_t blocks, bfree, bavail, files, ffree;
    uint32_t bsize, namelen;
};

static int br_statfs(struct bridge_statfs *s) {
    struct buf req = {0};
    buf_u8(&req, OP_STATFS);
    struct cursor cur; uint8_t *resp;
    int e = bridge_run(&req, &cur, &resp);
    if (e != 0) return e;
    s->blocks = cur_u64(&cur);
    s->bfree = cur_u64(&cur);
    s->bavail = cur_u64(&cur);
    s->files = cur_u64(&cur);
    s->ffree = cur_u64(&cur);
    s->bsize = cur_u32(&cur);
    s->namelen = cur_u32(&cur);
    return bridge_finish(&cur, resp);
}

static int br_readlink(const char *path, char **target_out) {
    struct buf req = {0};
    buf_u8(&req, OP_READLINK);
    buf_str(&req, path);
    struct cursor cur; uint8_t *resp;
    int e = bridge_run(&req, &cur, &resp);
    if (e != 0) return e;
    char *target = cur_str(&cur);
    e = bridge_finish(&cur, resp);
    if (e != 0) { free(target); return e; }
    *target_out = target;
    return 0;
}

static int br_symlink(const char *target, const char *path) {
    struct buf req = {0};
    buf_u8(&req, OP_SYMLINK);
    buf_str(&req, target);
    buf_str(&req, path);
    struct cursor cur; uint8_t *resp;
    int e = bridge_run(&req, &cur, &resp);
    if (e != 0) return e;
    return bridge_finish(&cur, resp);
}

// SETUP (open_intent 1) and STATUS share the u8 status response.
static int br_setup_status(uint8_t op, int open_intent, int *status_out) {
    struct buf req = {0};
    buf_u8(&req, op);
    if (op == OP_SETUP) buf_u8(&req, open_intent ? 1 : 0);
    struct cursor cur; uint8_t *resp;
    int e = bridge_run(&req, &cur, &resp);
    if (e != 0) return e;
    int status = cur_u8(&cur);
    if (!cur.bad && status > ST_RESTART) cur.bad = 1;
    e = bridge_finish(&cur, resp);
    if (e == 0) *status_out = status;
    return e;
}

// DIAG returns the bridge's plain-text diagnostic report (malloc'd).
static int br_diag(char **report_out) {
    struct buf req = {0};
    buf_u8(&req, OP_DIAG);
    struct cursor cur; uint8_t *resp;
    int e = bridge_run(&req, &cur, &resp);
    if (e != 0) return e;
    char *report = cur_str(&cur);
    e = bridge_finish(&cur, resp);
    if (e == 0) *report_out = report;
    else free(report);
    return e;
}

// --- FUSE protocol structures (Linux 6.12, protocol 7.41) ---
// Defined locally instead of including <linux/fuse.h> so the layout is exact
// regardless of the libc header version used for the static build.

struct fuse_in_header {
    uint32_t len, opcode;
    uint64_t unique, nodeid;
    uint32_t uid, gid, pid;
    uint16_t total_extlen, padding;
};
struct fuse_out_header { uint32_t len; int32_t error; uint64_t unique; };
struct fuse_attr {
    uint64_t ino, size, blocks, atime, mtime, ctime;
    uint32_t atimensec, mtimensec, ctimensec, mode, nlink, uid, gid, rdev,
        blksize, flags;
};
struct fuse_entry_out {
    uint64_t nodeid, generation, entry_valid, attr_valid;
    uint32_t entry_valid_nsec, attr_valid_nsec;
    struct fuse_attr attr;
};
struct fuse_attr_out {
    uint64_t attr_valid;
    uint32_t attr_valid_nsec, dummy;
    struct fuse_attr attr;
};
struct fuse_init_in { uint32_t major, minor, max_readahead, flags; };
struct fuse_init_out {
    uint32_t major, minor, max_readahead, flags;
    uint16_t max_background, congestion_threshold;
    uint32_t max_write, time_gran;
    uint16_t max_pages, map_alignment;
    uint32_t flags2;
    uint32_t unused[7];
};
struct fuse_getattr_in { uint32_t getattr_flags, dummy; uint64_t fh; };
struct fuse_setattr_in {
    uint32_t valid, padding;
    uint64_t fh, size, lock_owner, atime, mtime, ctime;
    uint32_t atimensec, mtimensec, ctimensec, mode, unused4, uid, gid, unused5;
};
struct fuse_open_in { uint32_t flags, open_flags; };
struct fuse_create_in { uint32_t flags, mode, umask, open_flags; };
struct fuse_mkdir_in { uint32_t mode, umask; };
struct fuse_mknod_in { uint32_t mode, rdev, umask, padding; };
struct fuse_rename_in { uint64_t newdir; };
struct fuse_rename2_in { uint64_t newdir; uint32_t flags, padding; };
struct fuse_read_in {
    uint64_t fh, offset;
    uint32_t size, read_flags;
    uint64_t lock_owner;
    uint32_t flags, padding;
};
struct fuse_write_in {
    uint64_t fh, offset;
    uint32_t size, write_flags;
    uint64_t lock_owner;
    uint32_t flags, padding;
};
struct fuse_release_in { uint64_t fh; uint32_t flags, release_flags; uint64_t lock_owner; };
struct fuse_flush_in { uint64_t fh; uint32_t unused, padding; uint64_t lock_owner; };
struct fuse_fsync_in { uint64_t fh; uint32_t fsync_flags, padding; };
struct fuse_access_in { uint32_t mask, padding; };
struct fuse_open_out { uint64_t fh; uint32_t open_flags, padding; };
struct fuse_write_out { uint32_t size, padding; };
struct fuse_kstatfs {
    uint64_t blocks, bfree, bavail, files, ffree;
    uint32_t bsize, namelen, frsize, padding, spare[6];
};
struct fuse_fallocate_in {
    uint64_t fh, offset, length;
    uint32_t mode, padding;
};
struct fuse_forget_one { uint64_t nodeid, nlookup; };
struct fuse_dirent { uint64_t ino, off; uint32_t namelen, type; char name[]; };

_Static_assert(sizeof(struct fuse_in_header) == 40, "fuse_in_header size");
_Static_assert(sizeof(struct fuse_out_header) == 16, "fuse_out_header size");
_Static_assert(sizeof(struct fuse_attr) == 88, "fuse_attr size");
_Static_assert(sizeof(struct fuse_entry_out) == 128, "fuse_entry_out size");
_Static_assert(sizeof(struct fuse_attr_out) == 104, "fuse_attr_out size");
_Static_assert(sizeof(struct fuse_init_out) == 64, "fuse_init_out size");
_Static_assert(sizeof(struct fuse_setattr_in) == 88, "fuse_setattr_in size");
_Static_assert(sizeof(struct fuse_read_in) == 40, "fuse_read_in size");
_Static_assert(sizeof(struct fuse_write_in) == 40, "fuse_write_in size");
_Static_assert(sizeof(struct fuse_kstatfs) == 80, "fuse_kstatfs size");
_Static_assert(sizeof(struct fuse_dirent) == 24, "fuse_dirent header size");

// FUSE opcodes.
enum {
    FUSE_LOOKUP = 1, FUSE_FORGET, FUSE_GETATTR, FUSE_SETATTR, FUSE_READLINK,
    FUSE_SYMLINK, FUSE_MKNOD = 8, FUSE_MKDIR, FUSE_UNLINK, FUSE_RMDIR,
    FUSE_RENAME, FUSE_LINK, FUSE_OPEN, FUSE_READ, FUSE_WRITE, FUSE_STATFS,
    FUSE_RELEASE, FUSE_FSYNC = 20, FUSE_SETXATTR, FUSE_GETXATTR,
    FUSE_LISTXATTR, FUSE_REMOVEXATTR, FUSE_FLUSH, FUSE_INIT, FUSE_OPENDIR,
    FUSE_READDIR, FUSE_RELEASEDIR, FUSE_FSYNCDIR, FUSE_GETLK, FUSE_SETLK,
    FUSE_SETLKW, FUSE_ACCESS, FUSE_CREATE, FUSE_INTERRUPT, FUSE_BMAP,
    FUSE_DESTROY, FUSE_IOCTL, FUSE_POLL, FUSE_NOTIFY_REPLY, FUSE_BATCH_FORGET,
    FUSE_FALLOCATE, FUSE_READDIRPLUS, FUSE_RENAME2, FUSE_LSEEK,
    FUSE_COPY_FILE_RANGE, FUSE_SETUPMAPPING, FUSE_REMOVEMAPPING, FUSE_SYNCFS,
    FUSE_TMPFILE, FUSE_STATX
};

// INIT feature flags (only the subset this daemon negotiates).
#define FUSE_ATOMIC_O_TRUNC (1u << 3)
#define FUSE_BIG_WRITES (1u << 5)
#define FUSE_DONT_MASK (1u << 6)
#define FUSE_AUTO_INVAL_DATA (1u << 12)
#define FUSE_PARALLEL_DIROPS (1u << 18)
#define FUSE_HANDLE_KILLPRIV (1u << 19)

// SETATTR valid bits.
#define FATTR_MODE (1u << 0)
#define FATTR_UID (1u << 1)
#define FATTR_GID (1u << 2)
#define FATTR_SIZE (1u << 3)
#define FATTR_ATIME (1u << 4)
#define FATTR_MTIME (1u << 5)
#define FATTR_FH (1u << 6)
#define FATTR_ATIME_NOW (1u << 7)
#define FATTR_MTIME_NOW (1u << 8)

// --- Node table: nodeid -> relative path, with a path hash for reuse ---
// The grid of paths is the identity here: one node per path, reused across
// lookups, freed when the kernel's lookup count drops to zero. Ids are
// recycled through a free list so the tables stay bounded by live nodes.

struct node { char *path; uint64_t nlookup, ino; };

static struct node **nodes; // indexed by nodeid; slot 0 unused, root is 1
static size_t nodes_cap, nodes_high; // high-water id
static uint64_t *node_free_ids;
static size_t node_free_count, node_free_cap;
static size_t node_count;

static uint64_t *path_hash; // nodeids; 0 = empty, UINT64_MAX = tombstone
static size_t path_hash_cap, path_hash_tombstones;

static uint64_t hash_path(const char *s) {
    uint64_t h = 1469598103934665603ull; // FNV-1a
    for (const uint8_t *p = (const uint8_t *)s; *p; p++) {
        h ^= *p;
        h *= 1099511628211ull;
    }
    return h;
}

static void path_hash_insert_raw(uint64_t id) {
    size_t mask = path_hash_cap - 1;
    size_t i = (size_t)hash_path(nodes[id]->path) & mask;
    while (path_hash[i] != 0 && path_hash[i] != UINT64_MAX)
        i = (i + 1) & mask;
    if (path_hash[i] == UINT64_MAX) path_hash_tombstones--;
    path_hash[i] = id;
}

static void path_hash_rebuild(size_t cap) {
    free(path_hash);
    path_hash_cap = cap;
    path_hash_tombstones = 0;
    path_hash = xcalloc(cap, sizeof(*path_hash));
    for (size_t id = 1; id <= nodes_high; id++)
        if (nodes[id] != NULL) path_hash_insert_raw(id);
}

static uint64_t node_by_path(const char *path) {
    if (path_hash_cap == 0) return 0;
    size_t mask = path_hash_cap - 1;
    size_t i = (size_t)hash_path(path) & mask;
    while (path_hash[i] != 0) {
        uint64_t id = path_hash[i];
        if (id != UINT64_MAX && nodes[id] != NULL &&
            strcmp(nodes[id]->path, path) == 0)
            return id;
        i = (i + 1) & mask;
    }
    return 0;
}

static void path_hash_remove(const char *path) {
    size_t mask = path_hash_cap - 1;
    size_t i = (size_t)hash_path(path) & mask;
    while (path_hash[i] != 0) {
        uint64_t id = path_hash[i];
        if (id != UINT64_MAX && nodes[id] != NULL &&
            strcmp(nodes[id]->path, path) == 0) {
            path_hash[i] = UINT64_MAX;
            path_hash_tombstones++;
            return;
        }
        i = (i + 1) & mask;
    }
}

static uint64_t node_alloc_id(void) {
    if (node_free_count > 0) return node_free_ids[--node_free_count];
    uint64_t id = ++nodes_high;
    if (id >= nodes_cap) {
        size_t cap = nodes_cap ? nodes_cap * 2 : 256;
        while (id >= cap) cap *= 2;
        nodes = xrealloc(nodes, cap * sizeof(*nodes));
        memset(nodes + nodes_cap, 0, (cap - nodes_cap) * sizeof(*nodes));
        nodes_cap = cap;
    }
    return id;
}

static uint64_t node_lookup_or_create(const char *path) {
    uint64_t id = node_by_path(path);
    if (id != 0) return id;
    if (path_hash_cap == 0 || (node_count + path_hash_tombstones + 1) * 10 >
                                   path_hash_cap * 7)
        path_hash_rebuild(path_hash_cap ? path_hash_cap * 2 : 1024);
    id = node_alloc_id();
    struct node *n = xmalloc(sizeof(*n));
    n->path = xstrdup(path);
    n->nlookup = 0;
    n->ino = 0;
    nodes[id] = n;
    node_count++;
    path_hash_insert_raw(id);
    return id;
}

static struct node *node_get(uint64_t id) {
    if (id == 0 || id > nodes_high) return NULL;
    return nodes[id];
}

static void node_forget(uint64_t id, uint64_t nlookup) {
    if (id == 1) return; // root is never freed
    struct node *n = node_get(id);
    if (n == NULL) return;
    n->nlookup = nlookup >= n->nlookup ? 0 : n->nlookup - nlookup;
    if (n->nlookup > 0) return;
    path_hash_remove(n->path);
    free(n->path);
    free(n);
    nodes[id] = NULL;
    node_count--;
    if (node_free_count == node_free_cap) {
        node_free_cap = node_free_cap ? node_free_cap * 2 : 256;
        node_free_ids = xrealloc(node_free_ids,
                                 node_free_cap * sizeof(*node_free_ids));
    }
    node_free_ids[node_free_count++] = id;
    // Keep probe chains short after heavy churn.
    if (path_hash_cap > 1024 && path_hash_tombstones > node_count)
        path_hash_rebuild(path_hash_cap);
}

static void nodes_init(void) {
    uint64_t root = node_lookup_or_create("");
    // node_alloc_id hands out 1 first, which is exactly the FUSE root id.
    if (root != 1) { fprintf(stderr, "%s: internal root id error\n", prog); exit(1); }
    nodes[1]->nlookup = 1;
    nodes[1]->ino = 1;
}

// Joins a parent relative path and a validated name. NULL if too long.
static char *path_join(const char *parent, const char *name) {
    size_t plen = strlen(parent), nlen = strlen(name);
    size_t total = plen + (plen ? 1 : 0) + nlen;
    if (total > MAX_PATH) return NULL;
    char *p = xmalloc(total + 1);
    memcpy(p, parent, plen);
    if (plen) p[plen++] = '/';
    memcpy(p + plen, name, nlen + 1);
    return p;
}

// If path is old or under old/, returns the path with that prefix replaced
// by new; otherwise NULL.
static char *replace_prefix(const char *path, const char *old, const char *new_) {
    size_t olen = strlen(old);
    if (strncmp(path, old, olen) != 0) return NULL;
    if (path[olen] != 0 && path[olen] != '/') return NULL;
    size_t nlen = strlen(new_), slen = strlen(path + olen);
    char *p = xmalloc(nlen + slen + 1);
    memcpy(p, new_, nlen);
    memcpy(p + nlen, path + olen, slen + 1);
    return p;
}

// --- Open handle table: fh -> bridge handle / local dir state ---

struct handle {
    int has_bridge; // 0 for OPENDIR and O_PATH opens (local only)
    uint32_t bridge_handle;
    int is_dir;
    uint64_t dir_ino; // for "." in READDIR
    char *path;
    struct listing cache;
    int cache_valid;
};

static struct handle **handles;
static size_t handles_cap, handles_high;
static uint64_t *handle_free_ids;
static size_t handle_free_count, handle_free_cap;

static uint64_t handle_alloc(struct handle *h) {
    uint64_t id;
    if (handle_free_count > 0) {
        id = handle_free_ids[--handle_free_count];
    } else {
        id = ++handles_high;
        if (id >= handles_cap) {
            size_t cap = handles_cap ? handles_cap * 2 : 256;
            while (id >= cap) cap *= 2;
            handles = xrealloc(handles, cap * sizeof(*handles));
            memset(handles + handles_cap, 0,
                   (cap - handles_cap) * sizeof(*handles));
            handles_cap = cap;
        }
    }
    handles[id] = h;
    return id;
}

static struct handle *handle_get(uint64_t fh) {
    if (fh == 0 || fh > handles_high) return NULL;
    return handles[fh];
}

static void handle_free(uint64_t fh) {
    struct handle *h = handle_get(fh);
    if (h == NULL) return;
    listing_free(&h->cache);
    free(h->path);
    free(h);
    handles[fh] = NULL;
    if (handle_free_count == handle_free_cap) {
        handle_free_cap = handle_free_cap ? handle_free_cap * 2 : 256;
        handle_free_ids = xrealloc(handle_free_ids,
                                   handle_free_cap * sizeof(*handle_free_ids));
    }
    handle_free_ids[handle_free_count++] = fh;
}

// After a successful rename, rewrite the stored path prefix of every affected
// node and open handle so later operations follow the file. EXCHANGE swaps
// both directions; each path is rewritten from its own original value, and
// the path hash is rebuilt once at the end.
static void rewrite_paths(const char *old_path, const char *new_path, int exchange) {
    for (size_t id = 1; id <= nodes_high; id++) {
        struct node *n = nodes[id];
        if (n == NULL || id == 1) continue;
        char *p = replace_prefix(n->path, old_path, new_path);
        if (p == NULL && exchange)
            p = replace_prefix(n->path, new_path, old_path);
        if (p != NULL) { free(n->path); n->path = p; }
    }
    if (path_hash_cap > 0) path_hash_rebuild(path_hash_cap);
    for (size_t fh = 1; fh <= handles_high; fh++) {
        struct handle *h = handles[fh];
        if (h == NULL) continue;
        char *p = replace_prefix(h->path, old_path, new_path);
        if (p == NULL && exchange)
            p = replace_prefix(h->path, new_path, old_path);
        if (p != NULL) { free(h->path); h->path = p; }
    }
}

// --- Replies to the kernel ---

static int fuse_fd = -1;

static void reply_raw(uint64_t unique, int error, const void *payload, size_t len) {
    struct fuse_out_header hdr;
    hdr.len = (uint32_t)(sizeof(hdr) + len);
    hdr.error = error;
    hdr.unique = unique;
    // One writev per reply: the kernel parses each write to /dev/fuse as a
    // complete reply, so header and payload must go together. Partial
    // writes are retried with the iovecs advanced.
    struct iovec iov[2] = {{&hdr, sizeof(hdr)}, {(void *)payload, len}};
    int count = len > 0 ? 2 : 1;
    while (count > 0) {
        ssize_t w = writev(fuse_fd, iov, count);
        if (w > 0) {
            while (w > 0 && count > 0) {
                if ((size_t)w >= iov[0].iov_len) {
                    w -= (ssize_t)iov[0].iov_len;
                    iov[0] = iov[1];
                    count--;
                } else {
                    iov[0].iov_base = (uint8_t *)iov[0].iov_base + w;
                    iov[0].iov_len -= (size_t)w;
                    w = 0;
                }
            }
        } else if (w < 0 && errno == EINTR) {
            continue;
        } else {
            if (errno == ENODEV) exit(0); // unmounted under us
            fprintf(stderr, "%s: cannot reply to kernel: %s\n", prog,
                    strerror(errno));
            return;
        }
    }
}
static void reply_err(uint64_t unique, int e) { reply_raw(unique, -e, NULL, 0); }
static void reply_ok(uint64_t unique) { reply_raw(unique, 0, NULL, 0); }

static void fill_attr(struct fuse_attr *out, const struct bridge_attr *a,
                      const char *path) {
    memset(out, 0, sizeof(*out));
    uint32_t mode = a->mode;
    if ((mode & S_IFMT) == 0) mode |= S_IFREG; // bridge should always send a type
    out->ino = path[0] == 0 ? 1 : a->ino;
    out->size = a->size;
    out->blocks = (a->size + 511) / 512;
    out->atime = a->atime_ms / 1000;
    out->atimensec = (uint32_t)(a->atime_ms % 1000) * 1000000u;
    out->mtime = a->mtime_ms / 1000;
    out->mtimensec = (uint32_t)(a->mtime_ms % 1000) * 1000000u;
    out->ctime = a->ctime_ms / 1000;
    out->ctimensec = (uint32_t)(a->ctime_ms % 1000) * 1000000u;
    out->mode = mode;
    out->nlink = S_ISDIR(mode) ? 2 : 1;
    out->uid = 0;
    out->gid = 0;
    out->blksize = 4096;
}

// Entry reply with 1s validity: external changes (other apps writing to
// shared storage) show up quickly without a stat per operation.
static void reply_entry(uint64_t unique, uint64_t nodeid, const char *path,
                        const struct bridge_attr *a) {
    struct fuse_entry_out e;
    memset(&e, 0, sizeof(e));
    e.nodeid = nodeid;
    e.entry_valid = 1;
    e.attr_valid = 1;
    fill_attr(&e.attr, a, path);
    reply_raw(unique, 0, &e, sizeof(e));
}

static void reply_attr(uint64_t unique, const char *path,
                       const struct bridge_attr *a) {
    struct fuse_attr_out o;
    memset(&o, 0, sizeof(o));
    o.attr_valid = 1;
    fill_attr(&o.attr, a, path);
    reply_raw(unique, 0, &o, sizeof(o));
}

// --- Request payload helpers ---

// Copies a fixed-size struct from the payload; 0 if the payload is short.
static int payload_struct(const uint8_t *payload, size_t len, void *out, size_t size) {
    if (len < size) return 0;
    memcpy(out, payload, size);
    return 1;
}

// Extracts the NUL-terminated name at offset. Returns its length, or 0 if
// missing/unterminated. The name points into the request buffer.
static size_t payload_name(const uint8_t *payload, size_t len, size_t offset,
                           const char **name_out) {
    if (offset >= len) return 0;
    const uint8_t *start = payload + offset;
    const uint8_t *nul = memchr(start, 0, len - offset);
    if (nul == NULL) return 0;
    *name_out = (const char *)start;
    return (size_t)(nul - start);
}

// Resolves nodeid + name to a child path (malloc'd), replying on error.
static char *child_path(uint64_t unique, uint64_t parent_id,
                        const uint8_t *payload, size_t len, size_t name_offset) {
    struct node *parent = node_get(parent_id);
    if (parent == NULL) { reply_err(unique, ESTALE); return NULL; }
    const char *name = NULL;
    size_t nlen = payload_name(payload, len, name_offset, &name);
    if (!valid_name(name, nlen)) { reply_err(unique, EINVAL); return NULL; }
    char *path = path_join(parent->path, name);
    if (path == NULL) reply_err(unique, ENAMETOOLONG);
    return path;
}

// Stats path and replies with a fresh entry (node created/reused, lookup
// count incremented), or replies with the stat error.
static void stat_and_reply_entry(uint64_t unique, const char *path) {
    struct bridge_attr a;
    int e = br_stat(path, &a);
    if (e != 0) { reply_err(unique, e > 0 ? e : EIO); return; }
    uint64_t id = node_lookup_or_create(path);
    nodes[id]->nlookup++;
    nodes[id]->ino = a.ino;
    reply_entry(unique, id, path, &a);
}

// DONT_MASK is negotiated, so the kernel does not apply the umask: do it here
// for create/mkdir/mknod modes.
static uint32_t apply_umask(uint32_t mode, uint32_t umask) {
    return (mode & S_IFMT) | (mode & 07777u & ~umask);
}

// --- FUSE operation handlers ---
// Bridge errors (positive errno) are replied as-is; -1 means the bridge
// connection died, which exits the daemon before returning here.

static void h_init(const struct fuse_in_header *in, const uint8_t *payload, size_t len) {
    struct fuse_init_in arg;
    if (!payload_struct(payload, len, &arg, sizeof(arg))) {
        reply_err(in->unique, EIO);
        return;
    }
    struct fuse_init_out out;
    memset(&out, 0, sizeof(out));
    out.major = 7;
    out.minor = 41;
    out.max_readahead = IO_SIZE;
    out.flags = arg.flags & (FUSE_BIG_WRITES | FUSE_ATOMIC_O_TRUNC |
                             FUSE_DONT_MASK | FUSE_AUTO_INVAL_DATA |
                             FUSE_PARALLEL_DIROPS | FUSE_HANDLE_KILLPRIV);
    out.max_background = 16;
    out.congestion_threshold = 12;
    out.max_write = IO_SIZE;
    out.time_gran = 1;
    out.max_pages = 32;
    reply_raw(in->unique, 0, &out, sizeof(out));
}

static void h_lookup(const struct fuse_in_header *in, const uint8_t *payload, size_t len) {
    char *path = child_path(in->unique, in->nodeid, payload, len, 0);
    if (path == NULL) return;
    stat_and_reply_entry(in->unique, path);
    free(path);
}

static void h_forget(const struct fuse_in_header *in, const uint8_t *payload, size_t len) {
    uint64_t nlookup;
    if (payload_struct(payload, len, &nlookup, sizeof(nlookup)))
        node_forget(in->nodeid, nlookup);
    // FORGET has no reply.
}

static void h_batch_forget(const struct fuse_in_header *in, const uint8_t *payload,
                           size_t len) {
    (void)in;
    uint32_t count;
    if (len < 8 || !payload_struct(payload, len, &count, sizeof(count))) return;
    size_t avail = (len - 8) / sizeof(struct fuse_forget_one);
    if (count > avail) count = (uint32_t)avail;
    for (uint32_t i = 0; i < count; i++) {
        struct fuse_forget_one one;
        memcpy(&one, payload + 8 + i * sizeof(one), sizeof(one));
        node_forget(one.nodeid, one.nlookup);
    }
    // BATCH_FORGET has no reply.
}

static void h_getattr(const struct fuse_in_header *in, const uint8_t *payload, size_t len) {
    const char *path = NULL;
    struct fuse_getattr_in arg;
    if (payload_struct(payload, len, &arg, sizeof(arg)) &&
        (arg.getattr_flags & 1u)) { // FUSE_GETATTR_FH
        struct handle *h = handle_get(arg.fh);
        if (h != NULL) path = h->path;
    }
    if (path == NULL) {
        struct node *n = node_get(in->nodeid);
        if (n == NULL) { reply_err(in->unique, ESTALE); return; }
        path = n->path;
    }
    struct bridge_attr a;
    int e = br_stat(path, &a);
    if (e != 0) { reply_err(in->unique, e > 0 ? e : EIO); return; }
    reply_attr(in->unique, path, &a);
}

static void h_setattr(const struct fuse_in_header *in, const uint8_t *payload, size_t len) {
    struct fuse_setattr_in arg;
    if (!payload_struct(payload, len, &arg, sizeof(arg))) {
        reply_err(in->unique, EIO);
        return;
    }
    struct node *n = node_get(in->nodeid);
    struct handle *h = (arg.valid & FATTR_FH) ? handle_get(arg.fh) : NULL;
    const char *path = h != NULL ? h->path : (n != NULL ? n->path : NULL);
    if (path == NULL) { reply_err(in->unique, ESTALE); return; }

    int e = 0;
    if (arg.valid & FATTR_SIZE) {
        if (h != NULL && h->has_bridge)
            e = br_truncate(1, h->bridge_handle, NULL, arg.size);
        else
            e = br_truncate(0, 0, path, arg.size);
    }
    if (e == 0 && (arg.valid & FATTR_MODE))
        e = br_path_mode_op(OP_CHMOD, path, arg.mode);
    if (e == 0 && (arg.valid & (FATTR_ATIME | FATTR_MTIME |
                                FATTR_ATIME_NOW | FATTR_MTIME_NOW))) {
        int64_t atime = -1, mtime = -1; // -1 keep, -2 now
        if (arg.valid & FATTR_ATIME_NOW) atime = -2;
        else if (arg.valid & FATTR_ATIME)
            atime = (int64_t)arg.atime * 1000 + arg.atimensec / 1000000;
        if (arg.valid & FATTR_MTIME_NOW) mtime = -2;
        else if (arg.valid & FATTR_MTIME)
            mtime = (int64_t)arg.mtime * 1000 + arg.mtimensec / 1000000;
        e = br_utimens(path, atime, mtime);
    }
    // UID/GID changes are accepted and ignored: shared storage has no owners,
    // and everything is reported as uid/gid 0. KILL_SUIDGID likewise.
    if (e != 0) { reply_err(in->unique, e > 0 ? e : EIO); return; }
    struct bridge_attr a;
    e = br_stat(path, &a);
    if (e != 0) { reply_err(in->unique, e > 0 ? e : EIO); return; }
    reply_attr(in->unique, path, &a);
}

static void h_readlink(const struct fuse_in_header *in) {
    struct node *n = node_get(in->nodeid);
    if (n == NULL) { reply_err(in->unique, ESTALE); return; }
    char *target = NULL;
    int e = br_readlink(n->path, &target);
    if (e != 0) { reply_err(in->unique, e > 0 ? e : EIO); return; }
    reply_raw(in->unique, 0, target, strlen(target)); // no NUL terminator
    free(target);
}

static void h_symlink(const struct fuse_in_header *in, const uint8_t *payload, size_t len) {
    // Payload is name\0 then target\0 (Linux's FUSE_SYMLINK order).
    char *path = child_path(in->unique, in->nodeid, payload, len, 0);
    if (path == NULL) return;
    const char *name = NULL;
    size_t nlen = payload_name(payload, len, 0, &name);
    const char *target = NULL;
    size_t tlen = payload_name(payload, len, nlen + 1, &target);
    if (tlen == 0 || tlen > MAX_PATH) { reply_err(in->unique, EINVAL); free(path); return; }
    if (path == NULL) return;
    int e = br_symlink(target, path);
    if (e != 0) { reply_err(in->unique, e > 0 ? e : EIO); free(path); return; }
    stat_and_reply_entry(in->unique, path);
    free(path);
}

static void h_mknod(const struct fuse_in_header *in, const uint8_t *payload, size_t len) {
    struct fuse_mknod_in arg;
    if (!payload_struct(payload, len, &arg, sizeof(arg))) {
        reply_err(in->unique, EIO);
        return;
    }
    uint32_t type = arg.mode & S_IFMT;
    if (type != 0 && type != S_IFREG) { reply_err(in->unique, EPERM); return; }
    char *path = child_path(in->unique, in->nodeid, payload, len, sizeof(arg));
    if (path == NULL) return;
    uint32_t mode = apply_umask(arg.mode | S_IFREG, arg.umask);
    uint32_t handle;
    struct bridge_attr a;
    int e = br_open(path, O_CREAT | O_EXCL | O_WRONLY, mode, &handle, &a);
    if (e != 0) { reply_err(in->unique, e > 0 ? e : EIO); free(path); return; }
    br_handle_op(OP_RELEASE, handle);
    uint64_t id = node_lookup_or_create(path);
    nodes[id]->nlookup++;
    nodes[id]->ino = a.ino;
    reply_entry(in->unique, id, path, &a);
    free(path);
}

static void h_mkdir(const struct fuse_in_header *in, const uint8_t *payload, size_t len) {
    struct fuse_mkdir_in arg;
    if (!payload_struct(payload, len, &arg, sizeof(arg))) {
        reply_err(in->unique, EIO);
        return;
    }
    char *path = child_path(in->unique, in->nodeid, payload, len, sizeof(arg));
    if (path == NULL) return;
    uint32_t mode = apply_umask(arg.mode | S_IFDIR, arg.umask);
    int e = br_path_mode_op(OP_MKDIR, path, mode);
    if (e != 0) { reply_err(in->unique, e > 0 ? e : EIO); free(path); return; }
    stat_and_reply_entry(in->unique, path);
    free(path);
}

static void h_unlink_rmdir(const struct fuse_in_header *in, const uint8_t *payload,
                           size_t len, uint8_t op) {
    char *path = child_path(in->unique, in->nodeid, payload, len, 0);
    if (path == NULL) return;
    int e = br_path_op(op, path);
    free(path);
    if (e != 0) reply_err(in->unique, e > 0 ? e : EIO);
    else reply_ok(in->unique);
    // The node stays until FORGET; a recreated file at the same path reuses it.
}

static void h_rename(const struct fuse_in_header *in, const uint8_t *payload,
                     size_t len, int rename2) {
    uint64_t newdir;
    uint32_t flags = 0;
    size_t name_offset;
    if (rename2) {
        struct fuse_rename2_in arg;
        if (!payload_struct(payload, len, &arg, sizeof(arg))) {
            reply_err(in->unique, EIO);
            return;
        }
        newdir = arg.newdir;
        flags = arg.flags;
        name_offset = sizeof(arg);
    } else {
        struct fuse_rename_in arg;
        if (!payload_struct(payload, len, &arg, sizeof(arg))) {
            reply_err(in->unique, EIO);
            return;
        }
        newdir = arg.newdir;
        name_offset = sizeof(arg);
    }
    if (flags & ~3u) { reply_err(in->unique, EINVAL); return; } // NOREPLACE|EXCHANGE only
    // Payload after the struct is oldname\0 then newname\0.
    const char *oldname = NULL;
    size_t olen = payload_name(payload, len, name_offset, &oldname);
    if (!valid_name(oldname, olen)) { reply_err(in->unique, EINVAL); return; }
    struct node *parent = node_get(in->nodeid);
    if (parent == NULL) { reply_err(in->unique, ESTALE); return; }
    char *old_path = path_join(parent->path, oldname);
    char *new_path = child_path(in->unique, newdir, payload, len,
                                name_offset + olen + 1);
    if (old_path == NULL) reply_err(in->unique, ENAMETOOLONG);
    if (old_path == NULL || new_path == NULL) { free(old_path); free(new_path); return; }
    int e = br_rename(old_path, new_path, flags);
    if (e != 0) {
        reply_err(in->unique, e > 0 ? e : EIO);
    } else {
        rewrite_paths(old_path, new_path, (flags & 2u) != 0);
        reply_ok(in->unique);
    }
    free(old_path);
    free(new_path);
}

// Shared OPEN/CREATE tail. With entry set, replies entry+open and counts a
// lookup (CREATE); otherwise replies open only (OPEN).
static void do_open(uint64_t unique, const char *path, uint32_t flags,
                    uint32_t mode, int with_entry) {
    struct handle *h = xcalloc(1, sizeof(*h));
    h->path = xstrdup(path);
    struct bridge_attr a;
    if (flags & O_PATH) {
        // O_PATH never does I/O; keep it local so it works on anything.
        int e = br_stat(path, &a);
        if (e != 0) {
            reply_err(unique, e > 0 ? e : EIO);
            free(h->path); free(h);
            return;
        }
    } else {
        int e = br_open(path, flags, mode, &h->bridge_handle, &a);
        if (e != 0) {
            reply_err(unique, e > 0 ? e : EIO);
            free(h->path); free(h);
            return;
        }
        h->has_bridge = 1;
    }
    h->is_dir = S_ISDIR(a.mode);
    h->dir_ino = path[0] == 0 ? 1 : a.ino;
    uint64_t fh = handle_alloc(h);
    struct fuse_open_out open_out;
    memset(&open_out, 0, sizeof(open_out));
    open_out.fh = fh;
    // open_flags 0: no KEEP_CACHE, so external changes are visible, and no
    // DIRECT_IO, so the kernel page cache still smooths small I/O.
    if (with_entry) {
        uint64_t id = node_lookup_or_create(path);
        nodes[id]->nlookup++;
        nodes[id]->ino = a.ino;
        struct {
            struct fuse_entry_out entry;
            struct fuse_open_out open;
        } reply;
        memset(&reply, 0, sizeof(reply));
        reply.entry.nodeid = id;
        reply.entry.entry_valid = 1;
        reply.entry.attr_valid = 1;
        fill_attr(&reply.entry.attr, &a, path);
        reply.open = open_out;
        reply_raw(unique, 0, &reply, sizeof(reply));
    } else {
        reply_raw(unique, 0, &open_out, sizeof(open_out));
    }
}

static void h_open(const struct fuse_in_header *in, const uint8_t *payload, size_t len) {
    struct fuse_open_in arg;
    struct node *n = node_get(in->nodeid);
    if (!payload_struct(payload, len, &arg, sizeof(arg))) {
        reply_err(in->unique, EIO);
        return;
    }
    if (n == NULL) { reply_err(in->unique, ESTALE); return; }
    do_open(in->unique, n->path, arg.flags, 0, 0);
}

static void h_create(const struct fuse_in_header *in, const uint8_t *payload, size_t len) {
    struct fuse_create_in arg;
    // Only flags/mode/umask (first 12 bytes) are read; the name is found by
    // scanning back from the terminating NUL, which works whether or not
    // the kernel's fuse_create_in carries the trailing open_flags word.
    if (len < 12) { reply_err(in->unique, EIO); return; }
    memset(&arg, 0, sizeof(arg));
    memcpy(&arg, payload, 12);
    size_t name_offset = len - 1;
    if (payload[name_offset] != 0) { reply_err(in->unique, EIO); return; }
    while (name_offset > 12 && payload[name_offset - 1] != 0) name_offset--;
    char *path = child_path(in->unique, in->nodeid, payload, len, name_offset);
    if (path == NULL) return;
    uint32_t mode = apply_umask(arg.mode | S_IFREG, arg.umask);
    do_open(in->unique, path, arg.flags | O_CREAT | O_EXCL, mode, 1);
    free(path);
}

static void h_read(const struct fuse_in_header *in, const uint8_t *payload, size_t len) {
    struct fuse_read_in arg;
    if (!payload_struct(payload, len, &arg, sizeof(arg))) {
        reply_err(in->unique, EIO);
        return;
    }
    struct handle *h = handle_get(arg.fh);
    if (h == NULL) { reply_err(in->unique, EBADF); return; }
    if (h->is_dir) { reply_err(in->unique, EISDIR); return; }
    if (!h->has_bridge) { reply_err(in->unique, EBADF); return; }
    uint32_t size = arg.size > IO_SIZE ? IO_SIZE : arg.size;
    uint8_t *data = NULL;
    uint32_t count = 0;
    int e = br_read(h->bridge_handle, arg.offset, size, &data, &count);
    if (e != 0) { reply_err(in->unique, e > 0 ? e : EIO); return; }
    reply_raw(in->unique, 0, data, count); // short count at EOF
    free(data);
}

static void h_write(const struct fuse_in_header *in, const uint8_t *payload, size_t len) {
    struct fuse_write_in arg;
    if (!payload_struct(payload, len, &arg, sizeof(arg))) {
        reply_err(in->unique, EIO);
        return;
    }
    struct handle *h = handle_get(arg.fh);
    if (h == NULL) { reply_err(in->unique, EBADF); return; }
    if (h->is_dir) { reply_err(in->unique, EISDIR); return; }
    if (!h->has_bridge) { reply_err(in->unique, EBADF); return; }
    size_t avail = len - sizeof(arg);
    if (arg.size > avail) { reply_err(in->unique, EIO); return; }
    uint32_t written = 0;
    int e = br_write(h->bridge_handle, arg.offset, payload + sizeof(arg),
                     arg.size, &written);
    if (e != 0) { reply_err(in->unique, e > 0 ? e : EIO); return; }
    struct fuse_write_out out;
    memset(&out, 0, sizeof(out));
    out.size = written; // partial writes are fine; the kernel retries the rest
    reply_raw(in->unique, 0, &out, sizeof(out));
}

static void h_statfs(const struct fuse_in_header *in) {
    struct bridge_statfs s;
    int e = br_statfs(&s);
    if (e != 0) { reply_err(in->unique, e > 0 ? e : EIO); return; }
    struct fuse_kstatfs out;
    memset(&out, 0, sizeof(out));
    out.blocks = s.blocks;
    out.bfree = s.bfree;
    out.bavail = s.bavail;
    out.files = s.files;
    out.ffree = s.ffree;
    out.bsize = s.bsize ? s.bsize : 4096;
    out.namelen = s.namelen ? s.namelen : 255;
    out.frsize = out.bsize;
    reply_raw(in->unique, 0, &out, sizeof(out));
}

static void h_release(const struct fuse_in_header *in, const uint8_t *payload,
                      size_t len, int is_dir) {
    uint64_t fh;
    if (!payload_struct(payload, len, &fh, sizeof(fh))) {
        reply_err(in->unique, EIO);
        return;
    }
    struct handle *h = handle_get(fh);
    int e = 0;
    if (h != NULL && h->has_bridge && !is_dir)
        e = br_handle_op(OP_RELEASE, h->bridge_handle);
    handle_free(fh); // freed regardless; the kernel will not reuse this fh
    if (e != 0) reply_err(in->unique, e > 0 ? e : EIO);
    else reply_ok(in->unique);
}

static void h_fsync(const struct fuse_in_header *in, const uint8_t *payload, size_t len) {
    struct fuse_fsync_in arg;
    if (!payload_struct(payload, len, &arg, sizeof(arg))) {
        reply_err(in->unique, EIO);
        return;
    }
    struct handle *h = handle_get(arg.fh);
    if (h == NULL) { reply_err(in->unique, EBADF); return; }
    if (!h->has_bridge) { reply_ok(in->unique); return; }
    int e = br_fsync(h->bridge_handle, arg.fsync_flags & 1u);
    if (e != 0) reply_err(in->unique, e > 0 ? e : EIO);
    else reply_ok(in->unique);
}

static void h_flush(const struct fuse_in_header *in, const uint8_t *payload, size_t len) {
    struct fuse_flush_in arg;
    if (!payload_struct(payload, len, &arg, sizeof(arg))) {
        reply_err(in->unique, EIO);
        return;
    }
    struct handle *h = handle_get(arg.fh);
    if (h == NULL) { reply_err(in->unique, EBADF); return; }
    if (!h->has_bridge) { reply_ok(in->unique); return; }
    int e = br_handle_op(OP_FLUSH, h->bridge_handle);
    if (e != 0) reply_err(in->unique, e > 0 ? e : EIO);
    else reply_ok(in->unique);
}

static void h_opendir(const struct fuse_in_header *in) {
    struct node *n = node_get(in->nodeid);
    if (n == NULL) { reply_err(in->unique, ESTALE); return; }
    struct bridge_attr a;
    int e = br_stat(n->path, &a);
    if (e != 0) { reply_err(in->unique, e > 0 ? e : EIO); return; }
    if (!S_ISDIR(a.mode)) { reply_err(in->unique, ENOTDIR); return; }
    struct handle *h = xcalloc(1, sizeof(*h));
    h->path = xstrdup(n->path);
    h->is_dir = 1;
    h->dir_ino = n->path[0] == 0 ? 1 : a.ino;
    struct fuse_open_out out;
    memset(&out, 0, sizeof(out));
    out.fh = handle_alloc(h);
    reply_raw(in->unique, 0, &out, sizeof(out));
}

// Packs dirents for indices [offset, ...) into buf. Index 0 is ".", 1 is
// "..", then listing entries. Each dirent's off cookie is the next index.
// Returns bytes packed.
static size_t pack_dirents(const struct listing *l, uint64_t dir_ino,
                           uint64_t parent_ino, uint64_t offset,
                           uint8_t *buf, size_t buf_size) {
    size_t used = 0;
    uint64_t total = (uint64_t)l->count + 2;
    for (uint64_t i = offset; i < total; i++) {
        const char *name = NULL;
        uint64_t ino;
        uint32_t type;
        if (i == 0) { name = "."; ino = dir_ino; type = DT_DIR; }
        else if (i == 1) { name = ".."; ino = parent_ino; type = DT_DIR; }
        else {
            const struct list_entry *e = &l->entries[i - 2];
            name = e->name;
            ino = e->ino;
            type = (e->mode & S_IFMT) >> 12; // DT_* values match this shift
            if (type == 0) type = DT_REG;
        }
        size_t namelen = strlen(name);
        size_t reclen = (sizeof(struct fuse_dirent) + namelen + 7) & ~(size_t)7;
        if (used + reclen > buf_size) break;
        struct fuse_dirent *d = (struct fuse_dirent *)(buf + used);
        memset(d, 0, reclen);
        d->ino = ino;
        d->off = i + 1;
        d->namelen = (uint32_t)namelen;
        d->type = type;
        memcpy(d->name, name, namelen);
        used += reclen;
    }
    return used;
}

static uint64_t parent_ino_of(const char *path) {
    const char *slash = strrchr(path, '/');
    if (slash == NULL) return 1; // parent is the root
    size_t plen = (size_t)(slash - path);
    char *parent = xmalloc(plen + 1);
    memcpy(parent, path, plen);
    parent[plen] = 0;
    uint64_t id = node_by_path(parent);
    free(parent);
    if (id == 0 || nodes[id]->ino == 0) return 1;
    return nodes[id]->ino;
}

static void h_readdir(const struct fuse_in_header *in, const uint8_t *payload, size_t len) {
    struct fuse_read_in arg;
    if (!payload_struct(payload, len, &arg, sizeof(arg))) {
        reply_err(in->unique, EIO);
        return;
    }
    struct handle *h = handle_get(arg.fh);
    if (h == NULL || !h->is_dir) { reply_err(in->unique, EBADF); return; }
    // Fresh listing on every seek to 0; the cache serves the continuation
    // reads of one directory scan and is freed on RELEASEDIR.
    if (arg.offset == 0 || !h->cache_valid) {
        struct listing fresh = {NULL, 0};
        int e = br_list(h->path, &fresh);
        if (e != 0) { reply_err(in->unique, e > 0 ? e : EIO); return; }
        listing_free(&h->cache);
        h->cache = fresh;
        h->cache_valid = 1;
    }
    uint32_t size = arg.size > IO_SIZE ? IO_SIZE : arg.size;
    uint8_t *buf = xmalloc(size);
    size_t used = pack_dirents(&h->cache, h->dir_ino, parent_ino_of(h->path),
                               arg.offset, buf, size);
    reply_raw(in->unique, 0, buf, used);
    free(buf);
}

static void h_access(const struct fuse_in_header *in, const uint8_t *payload, size_t len) {
    struct fuse_access_in arg;
    struct node *n = node_get(in->nodeid);
    if (!payload_struct(payload, len, &arg, sizeof(arg))) {
        reply_err(in->unique, EIO);
        return;
    }
    if (n == NULL) { reply_err(in->unique, ESTALE); return; }
    int e = br_path_mode_op(OP_ACCESS, n->path, arg.mask);
    if (e != 0) reply_err(in->unique, e > 0 ? e : EIO);
    else reply_ok(in->unique);
}

static void h_fallocate(const struct fuse_in_header *in, const uint8_t *payload, size_t len) {
    struct fuse_fallocate_in arg;
    if (!payload_struct(payload, len, &arg, sizeof(arg))) {
        reply_err(in->unique, EIO);
        return;
    }
    struct handle *h = handle_get(arg.fh);
    if (h == NULL || h->is_dir || !h->has_bridge) {
        reply_err(in->unique, EBADF);
        return;
    }
    // Only plain allocation and KEEP_SIZE are supported, both as "extend to
    // offset+length if needed" (KEEP_SIZE: not even that). Punch-hole,
    // collapse/zero range and friends get ENOTSUP.
    if (arg.mode & ~1u) { reply_err(in->unique, ENOTSUP); return; }
    uint64_t end = arg.offset + arg.length;
    if (end < arg.offset) { reply_err(in->unique, EINVAL); return; }
    if (arg.mode == 0) {
        struct bridge_attr a;
        int e = br_stat(h->path, &a);
        if (e != 0) { reply_err(in->unique, e > 0 ? e : EIO); return; }
        if (end > a.size) {
            e = br_truncate(1, h->bridge_handle, NULL, end);
            if (e != 0) { reply_err(in->unique, e > 0 ? e : EIO); return; }
        }
    }
    reply_ok(in->unique);
}

static void dispatch(const struct fuse_in_header *in, const uint8_t *payload, size_t len) {
    switch (in->opcode) {
    case FUSE_INIT: h_init(in, payload, len); break;
    case FUSE_LOOKUP: h_lookup(in, payload, len); break;
    case FUSE_FORGET: h_forget(in, payload, len); break;
    case FUSE_BATCH_FORGET: h_batch_forget(in, payload, len); break;
    case FUSE_GETATTR: h_getattr(in, payload, len); break;
    case FUSE_SETATTR: h_setattr(in, payload, len); break;
    case FUSE_READLINK: h_readlink(in); break;
    case FUSE_SYMLINK: h_symlink(in, payload, len); break;
    case FUSE_MKNOD: h_mknod(in, payload, len); break;
    case FUSE_MKDIR: h_mkdir(in, payload, len); break;
    case FUSE_UNLINK: h_unlink_rmdir(in, payload, len, OP_UNLINK); break;
    case FUSE_RMDIR: h_unlink_rmdir(in, payload, len, OP_RMDIR); break;
    case FUSE_RENAME: h_rename(in, payload, len, 0); break;
    case FUSE_RENAME2: h_rename(in, payload, len, 1); break;
    case FUSE_LINK: reply_err(in->unique, EPERM); break;
    case FUSE_OPEN: h_open(in, payload, len); break;
    case FUSE_CREATE: h_create(in, payload, len); break;
    case FUSE_READ: h_read(in, payload, len); break;
    case FUSE_WRITE: h_write(in, payload, len); break;
    case FUSE_STATFS: h_statfs(in); break;
    case FUSE_RELEASE: h_release(in, payload, len, 0); break;
    case FUSE_RELEASEDIR: h_release(in, payload, len, 1); break;
    case FUSE_FSYNC: h_fsync(in, payload, len); break;
    case FUSE_FSYNCDIR: reply_ok(in->unique); break;
    case FUSE_FLUSH: h_flush(in, payload, len); break;
    case FUSE_OPENDIR: h_opendir(in); break;
    case FUSE_READDIR: h_readdir(in, payload, len); break;
    case FUSE_ACCESS: h_access(in, payload, len); break;
    case FUSE_FALLOCATE: h_fallocate(in, payload, len); break;
    case FUSE_INTERRUPT: reply_err(in->unique, ENOSYS); break;
    case FUSE_SETXATTR:
    case FUSE_GETXATTR:
    case FUSE_LISTXATTR:
    case FUSE_REMOVEXATTR: reply_err(in->unique, ENOTSUP); break;
    case FUSE_SYNCFS: reply_ok(in->unique); break; // writes already go through
    case FUSE_NOTIFY_REPLY: break; // reply to a notification; we send none
    case FUSE_DESTROY: exit(0); // no reply expected; mount is gone
    default: // LSEEK, COPY_FILE_RANGE, IOCTL, POLL, TMPFILE, STATX, BMAP,
             // READDIRPLUS, locks, mapping ops, anything unknown
        reply_err(in->unique, ENOSYS);
        break;
    }
}

// --- /proc/mounts ---

// True if a fuse mount (fuse or fuse.<subtype>) sits at /sdcard.
static int sdcard_fuse_mounted(void) {
    FILE *f = fopen("/proc/mounts", "r");
    if (f == NULL) return 0;
    char line[4096];
    int found = 0;
    while (fgets(line, sizeof(line), f) != NULL) {
        char *save = NULL;
        char *source = strtok_r(line, " ", &save);
        char *mountpoint = strtok_r(NULL, " ", &save);
        char *fstype = strtok_r(NULL, " ", &save);
        (void)source;
        if (mountpoint != NULL && fstype != NULL &&
            strcmp(mountpoint, MOUNT_POINT) == 0 &&
            strncmp(fstype, "fuse", 4) == 0 &&
            (fstype[4] == 0 || fstype[4] == '.' || fstype[4] == '\n')) {
            found = 1;
            break;
        }
    }
    fclose(f);
    return found;
}

// --- Daemon mode ---

static int daemon_main(void) {
    signal(SIGPIPE, SIG_IGN);

    // A fuse mount already at /sdcard can only be stale (dead daemon) or a
    // manually started daemon: the supervisor spawns us only when no daemon
    // should be running, and it is authoritative, so detach whatever is
    // there. This also avoids stat() hanging on a dead FUSE mount below.
    if (sdcard_fuse_mounted())
        umount2(MOUNT_POINT, MNT_DETACH); // ignore failure; mount may stack

    if (mkdir(MOUNT_POINT, 0755) != 0 && errno != EEXIST) {
        fprintf(stderr, "%s: cannot create %s: %s\n", prog, MOUNT_POINT,
                strerror(errno));
        return 1;
    }
    struct stat st;
    if (stat(MOUNT_POINT, &st) != 0 || !S_ISDIR(st.st_mode)) {
        fprintf(stderr, "%s: %s exists and is not a directory\n", prog, MOUNT_POINT);
        return 1;
    }

    struct config cfg;
    if (read_config(&cfg) != 0) {
        fprintf(stderr, "%s: cannot read %s: %s\n", prog, CONFIG_PATH,
                strerror(errno));
        return 1;
    }
    // The bridge may start slightly after us; retry for up to ~30s.
    int r = bridge_connect_retry(&cfg, now_ms() + 30000);
    if (r != 0) {
        fprintf(stderr, "%s: %s\n", prog,
                r > 0 ? "storage bridge rejected authentication"
                      : "cannot connect to storage bridge");
        return 1;
    }
    set_socket_timeout(bridge.fd, 0); // no timeouts during service
    bridge.fatal_exits = 1; // bridge death from here on exits the daemon

    fuse_fd = open("/dev/fuse", O_RDWR | O_CLOEXEC);
    if (fuse_fd < 0) {
        fprintf(stderr, "%s: cannot open /dev/fuse: %s\n", prog, strerror(errno));
        return 1;
    }
    char options[256];
    snprintf(options, sizeof(options),
             "fd=%d,rootmode=040777,user_id=0,group_id=0,allow_other,"
             "max_read=%u,source=appine-sdcard",
             fuse_fd, IO_SIZE);
    if (mount("appine-sdcard", MOUNT_POINT, "fuse.appine", 0, options) != 0) {
        fprintf(stderr, "%s: cannot mount %s: %s\n", prog, MOUNT_POINT,
                strerror(errno));
        return 1;
    }

    nodes_init();
    // One request per read. max_write bounds WRITE payloads; 1 MiB of buffer
    // leaves generous headroom over the negotiated 128 KiB.
    static uint8_t reqbuf[MAX_FRAME];
    for (;;) {
        ssize_t n = read(fuse_fd, reqbuf, sizeof(reqbuf));
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == ENODEV) return 0; // unmounted
            fprintf(stderr, "%s: cannot read /dev/fuse: %s\n", prog,
                    strerror(errno));
            return 1;
        }
        if (n == 0) return 0;
        if (n < (ssize_t)sizeof(struct fuse_in_header)) {
            fprintf(stderr, "%s: short FUSE request\n", prog);
            continue;
        }
        struct fuse_in_header in;
        memcpy(&in, reqbuf, sizeof(in));
        if (in.len < sizeof(in) || in.len > (uint32_t)n) {
            // Malformed request; the unique id is known, so answer EIO and
            // keep serving (the next read starts a fresh request).
            reply_err(in.unique, EIO);
            continue;
        }
        dispatch(&in, reqbuf + sizeof(in), in.len - sizeof(in));
    }
}

// --- Setup mode (appine-setup-storage) ---

static int setup_error(const char *message) {
    fprintf(stderr, "appine-setup-storage: %s\n", message);
    return 1;
}

// Creates the well-known shared-storage directories if missing. Returns how
// many could not be created (and do not already exist as directories).
static int ensure_target_dirs(void) {
    static const char *dirs[] = {"Download", "DCIM", "Pictures", "Music", "Movies"};
    int failures = 0;
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
        char path[64];
        snprintf(path, sizeof(path), MOUNT_POINT "/%s", dirs[i]);
        if (mkdir(path, 0755) != 0 && errno != EEXIST) {
            fprintf(stderr, "appine-setup-storage: warning: cannot create %s: %s\n",
                    path, strerror(errno));
            failures++;
        }
    }
    return failures;
}

// Ensures ~/storage with symlinks into /sdcard, Termux-style. Idempotent:
// correct links are kept, wrong symlinks replaced, anything else left alone
// with a warning. Link problems never fail setup.
static void ensure_storage_links(void) {
    static const struct { const char *name, *target; } links[] = {
        {"shared", MOUNT_POINT},
        {"downloads", MOUNT_POINT "/Download"},
        {"dcim", MOUNT_POINT "/DCIM"},
        {"pictures", MOUNT_POINT "/Pictures"},
        {"music", MOUNT_POINT "/Music"},
        {"movies", MOUNT_POINT "/Movies"},
    };
    const char *home = getenv("HOME");
    if (home == NULL || home[0] == 0) {
        struct passwd *pw = getpwuid(getuid());
        home = pw != NULL ? pw->pw_dir : NULL;
    }
    if (home == NULL || home[0] == 0) {
        fprintf(stderr, "appine-setup-storage: warning: cannot find home "
                        "directory, skipping ~/storage links\n");
        return;
    }
    char storage[MAX_PATH];
    if (snprintf(storage, sizeof(storage), "%s/storage", home) >=
        (int)sizeof(storage)) {
        fprintf(stderr, "appine-setup-storage: warning: home path too long, "
                        "skipping ~/storage links\n");
        return;
    }
    struct stat st;
    if (lstat(storage, &st) != 0) {
        if (mkdir(storage, 0755) != 0) {
            fprintf(stderr, "appine-setup-storage: warning: cannot create %s: %s\n",
                    storage, strerror(errno));
            return;
        }
    } else if (!S_ISDIR(st.st_mode)) {
        // A symlink to a directory is fine; anything else is left alone.
        if (!S_ISLNK(st.st_mode) || stat(storage, &st) != 0 || !S_ISDIR(st.st_mode)) {
            fprintf(stderr, "appine-setup-storage: warning: %s exists and is not "
                            "a directory, skipping ~/storage links\n", storage);
            return;
        }
    }
    for (size_t i = 0; i < sizeof(links) / sizeof(links[0]); i++) {
        char path[MAX_PATH];
        if (snprintf(path, sizeof(path), "%s/%s", storage, links[i].name) >=
            (int)sizeof(path))
            continue;
        if (lstat(path, &st) != 0) {
            if (symlink(links[i].target, path) != 0)
                fprintf(stderr, "appine-setup-storage: warning: cannot link %s: %s\n",
                        path, strerror(errno));
        } else if (S_ISLNK(st.st_mode)) {
            char current[MAX_PATH];
            ssize_t n = readlink(path, current, sizeof(current) - 1);
            if (n >= 0) {
                current[n] = 0;
                if (strcmp(current, links[i].target) == 0) continue; // keep
            }
            if (unlink(path) != 0 || symlink(links[i].target, path) != 0)
                fprintf(stderr, "appine-setup-storage: warning: cannot relink %s: %s\n",
                        path, strerror(errno));
        } else {
            fprintf(stderr, "appine-setup-storage: warning: %s exists and is not "
                            "a symlink, leaving it alone\n", path);
        }
    }
    printf("appine-setup-storage: storage links are in %s\n", storage);
}

// True when the mount answers a real listing, not just opendir: a broken
// mount (grant not yet effective, stale daemon generation) can open yet
// refuse every lookup inside it.
static int mount_usable(void) {
    DIR *dir = opendir(MOUNT_POINT);
    if (dir == NULL) return 0;
    errno = 0;
    struct dirent *entry = readdir(dir);
    int ok = entry != NULL || errno == 0;
    closedir(dir);
    return ok;
}

// Kills the running daemon (found by cmdline) so the supervisor respawns it
// and it remounts /sdcard from scratch. Returns how many were signalled.
static int kill_daemon(void) {
    DIR *proc = opendir("/proc");
    if (proc == NULL) return 0;
    int killed = 0;
    struct dirent *entry;
    while ((entry = readdir(proc)) != NULL) {
        char *end;
        long pid = strtol(entry->d_name, &end, 10);
        if (*end != 0 || pid <= 1 || pid == (long)getpid()) continue;
        char path[64];
        snprintf(path, sizeof(path), "/proc/%ld/cmdline", pid);
        FILE *f = fopen(path, "r");
        if (f == NULL) continue;
        char cmdline[256];
        size_t n = fread(cmdline, 1, sizeof(cmdline) - 1, f);
        fclose(f);
        if (n == 0) continue;
        cmdline[n] = 0;
        // argv[0] is appine-sdcardd and argv[1] is daemon; setup's own cmdline
        // contains setup-storage instead and is excluded by the pid check too.
        size_t argv0_len = strlen(cmdline);
        if (strstr(cmdline, "appine-sdcardd") != NULL &&
            argv0_len + 1 < n &&
            strcmp(cmdline + argv0_len + 1, "daemon") == 0 &&
            kill((pid_t)pid, SIGTERM) == 0)
            killed++;
    }
    closedir(proc);
    return killed;
}

static int setup_connect(void);

// Prints the bridge diagnostic report so the user can paste the exact refusal
// source. Best effort: a bridge that cannot be reached is itself the finding.
static void print_diag(void) {
    printf("appine-setup-storage: daemon rev 5\n");
    if (setup_connect() != 0) {
        printf("appine-setup-storage: diag: cannot connect to storage bridge\n");
        return;
    }
    char *report = NULL;
    if (br_diag(&report) != 0 || report == NULL) {
        printf("appine-setup-storage: diag: bridge did not answer OP_DIAG\n");
        return;
    }
    printf("appine-setup-storage: diagnostics (please paste this):\n%s\n", report);
    free(report);
}

static int setup_finish_inner(const char *message, int allow_recovery) {
    int failures = ensure_target_dirs();
    // Verify the mount is actually usable before claiming readiness: a grant
    // given while Appine was already running mounts a filesystem whose every
    // operation fails with EACCES until the app process restarts.
    int usable = mount_usable() && failures == 0;
    if (!usable && allow_recovery && kill_daemon() > 0) {
        // The mount may be a stale generation (dead bridge, pre-grant daemon):
        // restart it once and re-verify instead of only telling the user to
        // reopen the app. The supervisor respawns with backoff, so allow time
        // for the mount to vanish and return.
        printf("appine-setup-storage: /sdcard mount is not usable; "
               "restarting it...\n");
        fflush(stdout);
        int64_t deadline = now_ms() + 45000;
        int vanished = 0;
        while (now_ms() < deadline) {
            if (!sdcard_fuse_mounted()) vanished = 1;
            else if (vanished && mount_usable())
                return setup_finish_inner(message, 0);
            sleep_ms(250);
        }
    }
    ensure_storage_links();
    if (!usable) {
        print_diag();
        return setup_error("/sdcard is mounted but not usable; all-files "
                           "access may have been revoked, or granted while "
                           "Appine was already running — check Appine Settings "
                           "> Storage access, close and reopen Appine, then run "
                           "appine-setup-storage again");
    }
    printf("appine-setup-storage: %s\n", message);
    return 0;
}

static int setup_finish(const char *message) {
    return setup_finish_inner(message, 1);
}

static int setup_restart(void) {
    return setup_error("all-files access is granted, but Android applies it "
                       "only after Appine restarts; close and reopen Appine, "
                       "then run appine-setup-storage again");
}

// Connects (re-reading the config, which may have rotated) and AUTHs.
// Returns 0 on success, -1 on failure.
static int setup_connect(void) {
    bridge_close();
    struct config cfg;
    if (read_config(&cfg) != 0) return -1;
    if (bridge_connect_retry(&cfg, now_ms() + 10000) != 0) return -1;
    set_socket_timeout(bridge.fd, 10000);
    return 0;
}

static int setup_main(int diag_only) {
    signal(SIGPIPE, SIG_IGN);
    if (diag_only) {
        print_diag();
        return 0;
    }
    if (sdcard_fuse_mounted())
        return setup_finish("/sdcard is already set up");

    struct config cfg;
    if (read_config(&cfg) != 0) {
        if (errno == ENOENT)
            return setup_error("storage bridge is not configured; run this from "
                               "the Appine terminal, or grant storage access in "
                               "Appine Settings > Storage access");
        return setup_error("invalid storage bridge configuration");
    }
    if (bridge_connect_retry(&cfg, now_ms() + 10000) != 0)
        return setup_error("cannot connect to the Appine storage bridge; "
                           "run this from the Appine terminal");
    set_socket_timeout(bridge.fd, 10000);

    int status;
    if (br_setup_status(OP_SETUP, 1, &status) != 0)
        return setup_error("storage bridge did not answer the setup request");
    if (status == ST_LOCKED)
        return setup_error("storage is locked by privacy mode; unlock Appine "
                           "and run appine-setup-storage again");
    if (status == ST_RESTART) return setup_restart();
    if (status == ST_MISSING) {
        printf("appine-setup-storage: Appine needs all-files access to share "
               "/sdcard with the terminal.\n");
        printf("appine-setup-storage: grant it in the Android settings screen "
               "that just opened, or in Appine Settings > Storage access.\n");
        printf("appine-setup-storage: waiting for permission (up to 3 minutes)...\n");
        fflush(stdout);
        int64_t deadline = now_ms() + 180000;
        for (;;) {
            if (sdcard_fuse_mounted())
                return setup_finish("/sdcard is ready");
            if (now_ms() >= deadline)
                return setup_error("timed out waiting for all-files access; "
                                   "grant it, then run appine-setup-storage again");
            sleep_ms(2000);
            if (br_setup_status(OP_STATUS, 0, &status) != 0) {
                // Bridge may have restarted while the user was in Settings;
                // reconnect with a fresh config and keep polling.
                if (setup_connect() != 0) continue;
                if (br_setup_status(OP_STATUS, 0, &status) != 0) continue;
            }
            if (status == ST_LOCKED)
                return setup_error("storage is locked by privacy mode; unlock "
                                   "Appine and run appine-setup-storage again");
            if (status == ST_RESTART) return setup_restart();
            if (status == ST_GRANTED) break;
        }
    }

    // Permission granted: the app starts the daemon; wait for the mount.
    int64_t deadline = now_ms() + 30000;
    while (!sdcard_fuse_mounted()) {
        if (now_ms() >= deadline)
            return setup_error("permission is granted but /sdcard did not mount; "
                               "check Appine Settings > Storage access, then "
                               "run appine-setup-storage again");
        sleep_ms(200);
    }
    return setup_finish("/sdcard is ready");
}

#ifndef SDCARDD_TEST_MAIN
int main(int argc, char **argv) {
    const char *base = argc > 0 && argv[0] != NULL ? strrchr(argv[0], '/') : NULL;
    base = base != NULL ? base + 1 : (argc > 0 && argv[0] != NULL ? argv[0] : "");
    int setup = strstr(base, "setup-storage") != NULL;
    if (argc > 1) {
        if (strcmp(argv[1], "daemon") == 0) setup = 0;
        else if (strcmp(argv[1], "setup") == 0 ||
                 strcmp(argv[1], "--diag") == 0) setup = 1;
        else {
            fprintf(stderr, "usage: %s [daemon|setup] [--diag]\n", base);
            return 2;
        }
    }
    prog = setup ? "appine-setup-storage" : "appine-sdcardd";
    int diag = argc > 1 && strcmp(argv[argc - 1], "--diag") == 0;
    return setup ? setup_main(diag) : daemon_main();
}
#else
// Self-tests for the pure logic: wire encoding, node table, rename rewriting,
// dirent packing. Built only with -DSDCARDD_TEST_MAIN on the host.
static int failures;
#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        failures++; \
    } \
} while (0)

int main(void) {
    // Wire round-trip: request fields encode big-endian and parse back.
    struct buf req = {0};
    buf_u8(&req, OP_RENAME);
    buf_str(&req, "Download/a.txt");
    buf_str(&req, "Download/b.txt");
    buf_u32(&req, 1);
    buf_u64(&req, 0x0102030405060708ull);
    buf_i64(&req, -2);
    CHECK(!req.oom);
    CHECK(req.data[0] == OP_RENAME && req.data[1] == 0 && req.data[2] == 14);
    struct cursor cur = {req.data, req.len, 0, 0};
    CHECK(cur_u8(&cur) == OP_RENAME);
    char *s = cur_str(&cur);
    CHECK(s != NULL && strcmp(s, "Download/a.txt") == 0);
    free(s);
    s = cur_str(&cur);
    CHECK(s != NULL && strcmp(s, "Download/b.txt") == 0);
    free(s);
    CHECK(cur_u32(&cur) == 1);
    CHECK(cur_u64(&cur) == 0x0102030405060708ull);
    CHECK((int64_t)cur_u64(&cur) == -2);
    CHECK(!cur.bad && cur.pos == cur.len);
    free(req.data);

    // Truncated / garbled responses set bad instead of reading past the end.
    uint8_t tiny[] = {0, 5, 'a'};
    struct cursor bad = {tiny, sizeof(tiny), 0, 0};
    CHECK(cur_str(&bad) == NULL && bad.bad);
    struct cursor bad2 = {tiny, sizeof(tiny), 0, 0};
    (void)cur_u32(&bad2);
    CHECK(bad2.bad);

    // Name validation.
    CHECK(valid_name("file.txt", 8));
    CHECK(!valid_name("", 0));
    CHECK(!valid_name(".", 1));
    CHECK(!valid_name("..", 2));
    CHECK(!valid_name("a/b", 3));
    CHECK(valid_name("...", 3));

    // Path join / prefix replacement.
    char *p = path_join("", "Download");
    CHECK(p != NULL && strcmp(p, "Download") == 0);
    free(p);
    p = path_join("Download", "a.txt");
    CHECK(p != NULL && strcmp(p, "Download/a.txt") == 0);
    free(p);
    p = replace_prefix("Download/sub/a", "Download", "Docs");
    CHECK(p != NULL && strcmp(p, "Docs/sub/a") == 0);
    free(p);
    CHECK(replace_prefix("Downloads/a", "Download", "Docs") == NULL);
    p = replace_prefix("Download", "Download", "Docs");
    CHECK(p != NULL && strcmp(p, "Docs") == 0);
    free(p);

    // Node table: root is 1, paths reuse ids, forget frees and recycles.
    nodes_init();
    CHECK(node_by_path("") == 1);
    uint64_t a = node_lookup_or_create("Download");
    uint64_t b = node_lookup_or_create("Download/a.txt");
    CHECK(a != 0 && b != 0 && a != b);
    CHECK(node_lookup_or_create("Download/a.txt") == b);
    nodes[a]->nlookup = 1;
    nodes[b]->nlookup = 2;
    node_forget(b, 1);
    CHECK(node_get(b) != NULL);
    node_forget(b, 1);
    CHECK(node_get(b) == NULL && node_by_path("Download/a.txt") == 0);
    node_forget(1, 100); // root survives
    CHECK(node_get(1) != NULL);

    // Rename rewriting covers nodes and open handles, including EXCHANGE.
    uint64_t c = node_lookup_or_create("Download/sub");
    nodes[c]->nlookup = 1;
    struct handle *h = xcalloc(1, sizeof(*h));
    h->path = xstrdup("Download/sub/open.txt");
    uint64_t fh = handle_alloc(h);
    rewrite_paths("Download", "Docs", 0);
    CHECK(node_by_path("Docs") == a);
    CHECK(node_by_path("Docs/sub") == c);
    CHECK(node_by_path("Download") == 0);
    CHECK(strcmp(handle_get(fh)->path, "Docs/sub/open.txt") == 0);
    uint64_t d = node_lookup_or_create("Other");
    nodes[d]->nlookup = 1;
    rewrite_paths("Docs", "Other", 1); // exchange
    CHECK(node_by_path("Other") == a);
    CHECK(node_by_path("Docs") == d);
    CHECK(node_by_path("Other/sub") == c);
    handle_free(fh);
    CHECK(handle_get(fh) == NULL);

    // Dirent packing: ".", "..", entries, cookies, alignment, paging.
    struct listing l = {NULL, 0};
    l.entries = xcalloc(2, sizeof(*l.entries));
    l.entries[0].name = xstrdup("a.txt");
    l.entries[0].mode = 0100644;
    l.entries[0].ino = 42;
    l.entries[1].name = xstrdup("sub");
    l.entries[1].mode = 040755;
    l.entries[1].ino = 43;
    l.count = 2;
    uint8_t buf[512];
    size_t used = pack_dirents(&l, 7, 1, 0, buf, sizeof(buf));
    size_t expect = 32 + 32 + 32 + 32; // 24-byte header + name, 8-aligned
    CHECK(used == expect);
    struct fuse_dirent *de = (struct fuse_dirent *)buf;
    CHECK(de->ino == 7 && de->off == 1 && de->namelen == 1 && de->type == DT_DIR);
    de = (struct fuse_dirent *)(buf + 32);
    CHECK(de->ino == 1 && de->off == 2 && de->namelen == 2);
    de = (struct fuse_dirent *)(buf + 64);
    CHECK(de->ino == 42 && de->off == 3 && de->type == DT_REG &&
          memcmp(de->name, "a.txt", 5) == 0);
    de = (struct fuse_dirent *)(buf + 96);
    CHECK(de->ino == 43 && de->off == 4 && de->type == DT_DIR);
    // Paging from a cookie and a too-small buffer.
    used = pack_dirents(&l, 7, 1, 3, buf, sizeof(buf));
    CHECK(used == 32);
    de = (struct fuse_dirent *)buf;
    CHECK(de->ino == 43 && de->off == 4);
    CHECK(pack_dirents(&l, 7, 1, 4, buf, sizeof(buf)) == 0);
    CHECK(pack_dirents(&l, 7, 1, 0, buf, 16) == 0);
    listing_free(&l);

    // Attr filling: root ino forced to 1, times split from ms.
    struct bridge_attr ba = {040777, 1025, 1500, 2500, 3500, 99};
    struct fuse_attr fa;
    fill_attr(&fa, &ba, "");
    CHECK(fa.ino == 1 && fa.nlink == 2 && fa.blocks == 3);
    CHECK(fa.mtime == 1 && fa.mtimensec == 500000000u);
    fill_attr(&fa, &ba, "Download");
    CHECK(fa.ino == 99);

    // Keep the daemon/setup entry points referenced in the test build so
    // -Werror still covers them.
    if (failures == -1) return daemon_main() + setup_main(0);

    if (failures == 0) printf("sdcardd self-tests: all passed\n");
    return failures ? 1 : 0;
}
#endif
