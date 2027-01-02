// qremotelan.elf - qRemoteLan native LAN DWC Remote Play bridge for PS Portal on a homebrew-enabled PS5.
//
// WHAT IT DOES
//   1. Patches SceRemotePlay in memory so the DWC `init` with RP-SupportCmd >= 110000
//      (sent by a PlayStation Portal) is not rejected with 80108b26 / 0x80fc1021.
//      Locates the SupportCmd gate dynamically via pattern scan (109999 + 0x80fc1021
//      anchor, with an exact fast-path for 13.40 at module_base + 0x4320a):
//          original: 75 <disp>   (jne short +disp before the 109999 / 0x80fc1021 check)
//          patched : eb <disp>   (jmp short +disp -> skips the SupportCmd gate cleanly)
//      Aborts without writing memory unless exactly one unique gate match is found.
//      NOTE: this patch lives in RAM; re-apply it after a PS5 reboot or if
//      SceRemotePlay restarts. The web UI has a "Reapply patch" button.
//   2. Writes the Portal's DWC registration into the PS5 Remote Play registration
//      store via PS5 syscall 0x214 (persistent across reboots):
//          slot base = 0x41000000 + (slot << 16)
//            +0x100  dword  SceUserServiceUserId (active local PS5 user)
//            +0x200  dword  registkey (e.g. 0xa1b2c3d4)
//            +0x300  16 B   RP-Key (from the Portal's data.bin)
//            +0x400  dword  client type = 7 (DWC)
//
// HTTP on 0.0.0.0:19100 (editable with --port N)
//   GET /                        Web UI (status + apply + download data.bin)
//   GET /ping                    "pong"
//   GET /status                  JSON status (pid, base, patched, slot, keys, name, mac, duid)
//   GET /profile                 JSON console identity (name, mac, duid, keys)
//   GET /data.bin                download generated Qmaster data.bin (643 B TLV)
//   GET /gen                     generate new random registkey+RP-Key into NVS
//   GET /apply?registkey=..&rpkey=..[&slot=N]   write NVS records + patch code
//   GET /patch                   re-apply code patch only
//   GET /undo                    restore the original gate branch bytes
//   GET /diag                    read-only firmware gate scan diagnostics (no keys/PII)
//
// Console name/MAC: queried from the PS5's own DDP responder (UDP 9302 "SRCH",
// host-name/host-id), with getifaddrs()/gethostname() as fallbacks. The
// generated data.bin uses the DWC slot keys (or generates and writes random
// ones if there is none) plus a 64-char DUID derived from the MAC (override
// with /data.bin?duid=..., ?name=..., ?mac=...).
//
// Config auto-apply: if /data/qremotelan.conf exists, lines
//   registkey=a1b2c3d4
//   rpkey=<32 hex chars>
//   slot=2            (optional)
// are applied on startup (plus the code patch).
//
// Local only: listens on the LAN of the PS5; makes no outbound connections.

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/user.h>
#include <time.h>
#include <unistd.h>

#include <ps5/kernel.h>
#include <ps5/mdbg.h>

#define EN_PORT_DEFAULT 19100
#define EN_CONF_PATH "/data/qremotelan.conf"
#define EN_LOG_PATH  "/data/qremotelan.log"

#define RP_COMM "SceRemotePlay"
#define MAIN_TEXT_SIZE_1340 0x46c000ULL
#define OFF_GATE_1340 0x4320aULL
#define MAIN_TEXT_MIN_SIZE 0x80000ULL
#define MAIN_TEXT_MAX_SIZE 0x2000000ULL
#define MAX_EXEC_SEGS 64
static const unsigned char GATE_ORIG_1340[6]  = {0x75, 0x1f, 0x83, 0xbb, 0x58, 0x04};
static const unsigned char GATE_PATCH_1340[6] = {0xeb, 0x1f, 0x90, 0x90, 0x90, 0x90};

#define NVS_BANK 0x41000000ULL
#define NVS_OFF_UID  0x100ULL   // dword SceUserServiceUserId
#define NVS_OFF_KEY  0x200ULL   // dword registkey
#define NVS_OFF_RPK  0x300ULL   // 16 B  RP-Key
#define NVS_OFF_TYPE 0x400ULL   // dword client type (7 = DWC)
#define NVS_SLOTS 32

// ------------------------------------------------------------------ logging & PS5 shell helpers
static FILE *g_log;
static int g_open_browser = 1;
static unsigned short g_port = EN_PORT_DEFAULT;
static int g_user_svc_inited = 0;

typedef struct {
  char pad[45];
  char message[3075];
} ps5_notify_req_t;

extern int sceKernelSendNotificationRequest(int device, ps5_notify_req_t *req, size_t size, int unused);
extern int sceUserServiceInitialize(void *param);
extern int sceUserServiceGetForegroundUser(int32_t *userId);
extern int sceUserServiceGetInitialUser(int32_t *userId);
extern int sceUserServiceGetLoginUserIdList(int32_t *userIdList);
extern int sceSystemServiceLaunchWebBrowser(const char *uri, void *param);

static int ensure_user_service_init(void) {
  if (g_user_svc_inited) return 0;
  int rc = sceUserServiceInitialize(NULL);
  if (rc == 0 || (unsigned)rc == 0x80960003u) {
    g_user_svc_inited = 1;
    return 0;
  }
  return rc;
}

static void logmsg(const char *fmt, ...) {
  if (!g_log) return;
  char line[1024];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(line, sizeof(line), fmt, ap);
  va_end(ap);
  fprintf(g_log, "%s", line);
  fflush(g_log);
}

static void ps5_notify(const char *fmt, ...) {
  ps5_notify_req_t req;
  memset(&req, 0, sizeof(req));
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(req.message, sizeof(req.message), fmt, ap);
  va_end(ap);
  sceKernelSendNotificationRequest(0, &req, sizeof(req), 0);
  logmsg("notify: %s\n", req.message);
}

static void get_local_ipv4(char *out, size_t outsz) {
  if (!out || !outsz) return;
  out[0] = 0;
  struct ifaddrs *ifa0 = NULL, *ifa;
  if (getifaddrs(&ifa0) != 0) return;
  int best_score = -1;
  for (ifa = ifa0; ifa; ifa = ifa->ifa_next) {
    if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET) continue;
    struct sockaddr_in *sin = (struct sockaddr_in *)ifa->ifa_addr;
    uint32_t ip = ntohl(sin->sin_addr.s_addr);
    unsigned a = (ip >> 24) & 255, b = (ip >> 16) & 255;
    if (a == 127 || a == 0) continue;
    int score = 1;
    if (a == 192 && b == 168) score = 4;
    else if (a == 10) score = 3;
    else if (a == 172 && b >= 16 && b <= 31) score = 3;
    else if (a == 169 && b == 254) score = 0;
    if (score > best_score) {
      char buf[INET_ADDRSTRLEN] = {0};
      if (inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf))) {
        best_score = score;
        snprintf(out, outsz, "%s", buf);
      }
    }
  }
  freeifaddrs(ifa0);
}

static void launch_browser_now(unsigned short port) {
  char url[96];
  snprintf(url, sizeof(url), "http://127.0.0.1:%u/", (unsigned)port);
  int urc = ensure_user_service_init();
  int rc = sceSystemServiceLaunchWebBrowser(url, NULL);
  logmsg("browser: user_init=0x%x launch %s rc=0x%x\n", (unsigned)urc, url, (unsigned)rc);
}

static void *browser_launch_thread(void *arg) {
  unsigned short port = (unsigned short)(uintptr_t)arg;
  usleep(150000);
  launch_browser_now(port);
  return NULL;
}

static void launch_browser_async(unsigned short port) {
  pthread_t th;
  if (pthread_create(&th, NULL, browser_launch_thread, (void *)(uintptr_t)port) == 0) {
    pthread_detach(th);
  } else {
    launch_browser_now(port);
  }
}

// ------------------------------------------------------------------ sbuf
struct sbuf { char *p; size_t len; size_t cap; };
static void sb_init(struct sbuf *b) {
  b->cap = 4096; b->len = 0; b->p = (char *)malloc(b->cap);
  if (b->p) b->p[0] = 0;
}
static void sb_free(struct sbuf *b) { free(b->p); b->p = NULL; b->len = b->cap = 0; }
static void sb_reserve(struct sbuf *b, size_t extra) {
  if (!b->p) return;
  if (b->len + extra + 1 <= b->cap) return;
  size_t nc = b->cap;
  while (nc < b->len + extra + 1) nc *= 2;
  char *np = (char *)realloc(b->p, nc);
  if (!np) return;
  b->p = np; b->cap = nc;
}
static void sb_addf(struct sbuf *b, const char *fmt, ...) {
  if (!b->p) return;
  va_list ap, ap2;
  va_start(ap, fmt); va_copy(ap2, ap);
  int n = vsnprintf(NULL, 0, fmt, ap);
  va_end(ap);
  if (n < 0) { va_end(ap2); return; }
  sb_reserve(b, (size_t)n);
  vsnprintf(b->p + b->len, b->cap - b->len, fmt, ap2);
  va_end(ap2);
  b->len += (size_t)n;
}
static void sb_add_hex(struct sbuf *b, const unsigned char *d, size_t n) {
  static const char hx[] = "0123456789abcdef";
  for (size_t i = 0; i < n; i++) sb_addf(b, "%c%c", hx[d[i] >> 4], hx[d[i] & 15]);
}

// ------------------------------------------------------------------ tiny HTTP
static void send_all(int fd, const char *data, size_t len) {
  while (len > 0) {
    ssize_t n = send(fd, data, len, 0);
    if (n <= 0) { if (n < 0 && errno == EINTR) continue; break; }
    data += n; len -= (size_t)n;
  }
}
static void send_simple(int fd, int code, const char *ctype, const char *body) {
  size_t blen = body ? strlen(body) : 0;
  char hdr[512];
  int hlen = snprintf(hdr, sizeof(hdr),
      "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\n"
      "Connection: close\r\nCache-Control: no-store\r\n\r\n",
      code, code == 200 ? "OK" : (code == 404 ? "Not Found" : "Bad Request"),
      ctype, blen);
  send_all(fd, hdr, (size_t)hlen);
  if (blen) send_all(fd, body, blen);
}
static void send_sbuf(int fd, struct sbuf *b) {
  char hdr[512];
  int hlen = snprintf(hdr, sizeof(hdr),
      "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %zu\r\n"
      "Connection: close\r\nCache-Control: no-store\r\n\r\n", b->len);
  send_all(fd, hdr, (size_t)hlen);
  send_all(fd, b->p, b->len);
}

// ------------------------------------------------------------------ helpers
static int hexval(int c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}
static void url_decode(const char *in, char *out, size_t outsz) {
  size_t o = 0;
  if (!outsz) return;
  for (size_t i = 0; in && in[i] && o + 1 < outsz; i++) {
    if (in[i] == '+') out[o++] = ' ';
    else if (in[i] == '%' && in[i + 1] && in[i + 2]) {
      int h = hexval((unsigned char)in[i + 1]), l = hexval((unsigned char)in[i + 2]);
      if (h >= 0 && l >= 0) { out[o++] = (char)((h << 4) | l); i += 2; }
      else out[o++] = in[i];
    } else out[o++] = in[i];
  }
  out[o] = 0;
}
static int get_param(const char *query, const char *key, char *out, size_t outsz) {
  if (!query) return 0;
  size_t klen = strlen(key);
  const char *p = query;
  while (*p) {
    const char *amp = strchr(p, '&');
    size_t seglen = amp ? (size_t)(amp - p) : strlen(p);
    if (seglen > klen && !strncmp(p, key, klen) && p[klen] == '=') {
      char raw[2048];
      size_t vlen = seglen - klen - 1;
      if (vlen >= sizeof(raw)) vlen = sizeof(raw) - 1;
      memcpy(raw, p + klen + 1, vlen);
      raw[vlen] = 0;
      url_decode(raw, out, outsz);
      return 1;
    }
    if (!amp) break;
    p = amp + 1;
  }
  return 0;
}
static int hexdecode_local(const char *s, unsigned char *out, int max) {
  int n = 0;
  while (s && *s && n < max) {
    while (*s == ' ' || *s == ':' || *s == '-') s++;
    int hi = hexval((unsigned char)*s++); if (hi < 0) break;
    int lo = hexval((unsigned char)*s++); if (lo < 0) break;
    out[n++] = (unsigned char)((hi << 4) | lo);
  }
  return n;
}

// ------------------------------------------------------------------ syscalls
static long raw_syscall6c(long nr, long a1, long a2, long a3, long a4, long a5, long a6, int *errp) {
  register long rax asm("rax") = nr;
  register long rdi asm("rdi") = a1;
  register long rsi asm("rsi") = a2;
  register long rdx asm("rdx") = a3;
  register long r10 asm("r10") = a4;
  register long r8  asm("r8")  = a5;
  register long r9  asm("r9")  = a6;
  unsigned char cf = 0;
  asm volatile("syscall" : "+r"(rax), "=@ccc"(cf)
               : "r"(rdi), "r"(rsi), "r"(rdx), "r"(r10), "r"(r8), "r"(r9)
               : "rcx", "r11", "memory");
  if (cf) { if (errp) *errp = (int)rax; return -1; }
  if (errp) *errp = 0;
  return rax;
}

// ------------------------------------------------------------------ process / memory
static pid_t find_proc_pid(const char *comm) {
  int mib[4] = {1, 14, 8, 0}; // CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0
  size_t size = 0;
  if (sysctl(mib, 4, NULL, &size, NULL, 0) || size == 0) return -1;
  void *buf = malloc(size);
  if (!buf) return -1;
  if (sysctl(mib, 4, buf, &size, NULL, 0)) { free(buf); return -1; }
  pid_t found = -1;
  unsigned char *p = (unsigned char *)buf, *end = p + size;
  while (p + 4 <= end) {
    int ssize = *(int *)p;
    if (ssize <= 0 || p + (unsigned)ssize > end) break;
    struct kinfo_proc *ki = (struct kinfo_proc *)p;
    if (!strcmp(ki->ki_comm, comm)) { found = ki->ki_pid; break; }
    p += ssize;
  }
  free(buf);
  return found;
}

struct exec_seg {
  uintptr_t base;
  size_t size;
  int prot;
};

static int exec_seg_better(const struct exec_seg *a, const struct exec_seg *b) {
  int a_exact = (!(a->prot & 1) && a->size == MAIN_TEXT_SIZE_1340);
  int b_exact = (!(b->prot & 1) && b->size == MAIN_TEXT_SIZE_1340);
  if (a_exact != b_exact) return a_exact > b_exact;
  int a_xo = !(a->prot & 1);
  int b_xo = !(b->prot & 1);
  if (a_xo != b_xo) return a_xo > b_xo;
  if (a->base != b->base) return a->base < b->base;
  return a->size > b->size;
}

static int proc_list_exec_segs(pid_t pid, struct exec_seg *out, int max_out) {
  int mib[4] = {1, 14, 32, 0}; // CTL_KERN, KERN_PROC, KERN_PROC_VMMAP, pid
  mib[3] = (int)pid;
  size_t size = 0;
  if (sysctl(mib, 4, NULL, &size, NULL, 0) || size == 0) return 0;
  void *buf = malloc(size);
  if (!buf) return 0;
  if (sysctl(mib, 4, buf, &size, NULL, 0)) { free(buf); return 0; }
  int n = 0;
  unsigned char *p = (unsigned char *)buf, *end = p + size;
  while (p + 4 <= end) {
    struct kinfo_vmentry *kv = (struct kinfo_vmentry *)p;
    int ss = kv->kve_structsize;
    if (ss <= 0 || p + ss > end) break;
    int prot = kv->kve_protection;
    uintptr_t st = (uintptr_t)kv->kve_start;
    uintptr_t en = (uintptr_t)kv->kve_end;
    size_t seg_sz = (en > st) ? (size_t)(en - st) : 0;
    // Executable, non-writable mappings (no upper base cap: PS5 ASLR maps main .text
    // well above 0x10000000, e.g. 0x45834000 or higher).
    if ((prot & 4) && !(prot & 2) &&
        seg_sz >= MAIN_TEXT_MIN_SIZE && seg_sz <= MAIN_TEXT_MAX_SIZE) {
      struct exec_seg cand;
      cand.base = st;
      cand.size = seg_sz;
      cand.prot = prot;
      if (n < max_out) {
        out[n++] = cand;
      } else {
        int worst = 0;
        for (int i = 1; i < n; i++) {
          if (exec_seg_better(&out[worst], &out[i])) worst = i;
        }
        if (exec_seg_better(&cand, &out[worst])) out[worst] = cand;
      }
    }
    p += ss;
  }
  free(buf);
  for (int i = 1; i < n; i++) {
    struct exec_seg key = out[i];
    int j = i - 1;
    while (j >= 0 && exec_seg_better(&key, &out[j])) {
      out[j + 1] = out[j];
      j--;
    }
    out[j + 1] = key;
  }
  return n;
}

static int read_mem(pid_t pid, uintptr_t addr, void *buf, size_t len) {
  errno = 0;
  int rc = kernel_proc_copyout(pid, (intptr_t)addr, buf, len);
  if (rc == 0) return 0;
  errno = 0;
  long mrc = mdbg_copyout(pid, (intptr_t)addr, buf, len);
  return mrc == 0 ? 0 : -1;
}

static int write_mem(pid_t pid, uintptr_t addr, const void *buf, size_t len) {
  errno = 0;
  int rc = kernel_proc_copyin(pid, buf, (intptr_t)addr, len);
  if (rc == 0) return 0;
  // fallback: elevated mdbg_copyin (usually EPERM; included for completeness)
  pid_t me = getpid();
  uint64_t myauth = kernel_get_ucred_authid(me);
  uint8_t mycaps[16] = {0}, full[16];
  kernel_get_ucred_caps(me, mycaps);
  memset(full, 0xff, sizeof(full));
  int ok = -1;
  if (kernel_set_ucred_authid(me, 0x4800000000010003ULL) == 0 &&
      kernel_set_ucred_caps(me, full) == 0) {
    int prot = kernel_get_vmem_protection(pid, (intptr_t)addr, len);
    int changed = 0;
    if (prot >= 0 && kernel_set_vmem_protection(pid, (intptr_t)addr, len, prot | 3) == 0) changed = 1;
    errno = 0;
    ok = mdbg_copyin(pid, buf, (intptr_t)addr, len) == 0 ? 0 : -1;
    if (changed) kernel_set_vmem_protection(pid, (intptr_t)addr, len, prot);
    kernel_set_ucred_authid(me, myauth);
    kernel_set_ucred_caps(me, mycaps);
  }
  return ok;
}

// ------------------------------------------------------------------ PS5 syscall 0x214 store
static long nvs_call(int op, unsigned long long addr, void *buf, long len) {
  uint32_t status = 0;
  int e = 0;
  errno = 0;
  long r = raw_syscall6c(0x214, op, (long)addr, (long)&status, (long)buf, len, 0, &e);
  if (r < 0) {
    pid_t me = getpid();
    uint64_t myauth = kernel_get_ucred_authid(me);
    uint8_t mycaps[16] = {0}, full[16];
    kernel_get_ucred_caps(me, mycaps);
    memset(full, 0xff, sizeof(full));
    if (kernel_set_ucred_authid(me, 0x4800000000010003ULL) == 0 &&
        kernel_set_ucred_caps(me, full) == 0) {
      status = 0; e = 0;
      r = raw_syscall6c(0x214, op, (long)addr, (long)&status, (long)buf, len, 0, &e);
    }
    kernel_set_ucred_authid(me, myauth);
    kernel_set_ucred_caps(me, mycaps);
  }
  return r;
}
static int nvs_read_dword(unsigned long long addr, uint32_t *outv) {
  uint32_t b = 0;
  long r = nvs_call(2, addr, &b, 4);
  if (r < 0) return -1;
  *outv = b;
  return 0;
}
static int nvs_write_dword(unsigned long long addr, uint32_t v) {
  uint32_t b = v;
  long r = nvs_call(1, addr, &b, 4);
  return r < 0 ? -1 : 0;
}
static int nvs_read_blob16(unsigned long long addr, unsigned char out[16]) {
  memset(out, 0, 16);
  long r = nvs_call(6, addr, out, 16);
  return r < 0 ? -1 : 0;
}
static int nvs_write_blob16(unsigned long long addr, const unsigned char in[16]) {
  unsigned char b[16];
  memcpy(b, in, 16);
  long r = nvs_call(5, addr, b, 16);
  return r < 0 ? -1 : 0;
}

// ------------------------------------------------------------------ gate patch
// Multi-firmware SupportCmd gate finder:
//   Pass 1 (mode 2): looks for 109999 (af ad 01 00) followed within 4..36 bytes by
//     0x80fc1021 (21 10 fc 80), walking back to `cmp ..., <proto_ver>` (0x05..0x20,
//     e.g. 0x09 on PS5 11.60, 0x0a on 13.40/13.60) + short (75/eb) or near
//     (0f 85 / 90 e9) branch landing strictly past 0x80fc1021.
//   Pass 2 (mode 3, fallback if Pass 1 finds 0): anchors on 0x80fc1021 followed
//     within 0..4 bytes by `ja` (0f 87 / 77), preceded by `cmp ..., imm32` where
//     imm32 is in [50000..300000] (older/newer SupportCmd thresholds), and walks
//     back to `cmp ..., <proto_ver>` + short/near branch landing past the `ja`.
//   Aborts safely unless strictly 1 unique match is found.
static int match_cmp_ver_before(const unsigned char *buf, size_t k) {
  if (k < 3) return 0;
  unsigned char ver = buf[k - 1];
  if (ver < 0x05 || ver > 0x20) return 0;
  // cmp r32, imm8 (83 f8..ff imm8, optional REX prefix before 83)
  if (buf[k - 3] == 0x83 && (buf[k - 2] & 0xf8) == 0xf8) return 1;
  // cmp dword [reg], imm8
  if (buf[k - 3] == 0x83 && (buf[k - 2] & 0x38) == 0x38 && (buf[k - 2] & 0xc0) == 0x00 &&
      (buf[k - 2] & 0x07) != 0x04 && (buf[k - 2] & 0x07) != 0x05) return 1;
  // cmp dword [reg+disp8], imm8
  if (k >= 4 && buf[k - 4] == 0x83 && (buf[k - 3] & 0x38) == 0x38 && (buf[k - 3] & 0xc0) == 0x40) return 1;
  // cmp dword [reg+disp32], imm8
  if (k >= 7 && buf[k - 7] == 0x83 && (buf[k - 6] & 0x38) == 0x38 && (buf[k - 6] & 0xc0) == 0x80) return 1;
  return 0;
}

static int try_match_branch_before(const unsigned char *buf, size_t len, size_t chunk_off,
                                   size_t search_hi, size_t past_pos,
                                   size_t *found_off, unsigned char *found_disp,
                                   int *found_kind, int *matches) {
  size_t k_min = (search_hi > 64) ? (search_hi - 64) : 3;
  if (k_min < 3) k_min = 3;
  if (search_hi < 4) return 0;
  for (size_t k = search_hi - 2; k >= k_min; k--) {
    if (!match_cmp_ver_before(buf, k)) {
      if (k == k_min) break;
      continue;
    }
    // Short jne/jmp: 75/eb disp8
    if (k + 2 <= len && (buf[k] == 0x75 || buf[k] == 0xeb)) {
      unsigned char disp = buf[k + 1];
      if (disp >= 0x0a && disp <= 0x78 && (k + 2 + (size_t)disp) >= past_pos) {
        size_t abs_off = chunk_off + k;
        if (*matches == 0 || *found_off != abs_off) {
          *found_off = abs_off;
          *found_disp = disp;
          *found_kind = 1;
          (*matches)++;
        }
        return 1;
      }
    }
    // Near jne/jmp: 0f 85 rel32 (patched: 90 e9 rel32)
    if (k + 6 <= len &&
        ((buf[k] == 0x0f && buf[k + 1] == 0x85) || (buf[k] == 0x90 && buf[k + 1] == 0xe9))) {
      int32_t rel = (int32_t)((uint32_t)buf[k + 2] | ((uint32_t)buf[k + 3] << 8) |
                              ((uint32_t)buf[k + 4] << 16) | ((uint32_t)buf[k + 5] << 24));
      if (rel >= 0x0a && rel <= 0x400 && (k + 6 + (size_t)rel) >= past_pos) {
        size_t abs_off = chunk_off + k;
        if (*matches == 0 || *found_off != abs_off) {
          *found_off = abs_off;
          *found_disp = 0;
          *found_kind = 2;
          (*matches)++;
        }
        return 1;
      }
    }
    if (k == k_min) break;
  }
  return 0;
}

static void scan_gate_chunk(const unsigned char *buf, size_t len, size_t chunk_off,
                            size_t *found_off, unsigned char *found_disp,
                            int *found_kind, int *matches) {
  if (len < 24) return;
  for (size_t i = 8; i + 16 <= len; i++) {
    if (buf[i] != 0xaf || buf[i + 1] != 0xad || buf[i + 2] != 0x01 || buf[i + 3] != 0x00)
      continue;
    size_t err_pos = 0;
    size_t j_end = (i + 36 <= len - 4) ? (i + 36) : (len - 4);
    for (size_t j = i + 4; j <= j_end; j++) {
      if (buf[j] == 0x21 && buf[j + 1] == 0x10 && buf[j + 2] == 0xfc && buf[j + 3] == 0x80) {
        err_pos = j;
        break;
      }
    }
    if (!err_pos) continue;
    try_match_branch_before(buf, len, chunk_off, i, err_pos + 4,
                            found_off, found_disp, found_kind, matches);
  }
}

static void scan_gate_chunk_broad(const unsigned char *buf, size_t len, size_t chunk_off,
                                  size_t *found_off, unsigned char *found_disp,
                                  int *found_kind, int *matches) {
  if (len < 32) return;
  for (size_t e = 24; e + 10 <= len; e++) {
    if (buf[e] != 0x21 || buf[e + 1] != 0x10 || buf[e + 2] != 0xfc || buf[e + 3] != 0x80)
      continue;
    // Must be immediately followed (within 0..4 B) by unsigned `ja` (0f 87 or 77)
    size_t ja_end = 0;
    for (size_t j = e + 4; j <= e + 8 && j + 2 <= len; j++) {
      if (buf[j] == 0x0f && buf[j + 1] == 0x87 && j + 6 <= len) { ja_end = j + 6; break; }
      if (buf[j] == 0x77) { ja_end = j + 2; break; }
    }
    if (!ja_end) continue;
    // Preceded within 4..24 B by cmp against a plausible SupportCmd threshold (50000..300000)
    size_t cmp_pos = 0;
    size_t c_min = (e > 24) ? (e - 24) : 6;
    if (c_min < 6) c_min = 6;
    for (size_t c = e - 4; c >= c_min; c--) {
      uint32_t imm = (uint32_t)buf[c] | ((uint32_t)buf[c + 1] << 8) |
                     ((uint32_t)buf[c + 2] << 16) | ((uint32_t)buf[c + 3] << 24);
      if (imm >= 50000u && imm <= 300000u) {
        int is_cmp = 0;
        if (buf[c - 1] == 0x3d) is_cmp = 1; // cmp eax, imm32
        else if (buf[c - 2] == 0x81 && (buf[c - 1] & 0x38) == 0x38) is_cmp = 1; // cmp r32/[reg], imm32
        else if (buf[c - 3] == 0x81 && (buf[c - 2] & 0x38) == 0x38) is_cmp = 1; // cmp [reg+disp8], imm32
        else if (buf[c - 6] == 0x81 && (buf[c - 5] & 0x38) == 0x38) is_cmp = 1; // cmp [reg+disp32], imm32
        if (is_cmp) { cmp_pos = c; break; }
      }
      if (c == c_min) break;
    }
    if (!cmp_pos) continue;
    try_match_branch_before(buf, len, chunk_off, cmp_pos, ja_end,
                            found_off, found_disp, found_kind, matches);
  }
}

static pid_t g_gate_pid = -1;
static uintptr_t g_gate_base = 0;
static size_t g_gate_text_sz = 0;
static size_t g_gate_off = 0;
static unsigned char g_gate_disp = 0;
static int g_gate_kind = 0; // 1=short (75->eb), 2=near (0f 85->90 e9)
static int g_gate_mode = 0; // 0=none, 1=exact-1340, 2=pattern, 3=pattern-v2
static pid_t g_miss_logged_pid = -1;

static int resolve_gate_in_seg(pid_t pid, uintptr_t base, size_t text_sz,
                               size_t *off_out, unsigned char *disp_out,
                               int *kind_out, int *mode_out, int *matches_out) {
  if (matches_out) *matches_out = 0;
  // Fast path: known 13.40/13.60 offset & bytes (handles both 2-byte and legacy 6-byte patch)
  if (text_sz == MAIN_TEXT_SIZE_1340 && OFF_GATE_1340 + 6 <= text_sz) {
    unsigned char b[6] = {0};
    if (read_mem(pid, base + OFF_GATE_1340, b, 6) == 0 &&
        (!memcmp(b, GATE_ORIG_1340, 6) ||
         !memcmp(b, GATE_PATCH_1340, 6) ||
         (b[0] == 0xeb && b[1] == 0x1f && !memcmp(b + 2, GATE_ORIG_1340 + 2, 4)))) {
      if (matches_out) *matches_out = 1;
      *off_out = (size_t)OFF_GATE_1340;
      *disp_out = 0x1f;
      *kind_out = 1;
      *mode_out = 1;
      return 0;
    }
  }
  // General multi-firmware scan across segment in 256 KiB chunks with 128-byte overlap
  const size_t chunk_sz = 262144;
  const size_t overlap = 128;
  unsigned char *buf = (unsigned char *)malloc(chunk_sz + overlap);
  if (!buf) return -1;
  size_t found_off = 0, b_off = 0;
  unsigned char found_disp = 0, b_disp = 0;
  int found_kind = 0, b_kind = 0;
  int matches = 0, b_matches = 0;
  for (size_t off = 0; off < text_sz; off += chunk_sz) {
    size_t read_off = (off >= overlap) ? (off - overlap) : 0;
    size_t want = (off + chunk_sz <= text_sz) ? (off + chunk_sz - read_off) : (text_sz - read_off);
    if (want > chunk_sz + overlap) want = chunk_sz + overlap;
    if (read_mem(pid, base + read_off, buf, want) != 0) continue;
    scan_gate_chunk(buf, want, read_off, &found_off, &found_disp, &found_kind, &matches);
    scan_gate_chunk_broad(buf, want, read_off, &b_off, &b_disp, &b_kind, &b_matches);
  }
  free(buf);
  if (matches == 1) {
    if (matches_out) *matches_out = 1;
    *off_out = found_off;
    *disp_out = found_disp;
    *kind_out = found_kind;
    *mode_out = 2;
    return 0;
  }
  if (matches > 1) {
    if (matches_out) *matches_out = matches;
    return -2;
  }
  if (b_matches == 1) {
    if (matches_out) *matches_out = 1;
    *off_out = b_off;
    *disp_out = b_disp;
    *kind_out = b_kind;
    *mode_out = 3;
    return 0;
  }
  if (matches_out) *matches_out = b_matches;
  return (b_matches > 1) ? -2 : -1;
}

static int resolve_gate_segs(pid_t pid, const struct exec_seg *segs, int nsegs,
                             uintptr_t *base_out, size_t *size_out,
                             size_t *off_out, unsigned char *disp_out,
                             int *kind_out, int *mode_out) {
  if (g_gate_mode && g_gate_pid == pid) {
    for (int i = 0; i < nsegs; i++) {
      if (segs[i].base == g_gate_base && segs[i].size == g_gate_text_sz) {
        *base_out = g_gate_base;
        *size_out = g_gate_text_sz;
        *off_out = g_gate_off;
        *disp_out = g_gate_disp;
        *kind_out = g_gate_kind;
        *mode_out = g_gate_mode;
        return 0;
      }
    }
    g_gate_mode = 0;
  }

  for (int i = 0; i < nsegs; i++) {
    size_t off = 0;
    unsigned char disp = 0;
    int kind = 0;
    int mode = 0;
    int matches = 0;
    int rc = resolve_gate_in_seg(pid, segs[i].base, segs[i].size, &off, &disp, &kind, &mode, &matches);
    if (rc == 0) {
      g_gate_pid = pid;
      g_gate_base = segs[i].base;
      g_gate_text_sz = segs[i].size;
      g_gate_off = off;
      g_gate_disp = disp;
      g_gate_kind = kind;
      g_gate_mode = mode;
      logmsg("scan: unique gate located in seg[%d] base=0x%llx size=0x%zx prot=%d at +0x%zx (disp=0x%02x, kind=%d, mode=%d)\n",
             i, (unsigned long long)segs[i].base, segs[i].size, segs[i].prot,
             off, (unsigned)disp, kind, mode);
      *base_out = segs[i].base;
      *size_out = segs[i].size;
      *off_out = off;
      *disp_out = disp;
      *kind_out = kind;
      *mode_out = mode;
      return 0;
    }
    if (rc == -2) {
      logmsg("scan: ambiguous matches=%d in seg[%d] base=0x%llx size=0x%zx; aborting safely\n",
             matches, i, (unsigned long long)segs[i].base, segs[i].size);
      return -2;
    }
  }

  if (g_miss_logged_pid != pid) {
    g_miss_logged_pid = pid;
    logmsg("scan: no gate match across %d executable segments of %s (pid=%d)\n",
           nsegs, RP_COMM, (int)pid);
    for (int i = 0; i < nsegs && i < 8; i++) {
      logmsg("  seg[%d]: base=0x%llx size=0x%zx prot=%d\n",
             i, (unsigned long long)segs[i].base, segs[i].size, segs[i].prot);
    }
  }
  return -1;
}

struct patch_state {
  pid_t pid; uintptr_t base; size_t text_sz; size_t gate_off;
  unsigned char disp; int gate_kind; int scan_mode; int exec_segs;
  int found; int gate_found; int patched; int orig; int legacy6;
  char bytes[32];
};
static void get_patch_state(struct patch_state *st) {
  memset(st, 0, sizeof(*st));
  st->pid = find_proc_pid(RP_COMM);
  if (st->pid < 0) return;
  struct exec_seg segs[MAX_EXEC_SEGS];
  int nsegs = proc_list_exec_segs(st->pid, segs, MAX_EXEC_SEGS);
  st->exec_segs = nsegs;
  if (nsegs <= 0) return;
  st->found = 1;
  st->base = segs[0].base;
  st->text_sz = segs[0].size;
  if (resolve_gate_segs(st->pid, segs, nsegs, &st->base, &st->text_sz,
                        &st->gate_off, &st->disp, &st->gate_kind, &st->scan_mode) != 0) return;
  st->gate_found = 1;
  unsigned char b[6] = {0};
  if (read_mem(st->pid, st->base + st->gate_off, b, 6) != 0) return;
  for (int i = 0; i < 6; i++) snprintf(st->bytes + i * 2, 3, "%02x", b[i]);
  if (st->gate_kind == 2) {
    st->orig = (b[0] == 0x0f && b[1] == 0x85);
    st->patched = (b[0] == 0x90 && b[1] == 0xe9);
  } else {
    st->orig = (b[0] == 0x75 && b[1] == st->disp);
    st->patched = (b[0] == 0xeb && b[1] == st->disp);
  }
  st->legacy6 = (st->scan_mode == 1 && !memcmp(b, GATE_PATCH_1340, 6));
}
static int apply_patch(int *was_already) {
  struct patch_state st;
  if (was_already) *was_already = 0;
  get_patch_state(&st);
  if (!st.found) { logmsg("patch: %s not found\n", RP_COMM); return -1; }
  if (!st.gate_found) { logmsg("patch: SupportCmd gate not matched on this firmware\n"); return -2; }
  if (st.patched) { if (was_already) *was_already = 1; return 0; }
  if (!st.orig) {
    logmsg("patch: unexpected gate bytes %s at 0x%llx\n",
           st.bytes, (unsigned long long)(st.base + st.gate_off));
    return -2;
  }
  unsigned char patch2[2];
  if (st.gate_kind == 2) { patch2[0] = 0x90; patch2[1] = 0xe9; }
  else { patch2[0] = 0xeb; patch2[1] = st.disp; }
  if (write_mem(st.pid, st.base + st.gate_off, patch2, 2) != 0) { logmsg("patch: write failed\n"); return -3; }
  unsigned char chk[2] = {0};
  if (read_mem(st.pid, st.base + st.gate_off, chk, 2) != 0 || memcmp(chk, patch2, 2)) {
    logmsg("patch: verify failed\n");
    return -4;
  }
  logmsg("patch: applied at 0x%llx (+0x%zx, kind=%d, disp=0x%02x, pid %d)\n",
         (unsigned long long)(st.base + st.gate_off), st.gate_off, st.gate_kind, (unsigned)st.disp, (int)st.pid);
  return 0;
}
static int undo_patch(void) {
  struct patch_state st;
  get_patch_state(&st);
  if (!st.found || !st.gate_found) return -1;
  if (st.orig) return 0;
  if (!st.patched) return -2;
  if (st.legacy6) {
    if (write_mem(st.pid, st.base + st.gate_off, GATE_ORIG_1340, 6) != 0) return -3;
  } else {
    unsigned char orig2[2];
    if (st.gate_kind == 2) { orig2[0] = 0x0f; orig2[1] = 0x85; }
    else { orig2[0] = 0x75; orig2[1] = st.disp; }
    if (write_mem(st.pid, st.base + st.gate_off, orig2, 2) != 0) return -3;
  }
  logmsg("patch: reverted at +0x%zx\n", st.gate_off);
  return 0;
}

// ------------------------------------------------------------------ NVS record
struct nvs_state {
  int slot;            // 1..32 (0 = none/bad)
  int found;           // read ok
  uint32_t uid;        // +0x100 (SceUserServiceUserId)
  uint32_t key;        // +0x200
  uint32_t type;       // +0x400
  unsigned char rpkey[16]; // +0x300
  int read_ok;
};
static int uid_valid(uint32_t u) {
  return u != 0u && u != 0xffffffffu;
}
static int read_slot(int slot, struct nvs_state *st) {
  memset(st, 0, sizeof(*st));
  st->slot = slot;
  st->uid = 0xffffffffu;
  uint64_t base = NVS_BANK + ((uint64_t)slot << 16);
  uint32_t u = 0xffffffffu, k = 0, t = 0;
  unsigned char rp[16] = {0};
  if (nvs_read_dword(NVS_BANK + NVS_OFF_KEY + ((uint64_t)slot << 16), &k) != 0) return -1;
  if (nvs_read_dword(NVS_BANK + NVS_OFF_TYPE + ((uint64_t)slot << 16), &t) != 0) return -1;
  if (nvs_read_blob16(NVS_BANK + NVS_OFF_RPK + ((uint64_t)slot << 16), rp) != 0) return -1;
  nvs_read_dword(NVS_BANK + NVS_OFF_UID + ((uint64_t)slot << 16), &u);
  (void)base;
  st->uid = u; st->key = k; st->type = t; memcpy(st->rpkey, rp, 16);
  st->found = 1; st->read_ok = 1;
  return 0;
}
static int resolve_uid_from_user_home(uint32_t *out) {
  DIR *d = opendir("/user/home");
  if (!d) return -1;
  uint32_t best = 0;
  struct dirent *de;
  while ((de = readdir(d)) != NULL) {
    const char *nm = de->d_name;
    if (strlen(nm) != 8) continue;
    int ok = 1;
    for (int i = 0; i < 8; i++) if (hexval((unsigned char)nm[i]) < 0) { ok = 0; break; }
    if (!ok) continue;
    uint32_t v = (uint32_t)strtoul(nm, NULL, 16);
    if (!uid_valid(v)) continue;
    if (!best || (best < 0x10000000u && v >= 0x10000000u)) best = v;
  }
  closedir(d);
  if (!best) return -1;
  *out = best;
  return 0;
}
static int resolve_ps5_user_id(uint32_t *out, const char **src_out) {
  ensure_user_service_init();
  int32_t u = -1;
  if (sceUserServiceGetForegroundUser(&u) == 0 && uid_valid((uint32_t)u)) {
    *out = (uint32_t)u;
    if (src_out) *src_out = "foreground";
    return 0;
  }
  u = -1;
  if (sceUserServiceGetInitialUser(&u) == 0 && uid_valid((uint32_t)u)) {
    *out = (uint32_t)u;
    if (src_out) *src_out = "initial";
    return 0;
  }
  int32_t list[16];
  for (int i = 0; i < 16; i++) list[i] = -1;
  if (sceUserServiceGetLoginUserIdList(list) == 0) {
    for (int i = 0; i < 16; i++) {
      if (uid_valid((uint32_t)list[i])) {
        *out = (uint32_t)list[i];
        if (src_out) *src_out = "login_list";
        return 0;
      }
    }
  }
  for (int s = 1; s <= NVS_SLOTS; s++) {
    uint32_t su = 0xffffffffu;
    if (nvs_read_dword(NVS_BANK + NVS_OFF_UID + ((uint64_t)s << 16), &su) == 0 && uid_valid(su)) {
      *out = su;
      if (src_out) *src_out = "nvs_other";
      return 0;
    }
  }
  uint32_t hu = 0;
  if (resolve_uid_from_user_home(&hu) == 0) {
    *out = hu;
    if (src_out) *src_out = "user_home";
    return 0;
  }
  return -1;
}
static int heal_slot_uid(int slot) {
  if (slot < 1 || slot > NVS_SLOTS) return -1;
  uint64_t sb = NVS_BANK + ((uint64_t)slot << 16);
  uint32_t cur = 0xffffffffu;
  if (nvs_read_dword(sb + NVS_OFF_UID, &cur) == 0 && uid_valid(cur)) return 0;
  uint32_t uid = 0;
  const char *src = "none";
  if (resolve_ps5_user_id(&uid, &src) != 0) {
    logmsg("nvs: slot %d user_id missing and could not resolve active PS5 user\n", slot);
    return -1;
  }
  if (nvs_write_dword(sb + NVS_OFF_UID, uid) != 0) {
    logmsg("nvs: slot %d failed to write user_id=0x%08x\n", slot, uid);
    return -1;
  }
  logmsg("nvs: slot %d user_id=0x%08x (src=%s)\n", slot, uid, src);
  return 0;
}
// Returns slot (1..32) with valid type==7 if any; otherwise first empty slot
// (accepting both 0xffffffff and 0x00000000 initialization); 0 if none.
static int detect_dwc_slot(int *is_existing) {
  int empty_both = 0;
  int empty_key = 0;
  if (is_existing) *is_existing = 0;
  for (int s = 1; s <= NVS_SLOTS; s++) {
    uint32_t k = 0, t = 0;
    if (nvs_read_dword(NVS_BANK + NVS_OFF_KEY + ((uint64_t)s << 16), &k) != 0) continue;
    if (nvs_read_dword(NVS_BANK + NVS_OFF_TYPE + ((uint64_t)s << 16), &t) != 0) continue;
    if (t == 7 && k != 0u && k != 0xffffffffu) { if (is_existing) *is_existing = 1; return s; }
    int k_empty = (k == 0xffffffffu || k == 0u);
    int t_empty = (t == 0xffffffffu || t == 0u);
    if (!empty_both && k_empty && t_empty) empty_both = s;
    if (!empty_key && k_empty) empty_key = s;
  }
  return empty_both ? empty_both : empty_key;
}

// Parse registkey string into the dword stored in the PS5 record.
// Accepts:
//   - 8-char hex string as stored in the Portal's data.bin, e.g. "a1b2c3d4" -> 0xa1b2c3d4
//   - 16 hex chars that hex-decode to such an 8-char string, e.g. "6131623263336434"
static int parse_registkey(const char *in, uint32_t *out) {
  char buf[32]; int n = 0;
  for (const char *p = in; p && *p && n < (int)sizeof(buf) - 1; p++)
    if (!isspace((unsigned char)*p) && *p != ':' && *p != '-') buf[n++] = *p;
  buf[n] = 0;
  char s8[9] = {0};
  if (n == 8) memcpy(s8, buf, 8);
  else if (n == 16) {
    unsigned char b[8];
    if (hexdecode_local(buf, b, 8) != 8) return -1;
    memcpy(s8, b, 8);
  } else return -1;
  s8[8] = 0;
  for (int i = 0; i < 8; i++) if (hexval((unsigned char)s8[i]) < 0) return -1;
  *out = (uint32_t)strtoul(s8, NULL, 16);
  return 0;
}
static int parse_rpkey(const char *in, unsigned char out[16]) {
  unsigned char b[16];
  int n = hexdecode_local(in, b, 16);
  if (n != 16) return -1;
  memcpy(out, b, 16);
  return 0;
}

// Write uid/key/rpkey/type into slot. If slot<=0, auto-detect. Returns slot or -1.
static int apply_nvs(uint32_t registkey, const unsigned char rpkey[16], int slot_req) {
  int slot = slot_req;
  if (slot <= 0) {
    int existing = 0;
    slot = detect_dwc_slot(&existing);
    if (slot == 0) return -1;
  }
  if (slot < 1 || slot > NVS_SLOTS) return -1;
  uint64_t sb = NVS_BANK + ((uint64_t)slot << 16);
  heal_slot_uid(slot);
  if (nvs_write_dword(sb + NVS_OFF_KEY, registkey) != 0) return -1;
  if (nvs_write_blob16(sb + NVS_OFF_RPK, rpkey) != 0) return -1;
  if (nvs_write_dword(sb + NVS_OFF_TYPE, 7) != 0) return -1;
  logmsg("nvs: slot %d key=0x%08x rpkey=%02x%02x.. type=7\n", slot, registkey, rpkey[0], rpkey[1]);
  return slot;
}
static void heal_existing_dwc_slot_uid(void) {
  int existing = 0;
  int slot = detect_dwc_slot(&existing);
  if (slot > 0 && existing) heal_slot_uid(slot);
}

// ------------------------------------------------------------------ console identity (DDP + fallbacks)
// We want the same host-id/host-name that the PS5 announces over DDP, because
// those are what the Portal sees when it searches for the console:
//   HTTP/1.1 200 Ok
//   host-id:AABBCCDDEEFF
//   host-type:PS5
//   host-name:PS5-001
//   ...
// Primary source: send a DDP "SRCH" to the local DDP responder (SceRemotePlay,
// UDP 9302) and parse its answer. Fallbacks: getifaddrs() for a MAC and
// gethostname() for the console name.
struct console_ident {
  int valid;
  char name[128];
  char mac[13];          // 12 lowercase hex chars
  char name_src[16];
  char mac_src[16];
  char iface[32];
};
static struct console_ident g_ident;

static int hexchar_ok(int c) {
  return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}
static int norm_mac_str(const char *in, char out[13]) {
  int n = 0;
  for (const char *p = in; p && *p && n < 12; p++) {
    if (*p == ':' || *p == '-' || *p == ' ') continue;
    if (!hexchar_ok((unsigned char)*p)) return -1;
    out[n++] = (char)tolower((unsigned char)*p);
  }
  if (n != 12) return -1;
  out[12] = 0;
  return 0;
}
static void sanitize_name(const char *in, char *out, size_t outsz) {
  size_t o = 0;
  if (!outsz) return;
  for (const unsigned char *p = (const unsigned char *)in; p && *p && o + 1 < outsz; p++) {
    unsigned char c = *p;
    if (c < 0x20 || c == 0x7f) continue;
    if (c == '"' || c == '\\') continue;
    out[o++] = (char)c;
  }
  out[o] = 0;
  while (o > 0 && out[o - 1] == ' ') out[--o] = 0;
}
static int extract_hdr(const char *buf, const char *key, char *out, size_t outsz) {
  const char *p = strstr(buf, key);
  if (!p) return -1;
  p += strlen(key);
  while (*p == ' ' || *p == '\t') p++;
  size_t o = 0;
  while (*p && *p != '\r' && *p != '\n' && o + 1 < outsz) out[o++] = *p++;
  out[o] = 0;
  return o > 0 ? 0 : -1;
}
static int ddp_get_ident(char *name, size_t namesz, char *mac, size_t macsz) {
  static const char q[] = "SRCH * HTTP/1.1\r\ndevice-discovery-protocol-version:00030010\r\n\r\n";
  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) return -1;
  int one = 1;
  setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &one, sizeof(one));
  struct timeval tv; tv.tv_sec = 0; tv.tv_usec = 250000;
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  int got_name = 0, got_mac = 0;
  for (int attempt = 0; attempt < 2 && !(got_name && got_mac); attempt++) {
    struct sockaddr_in dst; memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET; dst.sin_port = htons(9302);
    dst.sin_addr.s_addr = attempt == 0 ? htonl(INADDR_LOOPBACK) : htonl(INADDR_BROADCAST);
    sendto(fd, q, sizeof(q) - 1, 0, (struct sockaddr *)&dst, sizeof(dst));
    char buf[1024];
    for (int tries = 0; tries < 2; tries++) {
      ssize_t n = recvfrom(fd, buf, sizeof(buf) - 1, 0, NULL, NULL);
      if (n <= 0) break;
      buf[n] = 0;
      if (!strstr(buf, "HTTP/1.1 200")) continue;
      char v[160];
      if (!got_name && extract_hdr(buf, "host-name:", v, sizeof(v)) == 0) {
        char tmp[128]; sanitize_name(v, tmp, sizeof(tmp));
        if (tmp[0]) { snprintf(name, namesz, "%s", tmp); got_name = 1; snprintf(g_ident.name_src, sizeof(g_ident.name_src), "ddp"); }
      }
      if (!got_mac && extract_hdr(buf, "host-id:", v, sizeof(v)) == 0) {
        char m[13];
        if (norm_mac_str(v, m) == 0) { snprintf(mac, macsz, "%s", m); got_mac = 1; snprintf(g_ident.mac_src, sizeof(g_ident.mac_src), "ddp"); }
      }
      if (got_name && got_mac) break;
    }
  }
  close(fd);
  return (got_name || got_mac) ? 0 : -1;
}
static void ifaddrs_mac(char *out_mac, size_t outsz, char *out_if, size_t ifsz) {
  struct ifaddrs *ifa0 = NULL, *ifa;
  if (getifaddrs(&ifa0) != 0) return;
  char best_if[32] = {0};
  for (ifa = ifa0; ifa; ifa = ifa->ifa_next) {
    if (!ifa->ifa_addr) continue;
    if (ifa->ifa_addr->sa_family == AF_INET) {
      struct sockaddr_in *sin = (struct sockaddr_in *)ifa->ifa_addr;
      if ((ntohl(sin->sin_addr.s_addr) >> 24) == 127) continue;
      snprintf(best_if, sizeof(best_if), "%s", ifa->ifa_name ? ifa->ifa_name : "");
      break;
    }
  }
  int best_score = -1;
  for (ifa = ifa0; ifa; ifa = ifa->ifa_next) {
    if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_LINK) continue;
    struct sockaddr_dl *sdl = (struct sockaddr_dl *)ifa->ifa_addr;
    if (sdl->sdl_alen != 6) continue;
    const unsigned char *ll = (const unsigned char *)LLADDR(sdl);
    char mac[13]; static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < 6; i++) { mac[i * 2] = hx[ll[i] >> 4]; mac[i * 2 + 1] = hx[ll[i] & 15]; }
    mac[12] = 0;
    int score = 0;
    if (ifa->ifa_name && best_if[0] && !strcmp(ifa->ifa_name, best_if)) score = 3;
    else if (ifa->ifa_name && (!strcmp(ifa->ifa_name, "eth0") || !strcmp(ifa->ifa_name, "wlan0") || !strcmp(ifa->ifa_name, "wlan1"))) score = 2;
    else if (ifa->ifa_name && strcmp(ifa->ifa_name, "lo0")) score = 1;
    if (score > best_score) {
      best_score = score;
      snprintf(out_mac, outsz, "%s", mac);
      snprintf(out_if, ifsz, "%s", ifa->ifa_name ? ifa->ifa_name : "");
    }
  }
  freeifaddrs(ifa0);
}
static time_t g_ident_last_try = 0;
static void ensure_identity(int refresh) {
  if (g_ident.valid && !refresh) {
    if (!strcmp(g_ident.mac_src, "ddp") && !strcmp(g_ident.name_src, "ddp")) return;
    time_t now = time(NULL);
    if (now != (time_t)-1 && g_ident_last_try != 0 && (now - g_ident_last_try) < 3) return;
  }
  g_ident_last_try = time(NULL);
  struct console_ident prev = g_ident;
  memset(&g_ident, 0, sizeof(g_ident));
  ddp_get_ident(g_ident.name, sizeof(g_ident.name), g_ident.mac, sizeof(g_ident.mac));
  if (!g_ident.name[0]) {
    char hn[128] = {0};
    if (gethostname(hn, sizeof(hn) - 1) == 0 && hn[0]) {
      sanitize_name(hn, g_ident.name, sizeof(g_ident.name));
      if (g_ident.name[0]) snprintf(g_ident.name_src, sizeof(g_ident.name_src), "hostname");
    }
  }
  if (!g_ident.name[0]) {
    snprintf(g_ident.name, sizeof(g_ident.name), "PS5");
    snprintf(g_ident.name_src, sizeof(g_ident.name_src), "default");
  }
  if (!g_ident.mac[0]) {
    ifaddrs_mac(g_ident.mac, sizeof(g_ident.mac), g_ident.iface, sizeof(g_ident.iface));
    if (g_ident.mac[0]) snprintf(g_ident.mac_src, sizeof(g_ident.mac_src), "ifaddrs");
    else { snprintf(g_ident.mac, sizeof(g_ident.mac), "000000000000"); snprintf(g_ident.mac_src, sizeof(g_ident.mac_src), "default"); }
  }
  g_ident.valid = 1;
  if (!prev.valid || strcmp(prev.name, g_ident.name) || strcmp(prev.mac, g_ident.mac) ||
      strcmp(prev.name_src, g_ident.name_src) || strcmp(prev.mac_src, g_ident.mac_src)) {
    logmsg("identity: name='%s'(%s) mac=%s(%s%s%s)\n", g_ident.name, g_ident.name_src,
           g_ident.mac, g_ident.mac_src, g_ident.iface[0] ? "/" : "", g_ident.iface);
  }
}

// ------------------------------------------------------------------ data.bin generator
// Builds the 643-byte Qmaster files/data.bin TLV (verified against
// libremoteplay.so 7.3.0):
//   tag1 (0x1a2 B): AP-Bssid "12345", AP-Name "PS5", PS5-Mac 12 hex,
//                   PS5-RegistKey 8 ASCII hex, PS5-Nickname, RP-KeyType 2,
//                   RP-Key 16 B, DUID 64 ASCII.
//   tags 2..11: defaults; end marker 0xffffffff 0.
// Default DUID (64 chars, printable): "00000007000b0070" + MAC(12 hex, upper)
// + "0000" + 32 zeros. Can be overridden with ?duid= (64 printable chars).
static void build_duid(const char *mac, char out[65]) {
  char m[13];
  for (int i = 0; i < 12; i++) {
    char c = (mac && mac[i]) ? mac[i] : '0';
    if (c >= 'a' && c <= 'f') c = (char)(c - 'a' + 'A');
    m[i] = c;
  }
  m[12] = 0;
  memset(out, '0', 64);
  out[64] = 0;
  memcpy(out, "00000007000b0070", 16);
  memcpy(out + 16, m, 12);
}
static void put_u32le(unsigned char **pp, uint32_t v) {
  unsigned char *p = *pp;
  p[0] = (unsigned char)(v & 255);
  p[1] = (unsigned char)((v >> 8) & 255);
  p[2] = (unsigned char)((v >> 16) & 255);
  p[3] = (unsigned char)((v >> 24) & 255);
  *pp = p + 4;
}
static size_t build_data_bin(unsigned char out[0x283], const char *name, const char *mac,
                             uint32_t registkey, const unsigned char rpkey[16],
                             const char duid[64]) {
  unsigned char *p = out;
  put_u32le(&p, 1); put_u32le(&p, 0x1a2);
  unsigned char *t1 = p; p += 0x1a2; memset(t1, 0, 0x1a2);
  memcpy(t1 + 0x21, "12345", 5);
  memcpy(t1 + 0x82, "PS5", 3);
  for (int i = 0; i < 12; i++) {
    char c = (mac && mac[i]) ? mac[i] : '0';
    if (c >= 'A' && c <= 'F') c = (char)(c - 'A' + 'a');
    t1[0xbf + i] = (unsigned char)c;
  }
  char rks[9];
  snprintf(rks, sizeof(rks), "%08x", registkey);
  memcpy(t1 + 0xcb, rks, 8);
  size_t nl = name ? strlen(name) : 0;
  if (nl > 0x7c) nl = 0x7c;
  if (nl) memcpy(t1 + 0xd3, name, nl);
  t1[0x150] = 2;
  memcpy(t1 + 0x151, rpkey, 16);
  memcpy(t1 + 0x161, duid, 64);
  put_u32le(&p, 2); put_u32le(&p, 1); *p++ = 0;
  put_u32le(&p, 3); put_u32le(&p, 8); put_u32le(&p, 1); put_u32le(&p, 1);
  put_u32le(&p, 4); put_u32le(&p, 0xc); put_u32le(&p, 0); put_u32le(&p, 2); put_u32le(&p, 1);
  put_u32le(&p, 5); put_u32le(&p, 4); put_u32le(&p, 1);
  put_u32le(&p, 6); put_u32le(&p, 0x34); memset(p, 0, 0x34); p += 0x34;
  put_u32le(&p, 7); put_u32le(&p, 8); put_u32le(&p, 0); put_u32le(&p, 0);
  put_u32le(&p, 8); put_u32le(&p, 0x10); put_u32le(&p, 3000); put_u32le(&p, 3000); put_u32le(&p, 3000); put_u32le(&p, 0);
  put_u32le(&p, 9); put_u32le(&p, 8); put_u32le(&p, 0); put_u32le(&p, 0);
  put_u32le(&p, 10); put_u32le(&p, 4); put_u32le(&p, 0);
  put_u32le(&p, 11); put_u32le(&p, 0x10); memset(p, 0, 0x10); p += 0x10;
  put_u32le(&p, 0xffffffffu); put_u32le(&p, 0);
  return (size_t)(p - out);
}
static int rand_bytes(unsigned char *out, size_t n) {
  int fd = open("/dev/urandom", O_RDONLY);
  if (fd >= 0) {
    size_t got = 0;
    while (got < n) {
      ssize_t r = read(fd, out + got, n - got);
      if (r <= 0) break;
      got += (size_t)r;
    }
    close(fd);
    if (got == n) return 0;
  }
  uint64_t s = (uint64_t)time(NULL) ^ ((uint64_t)getpid() << 16) ^ (uint64_t)(uintptr_t)out ^ (uint64_t)clock();
  for (size_t i = 0; i < n; i++) {
    s = s * 6364136223846793005ULL + 1442695040888963407ULL;
    out[i] = (unsigned char)(s >> 33);
  }
  return 0;
}
static int gen_keys(uint32_t *key, unsigned char rpkey[16]) {
  for (int t = 0; t < 8; t++) {
    unsigned char b[4];
    rand_bytes(b, 4);
    uint32_t k = ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) | ((uint32_t)b[2] << 8) | b[3];
    if (k != 0 && k != 0xffffffffu) { *key = k; break; }
    if (t == 7) *key = 0x5a17c3e9u;
  }
  rand_bytes(rpkey, 16);
  int nz = 0;
  for (int i = 0; i < 16; i++) if (rpkey[i]) nz = 1;
  if (!nz) rpkey[0] = 1;
  return 0;
}
// Resolve DWC keys from the NVS DWC slot, or generate + write new ones if absent.
static int ensure_dwc_keys(uint32_t *key, unsigned char rpkey[16], int *slot_out) {
  int existing = 0;
  int slot = detect_dwc_slot(&existing);
  struct nvs_state st;
  if (slot > 0 && existing && read_slot(slot, &st) == 0 && st.type == 7) {
    heal_slot_uid(slot);
    *key = st.key;
    memcpy(rpkey, st.rpkey, 16);
    if (slot_out) *slot_out = slot;
    return 0;
  }
  gen_keys(key, rpkey);
  slot = apply_nvs(*key, rpkey, 0);
  if (slot <= 0) return -1;
  int was = 0;
  apply_patch(&was);
  logmsg("generated new DWC keys: slot=%d registkey=%08x\n", slot, *key);
  if (slot_out) *slot_out = slot;
  return 0;
}

// ------------------------------------------------------------------ status JSON
static void add_status_json(struct sbuf *b) {
  struct patch_state ps;
  get_patch_state(&ps);
  const char *scan_s = ps.scan_mode == 1 ? "exact" : (ps.scan_mode == 2 ? "pattern" : (ps.scan_mode == 3 ? "pattern-v2" : "none"));
  sb_addf(b, "{\"ok\":true,\"pid\":%d,\"base\":\"0x%llx\",\"text_size\":\"0x%zx\",\"exec_segs\":%d,\"gate_off\":\"0x%zx\",\"gate_scan\":\"%s\",\"found\":%s,\"patched\":%s,\"orig\":%s,\"gate\":\"%s\"",
          (int)ps.pid, (unsigned long long)ps.base, ps.text_sz, ps.exec_segs, ps.gate_off, scan_s,
          ps.found ? "true" : "false", ps.patched ? "true" : "false",
          ps.orig ? "true" : "false", ps.bytes);
  // NVS: report the DWC (type 7) slot if any, else the first empty slot
  int existing = 0;
  int slot = detect_dwc_slot(&existing);
  struct nvs_state st;
  if (slot > 0 && read_slot(slot, &st) == 0) {
    sb_addf(b, ",\"slot\":%d,\"slot_dwc\":%s,\"user_id\":\"0x%08x\",\"registkey\":\"0x%08x\",\"type\":%u,\"rpkey\":\"",
            slot, existing ? "true" : "false", st.uid, st.key, st.type);
    sb_add_hex(b, st.rpkey, 16);
    sb_addf(b, "\"");
  } else {
    sb_addf(b, ",\"slot\":0,\"slot_dwc\":false");
  }
  ensure_identity(0);
  char duid[65];
  build_duid(g_ident.mac, duid);
  char lan_ip[INET_ADDRSTRLEN] = {0};
  get_local_ipv4(lan_ip, sizeof(lan_ip));
  sb_addf(b, ",\"name\":\"%s\",\"name_src\":\"%s\",\"mac\":\"%s\",\"mac_src\":\"%s\",\"duid\":\"%s\",\"ip\":\"%s\",\"port\":%u,\"open_browser\":%s",
          g_ident.name, g_ident.name_src, g_ident.mac, g_ident.mac_src, duid,
          lan_ip, (unsigned)g_port, g_open_browser ? "true" : "false");
  sb_addf(b, "}");
}

// ------------------------------------------------------------------ HTML UI
#include "ui_html.h"

// ------------------------------------------------------------------ handlers
static void handle_status(int fd, struct sbuf *b) {
  add_status_json(b);
  send_sbuf(fd, b);
}

static void add_profile_json(struct sbuf *b) {
  ensure_identity(0);
  char duid[65];
  build_duid(g_ident.mac, duid);
  int existing = 0;
  int slot = detect_dwc_slot(&existing);
  struct nvs_state st;
  int have = 0;
  if (slot > 0 && existing && read_slot(slot, &st) == 0 && st.type == 7) have = 1;
  sb_addf(b, "{\"ok\":true,\"name\":\"%s\",\"name_src\":\"%s\",\"mac\":\"%s\",\"mac_src\":\"%s\","
             "\"duid\":\"%s\",\"have_keys\":%s",
          g_ident.name, g_ident.name_src, g_ident.mac, g_ident.mac_src, duid, have ? "true" : "false");
  if (have) {
    sb_addf(b, ",\"slot\":%d,\"registkey\":\"%08x\",\"rpkey\":\"", slot, st.key);
    sb_add_hex(b, st.rpkey, 16);
    sb_addf(b, "\"");
  }
  sb_addf(b, "}");
}

static void handle_profile(int fd, struct sbuf *b) {
  add_profile_json(b);
  send_sbuf(fd, b);
}

static void handle_databin(int fd, const char *q) {
  ensure_identity(0);
  char name[128]; snprintf(name, sizeof(name), "%s", g_ident.name);
  char mac[13]; snprintf(mac, sizeof(mac), "%s", g_ident.mac);
  char duid[65]; build_duid(mac, duid);
  char tmp[256];
  if (get_param(q, "name", tmp, sizeof(tmp)) && tmp[0]) {
    sanitize_name(tmp, name, sizeof(name));
    if (!name[0]) snprintf(name, sizeof(name), "PS5");
  }
  if (get_param(q, "mac", tmp, sizeof(tmp)) && tmp[0]) {
    char m[13];
    if (norm_mac_str(tmp, m) == 0) snprintf(mac, sizeof(mac), "%s", m);
  }
  if (get_param(q, "duid", tmp, sizeof(tmp)) && strlen(tmp) == 64) {
    int ok = 1;
    for (int i = 0; i < 64; i++) {
      unsigned char c = (unsigned char)tmp[i];
      if (c < 0x21 || c > 0x7e) { ok = 0; break; }
    }
    if (ok) memcpy(duid, tmp, 65);
  }
  uint32_t key = 0; unsigned char rpkey[16]; int slot = 0;
  if (ensure_dwc_keys(&key, rpkey, &slot) != 0) {
    send_simple(fd, 400, "text/plain", "failed to prepare NVS record\n");
    return;
  }
  unsigned char bin[0x283];
  size_t n = build_data_bin(bin, name, mac, key, rpkey, duid);
  char hdr[512];
  int hlen = snprintf(hdr, sizeof(hdr),
      "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %zu\r\n"
      "Content-Disposition: attachment; filename=\"data.bin\"\r\n"
      "Connection: close\r\nCache-Control: no-store\r\n\r\n", n);
  send_all(fd, hdr, (size_t)hlen);
  send_all(fd, (const char *)bin, n);
  logmsg("data.bin: sent %zu bytes (name=%s mac=%s duid=%.12s.. slot=%d key=%08x)\n",
         n, name, mac, duid, slot, key);
}

static void handle_gen(int fd, struct sbuf *b, const char *q) {
  uint32_t key = 0; unsigned char rpkey[16];
  gen_keys(&key, rpkey);
  int slot_req = 0; char sls[16];
  if (get_param(q, "slot", sls, sizeof(sls)) && sls[0]) slot_req = (int)strtol(sls, NULL, 0);
  int slot = apply_nvs(key, rpkey, slot_req);
  int was = 0;
  int pr = apply_patch(&was);
  struct patch_state ps;
  get_patch_state(&ps);
  sb_addf(b, "{\"ok\":%s,\"slot\":%d,\"registkey\":\"%08x\",\"rpkey\":\"",
          slot > 0 ? "true" : "false", slot, key);
  sb_add_hex(b, rpkey, 16);
  sb_addf(b, "\",\"patched\":%s,\"patch_rc\":%d}", ps.patched ? "true" : "false", pr);
  send_sbuf(fd, b);
}

static void handle_apply(int fd, struct sbuf *b, const char *q) {
  char rks[64] = {0}, rps[128] = {0}, sls[16] = {0};
  if (!get_param(q, "registkey", rks, sizeof(rks)) || !rks[0] ||
      !get_param(q, "rpkey", rps, sizeof(rps)) || !rps[0]) {
    sb_addf(b, "{\"ok\":false,\"error\":\"registkey and rpkey are required\"}");
    send_sbuf(fd, b);
    return;
  }
  uint32_t key = 0;
  unsigned char rpkey[16];
  if (parse_registkey(rks, &key) != 0) {
    sb_addf(b, "{\"ok\":false,\"error\":\"invalid registkey (expected 8 hex chars, e.g. a1b2c3d4)\"}");
    send_sbuf(fd, b);
    return;
  }
  if (parse_rpkey(rps, rpkey) != 0) {
    sb_addf(b, "{\"ok\":false,\"error\":\"invalid rpkey (expected 32 hex chars)\"}");
    send_sbuf(fd, b);
    return;
  }
  int slot_req = 0;
  if (get_param(q, "slot", sls, sizeof(sls)) && sls[0]) slot_req = (int)strtol(sls, NULL, 0);
  int slot = apply_nvs(key, rpkey, slot_req);
  int was = 0;
  int pr = apply_patch(&was);
  struct patch_state ps;
  get_patch_state(&ps);
  sb_addf(b, "{\"ok\":%s,\"slot\":%d,\"registkey\":\"0x%08x\",\"patched\":%s,\"already_patched\":%s,\"patch_rc\":%d",
          slot > 0 ? "true" : "false", slot, key, ps.patched ? "true" : "false",
          was ? "true" : "false", pr);
  if (slot <= 0 || !ps.patched)
    sb_addf(b, ",\"error\":\"%s\"", slot <= 0 ? "failed to write NVS" : "failed to apply patch (is SceRemotePlay running?)");
  sb_addf(b, "}");
  send_sbuf(fd, b);
}

static void handle_patch(int fd, struct sbuf *b) {
  int was = 0;
  int rc = apply_patch(&was);
  heal_existing_dwc_slot_uid();
  struct patch_state ps;
  get_patch_state(&ps);
  sb_addf(b, "{\"ok\":%s,\"patched\":%s,\"already\":%s,\"rc\":%d,\"pid\":%d,\"base\":\"0x%llx\"",
          ps.patched ? "true" : "false", ps.patched ? "true" : "false", was ? "true" : "false",
          rc, (int)ps.pid, (unsigned long long)ps.base);
  if (!ps.patched) sb_addf(b, ",\"error\":\"%s\"", !ps.found ? "SceRemotePlay not found" : (!ps.gate_found ? "SupportCmd gate pattern not matched on this firmware" : "unexpected gate bytes"));
  sb_addf(b, "}");
  send_sbuf(fd, b);
}

static int save_open_browser_conf(int val) {
  char out[4096];
  size_t olen = 0;
  int replaced = 0;
  FILE *f = fopen(EN_CONF_PATH, "r");
  if (f) {
    char line[256];
    while (fgets(line, sizeof(line), f)) {
      char copy[256];
      snprintf(copy, sizeof(copy), "%s", line);
      char *eq = strchr(copy, '=');
      int is_ob = 0;
      if (eq) {
        *eq = 0;
        char *k = copy;
        while (*k && isspace((unsigned char)*k)) k++;
        char *ke = k + strlen(k);
        while (ke > k && isspace((unsigned char)ke[-1])) *--ke = 0;
        if (!strcmp(k, "open_browser")) is_ob = 1;
      }
      if (is_ob) {
        if (!replaced) {
          int n = snprintf(out + olen, sizeof(out) - olen, "open_browser=%d\n", val ? 1 : 0);
          if (n > 0 && olen + (size_t)n < sizeof(out)) olen += (size_t)n;
          replaced = 1;
        }
      } else {
        size_t ll = strlen(line);
        if (olen + ll < sizeof(out) - 32) {
          memcpy(out + olen, line, ll);
          olen += ll;
        }
      }
    }
    fclose(f);
  }
  if (!replaced) {
    if (olen > 0 && out[olen - 1] != '\n' && olen + 1 < sizeof(out)) out[olen++] = '\n';
    int n = snprintf(out + olen, sizeof(out) - olen, "open_browser=%d\n", val ? 1 : 0);
    if (n > 0 && olen + (size_t)n < sizeof(out)) olen += (size_t)n;
  }
  out[olen] = 0;
  FILE *wf = fopen(EN_CONF_PATH, "w");
  if (!wf) return -1;
  size_t w = fwrite(out, 1, olen, wf);
  fclose(wf);
  return (w == olen) ? 0 : -1;
}

static void handle_config(int fd, struct sbuf *b, const char *q) {
  char obs[16] = {0};
  if (get_param(q, "open_browser", obs, sizeof(obs)) && obs[0]) {
    int v = (!strcmp(obs, "0") || !strcmp(obs, "false")) ? 0 : 1;
    g_open_browser = v;
    int rc = save_open_browser_conf(v);
    logmsg("config: open_browser=%d saved_rc=%d\n", g_open_browser, rc);
    sb_addf(b, "{\"ok\":%s,\"open_browser\":%s}", rc == 0 ? "true" : "false", g_open_browser ? "true" : "false");
    send_sbuf(fd, b);
    return;
  }
  sb_addf(b, "{\"ok\":true,\"open_browser\":%s}", g_open_browser ? "true" : "false");
  send_sbuf(fd, b);
}

static void handle_diag(int fd, struct sbuf *b) {
  struct patch_state ps;
  get_patch_state(&ps);
  const char *scan_s = ps.scan_mode == 1 ? "exact" : (ps.scan_mode == 2 ? "pattern" : (ps.scan_mode == 3 ? "pattern-v2" : "none"));
  const char *kind_s = ps.gate_kind == 1 ? "short" : (ps.gate_kind == 2 ? "near" : "none");
  sb_addf(b, "{\"ok\":true,\"pid\":%d,\"gate_scan\":\"%s\",\"gate_kind\":\"%s\",\"gate_off\":\"0x%zx\",\"patched\":%s,\"exec_segs\":[",
          (int)ps.pid, scan_s, kind_s, ps.gate_off, ps.patched ? "true" : "false");
  struct exec_seg segs[MAX_EXEC_SEGS];
  int nsegs = (ps.pid >= 0) ? proc_list_exec_segs(ps.pid, segs, MAX_EXEC_SEGS) : 0;
  for (int i = 0; i < nsegs && i < 12; i++) {
    sb_addf(b, "%s{\"i\":%d,\"base\":\"0x%llx\",\"size\":\"0x%zx\",\"prot\":%d}",
            i ? "," : "", i, (unsigned long long)segs[i].base, segs[i].size, segs[i].prot);
  }
  sb_addf(b, "],\"hits_80fc1021\":[");
  const size_t chunk_sz = 262144;
  const size_t overlap = 64;
  unsigned char *buf = (nsegs > 0) ? (unsigned char *)malloc(chunk_sz + overlap) : NULL;
  int n80 = 0;
  if (buf) {
    for (int s = 0; s < nsegs && s < 4 && n80 < 16; s++) {
      size_t last_abs = (size_t)-1;
      for (size_t off = 0; off < segs[s].size && n80 < 16; off += chunk_sz) {
        size_t roff = (off >= overlap) ? (off - overlap) : 0;
        size_t want = (off + chunk_sz <= segs[s].size) ? (off + chunk_sz - roff) : (segs[s].size - roff);
        if (want > chunk_sz + overlap) want = chunk_sz + overlap;
        if (read_mem(ps.pid, segs[s].base + roff, buf, want) != 0) continue;
        for (size_t i = 0; i + 4 <= want && n80 < 16; i++) {
          if (buf[i] == 0x21 && buf[i + 1] == 0x10 && buf[i + 2] == 0xfc && buf[i + 3] == 0x80) {
            size_t abs_off = roff + i;
            if (abs_off == last_abs) continue;
            last_abs = abs_off;
            size_t pstart = (i >= 48) ? (i - 48) : 0;
            size_t plen = i - pstart;
            size_t qlen = (i + 4 + 16 <= want) ? 16 : (want - (i + 4));
            sb_addf(b, "%s{\"seg\":%d,\"off\":\"0x%zx\",\"pre\":\"", n80 ? "," : "", s, abs_off);
            sb_add_hex(b, buf + pstart, plen);
            sb_addf(b, "\",\"post\":\"");
            sb_add_hex(b, buf + i + 4, qlen);
            sb_addf(b, "\"}");
            n80++;
          }
        }
      }
    }
    free(buf);
  }
  sb_addf(b, "]}");
  send_sbuf(fd, b);
}

static void handle_undo(int fd, struct sbuf *b) {
  int rc = undo_patch();
  struct patch_state ps;
  get_patch_state(&ps);
  sb_addf(b, "{\"ok\":%s,\"rc\":%d,\"patched\":%s,\"orig\":%s}",
          ps.orig ? "true" : "false", rc, ps.patched ? "true" : "false", ps.orig ? "true" : "false");
  send_sbuf(fd, b);
}

// ------------------------------------------------------------------ HTTP loop
static void handle_client(int c) {
  char req[16384];
  size_t len = 0;
  while (len + 1 < sizeof(req)) {
    ssize_t n = recv(c, req + len, sizeof(req) - 1 - len, 0);
    if (n <= 0) break;
    len += (size_t)n; req[len] = 0;
    if (strstr(req, "\r\n\r\n") || strstr(req, "\n\n")) break;
  }
  if (len == 0) return;
  char method[16] = {0}, target[4096] = {0};
  if (sscanf(req, "%15s %4095s", method, target) != 2) {
    send_simple(c, 400, "text/plain", "bad request\n");
    return;
  }
  if (strncmp(method, "GET", 3) != 0) {
    send_simple(c, 400, "text/plain", "only GET\n");
    return;
  }
  char *q = strchr(target, '?');
  if (q) *q++ = 0;
  struct sbuf b;
  sb_init(&b);
  if (!b.p) { send_simple(c, 400, "text/plain", "oom\n"); return; }

  if (!strcmp(target, "/")) {
    send_simple(c, 200, "text/html; charset=utf-8", g_html);
  } else if (!strcmp(target, "/ping")) {
    send_simple(c, 200, "text/plain", "pong\n");
  } else if (!strcmp(target, "/status")) {
    handle_status(c, &b);
  } else if (!strcmp(target, "/profile")) {
    handle_profile(c, &b);
  } else if (!strcmp(target, "/data.bin")) {
    handle_databin(c, q);
  } else if (!strcmp(target, "/gen")) {
    handle_gen(c, &b, q);
  } else if (!strcmp(target, "/apply")) {
    handle_apply(c, &b, q);
  } else if (!strcmp(target, "/patch")) {
    handle_patch(c, &b);
  } else if (!strcmp(target, "/undo")) {
    handle_undo(c, &b);
  } else if (!strcmp(target, "/config")) {
    handle_config(c, &b, q);
  } else if (!strcmp(target, "/diag")) {
    handle_diag(c, &b);
  } else {
    send_simple(c, 404, "text/plain", "not found\n");
  }
  sb_free(&b);
}

// ------------------------------------------------------------------ config auto-apply
static void auto_config(void) {
  FILE *f = fopen(EN_CONF_PATH, "r");
  if (!f) return;
  char rk[64] = {0}, rp[128] = {0}, slot_s[16] = {0};
  char line[256];
  while (fgets(line, sizeof(line), f)) {
    char *eq = strchr(line, '=');
    if (!eq) continue;
    *eq = 0;
    char *k = line, *v = eq + 1;
    while (*k && isspace((unsigned char)*k)) k++;
    char *ke = k + strlen(k);
    while (ke > k && isspace((unsigned char)ke[-1])) *--ke = 0;
    while (*v && isspace((unsigned char)*v)) v++;
    char *ve = v + strlen(v);
    while (ve > v && isspace((unsigned char)ve[-1])) *--ve = 0;
    if (!strcmp(k, "registkey")) snprintf(rk, sizeof(rk), "%s", v);
    else if (!strcmp(k, "rpkey")) snprintf(rp, sizeof(rp), "%s", v);
    else if (!strcmp(k, "slot")) snprintf(slot_s, sizeof(slot_s), "%s", v);
    else if (!strcmp(k, "open_browser")) g_open_browser = (!strcmp(v, "0") || !strcmp(v, "false")) ? 0 : 1;
  }
  fclose(f);
  if (rk[0] && rp[0]) {
    uint32_t key = 0; unsigned char rpkey[16];
    if (parse_registkey(rk, &key) == 0 && parse_rpkey(rp, rpkey) == 0) {
      int slot = apply_nvs(key, rpkey, slot_s[0] ? (int)strtol(slot_s, NULL, 0) : 0);
      logmsg("autoconf: slot=%d key=0x%08x\n", slot, key);
    } else logmsg("autoconf: invalid keys\n");
  }
}

int main(int argc, char **argv) {
  unsigned short port = EN_PORT_DEFAULT;
  int cli_no_browser = 0;
  for (int i = 1; i < argc; i++) {
    if (!strcmp(argv[i], "--port") && i + 1 < argc) {
      port = (unsigned short)atoi(argv[++i]);
    } else if (!strcmp(argv[i], "--no-browser")) {
      cli_no_browser = 1;
    }
  }
  g_port = port;

  g_log = fopen(EN_LOG_PATH, "a");
  signal(SIGPIPE, SIG_IGN);
  signal(SIGCHLD, SIG_IGN);

  logmsg("=== qremotelan start pid=%d uid=%u euid=%u port=%u\n",
         (int)getpid(), (unsigned)getuid(), (unsigned)geteuid(), (unsigned)port);

  // Apply code patch at startup (best effort; daemon may not be up yet).
  int was = 0;
  int pr = apply_patch(&was);
  if (pr != 0) logmsg("startup patch rc=%d\n", pr);
  auto_config();
  heal_existing_dwc_slot_uid();
  if (cli_no_browser) g_open_browser = 0;

  char lan_ip[INET_ADDRSTRLEN] = {0};
  get_local_ipv4(lan_ip, sizeof(lan_ip));

  int s = socket(AF_INET, SOCK_STREAM, 0);
  if (s < 0) { logmsg("socket failed errno=%d\n", errno); return 1; }
  int one = 1;
  setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  struct sockaddr_in a;
  memset(&a, 0, sizeof(a));
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_ANY);
  a.sin_port = htons(port);
  if (bind(s, (struct sockaddr *)&a, sizeof(a)) != 0) {
    int be = errno;
    logmsg("bind failed errno=%d\n", be);
    close(s);
    if (be == EADDRINUSE) {
      if (lan_ip[0]) ps5_notify("qRemoteLan already running\nhttp://%s:%u", lan_ip, (unsigned)port);
      else ps5_notify("qRemoteLan already running (port %u)", (unsigned)port);
      if (g_open_browser) launch_browser_now(port);
      return 0;
    }
    ps5_notify("qRemoteLan error: port %u unavailable", (unsigned)port);
    return 1;
  }
  if (listen(s, 16) != 0) {
    logmsg("listen failed errno=%d\n", errno);
    close(s);
    return 1;
  }
  logmsg("listening on 0.0.0.0:%u (lan_ip=%s open_browser=%d)\n",
         (unsigned)port, lan_ip[0] ? lan_ip : "none", g_open_browser);
  if (pr == 0) {
    if (lan_ip[0]) ps5_notify("qRemoteLan ready\nhttp://%s:%u", lan_ip, (unsigned)port);
    else ps5_notify("qRemoteLan ready (port %u)", (unsigned)port);
  } else {
    if (lan_ip[0]) ps5_notify("qRemoteLan started (enable Remote Play)\nhttp://%s:%u", lan_ip, (unsigned)port);
    else ps5_notify("qRemoteLan started (enable Remote Play)");
  }
  if (g_open_browser) launch_browser_async(port);
  for (;;) {
    int c = accept(s, NULL, NULL);
    if (c < 0) { if (errno == EINTR) continue; continue; }
    struct timeval rtv = {2, 0}, stv = {5, 0};
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &rtv, sizeof(rtv));
    setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, &stv, sizeof(stv));
    handle_client(c);
    close(c);
  }
  return 0;
}
