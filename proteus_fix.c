/* xinput1_3.dll stand-in for Mega Man Legacy Collection (Proteus.exe, 32-bit).
   Logs by default. PROTEUS_FIX=1 moves controller poll + message pump ahead of game logic (in memory only). */
#include <windows.h>
#include <stdio.h>
#include <stdarg.h>
#include <stdint.h>

static LARGE_INTEGER qf;
static long long t_last, t_prev;
static long long qpc(void) { LARGE_INTEGER v; QueryPerformanceCounter(&v); return v.QuadPart; }
static char logpath[MAX_PATH];
static HMODULE real;
static int fix_on, state = 0;            /* 0 not scanned, 1 scanned/log only, 2 patched */
static unsigned char *text, *textend, *exebase;
static unsigned char *stub_ret;          /* return address inside our stub = "new path" */
static volatile LONG calls, early, late;
static unsigned char *late_ret;

static void logf_(const char *fmt, ...) {
    FILE *f = fopen(logpath, "a"); if (!f) return;
    SYSTEMTIME t; GetLocalTime(&t);
    fprintf(f, "%02d:%02d:%02d.%03d  ", t.wHour, t.wMinute, t.wSecond, t.wMilliseconds);
    va_list a; va_start(a, fmt); vfprintf(f, fmt, a); va_end(a);
    fputc('\n', f); fclose(f);
}

static void dump(const char *tag, unsigned char *p, int before, int after) {
    if (p - before < text || p + after > textend) return;
    for (int o = -before; o < after; o += 32) {
        char line[200]; int n = 0;
        for (int k = o; k < o + 32 && k < after; k++) n += sprintf(line + n, "%02x ", p[k]);
        logf_("  %s exe+0x%x %+d: %s", tag, (unsigned)(p - exebase), o, line);
    }
}

/* One "call subsystem->update(dt)" block: mov ecx,[global] ... dt load ... push ecx ... call [eax+slot] */
static int block(unsigned char *p, int slot) {
    if (p[0] != 0x8B || p[1] != 0x0D) return 0;
    for (int n = 8; n <= 22; n++) {
        if (p[n] == 0xFF && p[n + 1] == 0x50 && p[n + 2] == slot) {
            int dt = 0, push = 0, vt = 0;
            for (int i = 6; i < n; i++) {
                if (i + 5 <= n && !memcmp(p + i, "\xF3\x0F\x10\x45\x08", 5)) dt = 1;   /* movss xmm0,[ebp+8] */
                if (p[i] == 0x51) push++;
                if (p[i] == 0x8B && p[i + 1] == 0x01) vt = 1;                          /* mov eax,[ecx] */
                if (p[i] == 0xE8 || p[i] == 0xC3) return 0;
            }
            return (dt && push == 1 && vt) ? n + 3 : 0;
        }
    }
    return 0;
}

static int on_stack(const unsigned char *ret) {
    uintptr_t *sp = (uintptr_t *)__builtin_frame_address(0);
    uintptr_t *top = (uintptr_t *)((NT_TIB *)NtCurrentTeb())->StackBase;
    for (int i = 0; sp + i < top && i < 4096; i++) if (sp[i] == (uintptr_t)ret) return 1;
    return 0;
}

static void emit(unsigned char **w, const void *b, int n) { memcpy(*w, b, n); *w += n; }

static int apply(unsigned char *in, int l1, unsigned char *audio, int l2, unsigned char *pump, int l3) {
    /* find the start of this function and its first call */
    unsigned char *f = in, *call = NULL;
    while (f > text && f > in - 0x600 && !(f[-1] == 0xCC && f[0] == 0x55 && f[1] == 0x8B && f[2] == 0xEC)) f--;
    if (!(f[0] == 0x55 && f[1] == 0x8B && f[2] == 0xEC && f[-1] == 0xCC)) { logf_("SKIP: start of update function not recognised"); return 0; }
    for (unsigned char *p = f + 3; p < f + 32; p++) {
        if (*p == 0xE8) { unsigned char *t = p + 5 + *(int32_t *)(p + 1); if (t >= text && t < textend) { call = p; break; } }
    }
    if (!call) { logf_("SKIP: no call near start of update function"); dump("start", f, 0, 48); return 0; }

    unsigned char *s = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!s) return 0;
    unsigned char *w = s;
    emit(&w, "\x60\x81\xEC\x80\x00\x00\x00", 7);                       /* pushad; sub esp,128 */
    for (int i = 0; i < 8; i++) { unsigned char m[5] = {0x0F, 0x11, 0x44 | (i << 3), 0x24, i * 16}; emit(&w, m, 5); }
    unsigned char *blocks[2] = {in, pump};
    for (int k = 0; k < 2; k++) {
        emit(&w, blocks[k], 6);                                        /* mov ecx,[global] (already relocated) */
        emit(&w, "\x8B\x01\xFF\x75\x08\xFF\x50\x08", 8);               /* mov eax,[ecx]; push dt; call [eax+8] */
        if (k == 0) stub_ret = w;
    }
    for (int i = 0; i < 8; i++) { unsigned char m[5] = {0x0F, 0x10, 0x44 | (i << 3), 0x24, i * 16}; emit(&w, m, 5); }
    emit(&w, "\x81\xC4\x80\x00\x00\x00\x61", 7);                       /* add esp,128; popad */
    unsigned char *target = call + 5 + *(int32_t *)(call + 1);
    *w++ = 0xE9; *(int32_t *)w = (int32_t)(target - (w + 4)); w += 4;  /* jmp original */
    FlushInstructionCache(GetCurrentProcess(), s, w - s);

    DWORD old, tmp;
    unsigned char *lo = call, *hi = pump + l3;
    if (!VirtualProtect(lo, hi - lo, PAGE_EXECUTE_READWRITE, &old)) { logf_("SKIP: VirtualProtect failed %lu", GetLastError()); return 0; }
    *(int32_t *)(call + 1) = (int32_t)(s - (call + 5));
    in[0] = 0xEB; in[1] = (unsigned char)(l1 - 2);                     /* skip late poll */
    pump[0] = 0xEB; pump[1] = (unsigned char)(l3 - 2);                 /* skip late pump */
    VirtualProtect(lo, hi - lo, old, &tmp);
    FlushInstructionCache(GetCurrentProcess(), lo, hi - lo);
    logf_("PATCH APPLIED: update function at exe+0x%x, first call at exe+0x%x", (unsigned)(f - exebase), (unsigned)(call - exebase));
    return 1;
}


/* ---- 1.1.1.30 layout (from the in-game log) ----
   loop:   mov ecx,[game]; push ecx; mov [esp],1/60; mov eax,[ecx]; call [eax+8]
   update: ... call tail
   tail:   logic(dt); input(dt); audio(dt); pump(dt); ret 4                       */
static int hexv(char c) { return c <= '9' ? c - '0' : (c | 32) - 'a' + 10; }
static int eq(const unsigned char *p, const char *pat) {      /* "8B 0D ?? .." */
    for (; *pat; p++) {
        if (pat[0] != '?' && *p != (unsigned char)(hexv(pat[0]) * 16 + hexv(pat[1]))) return 0;
        pat += 2; while (*pat == ' ') pat++;
    }
    return 1;
}
#define SUB(slot) "8B 0D ?? ?? ?? ?? F3 0F 10 44 24 04 51 F3 0F 11 04 24 8B 01 FF 50 " slot
static int apply_new(void) {
    unsigned char *tail = NULL, *loop = NULL, *site = NULL; int callers = 0;
    for (unsigned char *p = text; p < textend - 96; p++) {
        if (p[0] == 0xF3 && eq(p, "F3 0F 10 44 24 04 51 8B 0D ?? ?? ?? ?? F3 0F 11 04 24 E8") &&
            eq(p + 23, SUB("08")) && eq(p + 46, SUB("04")) && eq(p + 69, SUB("08")) && eq(p + 92, "C2 04 00") &&
            on_stack(p + 46)) tail = p;
        if (p[0] == 0x8B && eq(p, "8B 0D ?? ?? ?? ?? 51 C7 04 24 89 88 88 3C 8B 01 FF 50 08") && on_stack(p + 19)) loop = p;
    }
    if (!tail) return 0;
    for (unsigned char *p = text; p < textend - 5; p++)
        if (*p == 0xE8 && p + 5 + *(int32_t *)(p + 1) == tail) { callers++; if (on_stack(p + 5)) site = p; }
    logf_("new-build layout: tail exe+0x%x, loop %s, live call site %s (%d callers of tail)",
          (unsigned)(tail - exebase), loop ? "found" : "MISSING", site ? "found" : "MISSING", callers);
    if (!loop || !site) return 0;
    late_ret = tail + 46;
    logf_("CONFIRMED: controller is read at the END of the game update (input is one tick late)");
    if (!fix_on) { logf_("LOG ONLY mode: nothing changed. Set PROTEUS_FIX=1 to apply the fix."); return 1; }

    unsigned char *s = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!s) return 0;
    unsigned char *w = s;
    /* stub 1 (top of each tick): input, pump, then the original loop call */
    unsigned char *globs[2] = {tail + 23, tail + 69};
    for (int k = 0; k < 2; k++) {
        emit(&w, globs[k], 6);                                         /* mov ecx,[global] */
        emit(&w, "\x51\xC7\x04\x24\x89\x88\x88\x3C\x8B\x01\xFF\x50\x08", 13);
        if (k == 0) stub_ret = w;
    }
    emit(&w, loop, 19);
    *w++ = 0xE9; *(int32_t *)w = (int32_t)((loop + 19) - (w + 4)); w += 4;
    /* stub 2 (replaces the tail on this path): logic, audio */
    unsigned char *s2 = w;
    emit(&w, tail, 23);
    *(int32_t *)(w - 4) = (int32_t)((tail + 23 + *(int32_t *)(tail + 19)) - w);
    emit(&w, tail + 46, 23);
    emit(&w, "\xC2\x04\x00", 3);
    FlushInstructionCache(GetCurrentProcess(), s, w - s);

    DWORD o1, o2, t;
    if (!VirtualProtect(loop, 5, PAGE_EXECUTE_READWRITE, &o1)) { logf_("SKIP: VirtualProtect failed %lu", GetLastError()); return 1; }
    if (!VirtualProtect(site, 5, PAGE_EXECUTE_READWRITE, &o2)) { VirtualProtect(loop, 5, o1, &t); logf_("SKIP: VirtualProtect failed %lu", GetLastError()); return 1; }
    loop[0] = 0xE9; *(int32_t *)(loop + 1) = (int32_t)(s - (loop + 5));
    *(int32_t *)(site + 1) = (int32_t)(s2 - (site + 5));
    VirtualProtect(site, 5, o2, &t); VirtualProtect(loop, 5, o1, &t);
    FlushInstructionCache(GetCurrentProcess(), loop, 5);
    FlushInstructionCache(GetCurrentProcess(), site, 5);
    logf_("PATCH APPLIED: loop exe+0x%x, call site exe+0x%x", (unsigned)(loop - exebase), (unsigned)(site - exebase));
    state = 2;
    return 1;
}

static void hook_slot(void **slot, void *fnew, void **old);

/* ---- run-ahead PROBE (PROTEUS_PROBE=1): observes the NES frame method, changes no behaviour ---- */
typedef void (__attribute__((thiscall)) *run_t)(void *);
static struct { uint32_t *vt; run_t orig; char name[24]; uint32_t field; } cls[24];
static int ncls; static long runs; static int samples; static DWORD lastrep, lastsample;
static void __attribute__((thiscall)) hk_run(void *self) {
    run_t orig = NULL; const char *name = "?"; uint32_t field = 0;
    for (int i = 0; i < ncls; i++) if (*(uint32_t **)self == cls[i].vt) { orig = cls[i].orig; name = cls[i].name; field = cls[i].field; break; }
    if (!orig) orig = cls[0].orig;
    runs++;
    DWORD now = GetTickCount();
    unsigned char *copy = NULL; SIZE_T size = 0; int32_t c0 = 0;
    if (samples < 6 && runs > 60 && now - lastsample >= 3000) {
        size = HeapValidate(GetProcessHeap(), 0, self) ? HeapSize(GetProcessHeap(), 0, self) : (SIZE_T)-1;
        if (size != (SIZE_T)-1 && size > field + 4 && size < 0x1000000) copy = VirtualAlloc(NULL, size, MEM_COMMIT, PAGE_READWRITE);
        else logf_("probe: %s object size unavailable (%ld)", name, (long)size);
        lastsample = now;
        if (copy) { memcpy(copy, self, size); c0 = *(int32_t *)((char *)self + field); }
        else samples++;
    }
    static int caller_done; static unsigned char *after; static SIZE_T after_size; static void *after_obj; static int between;
    if (!caller_done) {
        caller_done = 1;
        unsigned char *ret = __builtin_return_address(0);
        logf_("probe: frame method is called from exe+0x%x", (unsigned)(ret - exebase));
        dump("caller", ret, 128, 160);
    }
    if (after && after_obj == self && between < 6) {      /* bytes changed since the previous frame returned */
        unsigned char *o = self; int n = 0;
        logf_("probe between-frames %d:", between);
        for (SIZE_T i = 0; i < after_size && n < 60; ) {
            if (o[i] == after[i]) { i++; continue; }
            SIZE_T a = i; while (i < after_size && o[i] != after[i]) i++;
            logf_("probe:   +0x%x len %u: %02x -> %02x", (unsigned)a, (unsigned)(i - a), after[a], o[a]); n++;
        }
        between++;
        VirtualFree(after, 0, MEM_RELEASE); after = NULL;
    }
    orig(self);
    if (copy && between < 6) {                           /* remember the state as this frame returns */
        if (!after) after = VirtualAlloc(NULL, size, MEM_COMMIT, PAGE_READWRITE);
        if (after) { memcpy(after, self, size); after_size = size; after_obj = self; }
    }
    if (copy) {
        unsigned char *o = self; int shown = 0, total = 0;
        logf_("probe sample %d: %s object=%p size=0x%x thread=%lu cycles %d -> %d", samples, name, self, (unsigned)size,
              GetCurrentThreadId(), (int)c0, (int)*(int32_t *)(o + field));
        for (SIZE_T i = 0; i < size; ) {
            if (o[i] == copy[i]) { i++; continue; }
            SIZE_T start = i, last = i;
            while (i < size && i - last < 256) { if (o[i] != copy[i]) last = i; i++; }
            total++;
            if (last - start >= 0x200 && shown < 8) { logf_("probe:   changed +0x%x .. +0x%x (%u bytes)", (unsigned)start, (unsigned)last, (unsigned)(last - start + 1)); shown++; }
        }
        logf_("probe:   %d changed areas in total", total);
        VirtualFree(copy, 0, MEM_RELEASE);
        samples++;
    }
    static long mark; if (now - lastrep >= 5000) { logf_("probe: frame method (%s) called %ld times in the last ~5 s", name, runs - mark); lastrep = now; mark = runs; }
}
static void probe_install(void) {
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(exebase + ((IMAGE_DOS_HEADER *)exebase)->e_lfanew);
    IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    unsigned char *lo[2] = {0}, *hi[2] = {0};
    for (int i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        int k = !memcmp(sec[i].Name, ".rdata", 7) ? 0 : !memcmp(sec[i].Name, ".data", 6) ? 1 : -1;
        if (k >= 0) { lo[k] = exebase + sec[i].VirtualAddress; hi[k] = lo[k] + sec[i].Misc.VirtualSize; }
    }
    if (!lo[0] || !lo[1]) { logf_("probe: data sections not found"); return; }
    for (unsigned char *p = lo[1] + 8; p < hi[1] - 40 && ncls < 24; p += 4) {
        if (memcmp(p, ".?AV", 4)) continue;
        char *n = (char *)p + 4, *at = strstr(n, "@nes@bs@@");
        if (!at || at - n > 20 || (memcmp(n, "MegaMan", 7) && memcmp(n, "Rockman", 7))) continue;
        uint32_t td = (uint32_t)(uintptr_t)(p - 8);
        for (unsigned char *c = lo[0]; c < hi[0] - 20; c += 4) {
            if (*(uint32_t *)(c + 12) != td || *(uint32_t *)c != 0 || *(uint32_t *)(c + 4) != 0) continue;
            for (unsigned char *q = lo[0]; q < hi[0] - 32; q += 4) {
                if (*(uint32_t *)q != (uint32_t)(uintptr_t)c) continue;
                uint32_t *vt = (uint32_t *)q + 1;
                unsigned char *fnp = (unsigned char *)(uintptr_t)vt[5];
                if (fnp < text || fnp > textend - 256) continue;
                int cyc = 0; uint32_t field = 0;
                for (int i = 0; i < 250; i++) {
                    if (*(uint32_t *)(fnp + i) == 0x7455) cyc = 1;
                    unsigned char op = fnp[i], rm = fnp[i + 1];   /* mov/cmp/sub/imm-cmp on [reg+disp32] */
                    if (!field && (op == 0x8B || op == 0x39 || op == 0x3B || op == 0x2B || op == 0x81) && (rm & 0xC0) == 0x80 && (rm & 7) != 4) {
                        uint32_t v = *(uint32_t *)(fnp + i + 2);
                        if (v > 0x1000 && v < 0x400000) field = v;
                    }
                }
                memcpy(cls[ncls].name, n, at - n); cls[ncls].name[at - n] = 0;
                logf_("probe: %s frame method exe+0x%x (cycle limit %s, cycle counter at +0x%x)", cls[ncls].name, (unsigned)(fnp - exebase), cyc ? "ok" : "NOT seen", (unsigned)field);
                if (!cyc) continue;
                static int dumped; if (!dumped) { dumped = 1; dump("method", fnp, 0, 128); }
                cls[ncls].field = field;
                cls[ncls].vt = vt; cls[ncls].orig = (run_t)(uintptr_t)vt[5];
                ncls++;
                hook_slot((void **)&vt[5], (void *)hk_run, NULL);
                break;
            }
            break;
        }
    }
    logf_("probe: watching %d NES classes", ncls);
}


/* ---- run-ahead (PROTEUS_RUNAHEAD=1 on, 0 or unset off; launch setting only) ----
   Wraps the single "one complete NES frame" function. Each tick:
   rewind to the real state (keeping anything the game wrote since), run the real frame,
   snapshot it, run one hidden frame and leave that on screen until the next tick. */
typedef void (__attribute__((thiscall)) *frame_t)(void *);
static frame_t real_frame;
static int ra_want, ra_pending;
static unsigned char *ra_real, *ra_ahead; static SIZE_T ra_size; static void *ra_obj;
static uint32_t *ra_gctr;                                  /* game's global frame counter */
static long ra_frames, ra_skips, ra_ext; static DWORD ra_rep;
static void ra_rewind(unsigned char *self) {
    if (!ra_pending || ra_obj != self) { ra_pending = 0; return; }
    ra_pending = 0;
    /* state load or reset since the hidden frame? CPU position or lots of RAM changed: keep it */
    int ram = 0; for (int i = 0x10; i < 0x810; i++) ram += self[i] != ra_ahead[i];
    if (*(uint16_t *)(self + 4) != *(uint16_t *)(ra_ahead + 4) || ram > 64) { ra_skips++; return; }
    for (SIZE_T i = 0; i < ra_size; i += 4) {
        if (*(uint32_t *)(self + i) == *(uint32_t *)(ra_ahead + i)) *(uint32_t *)(self + i) = *(uint32_t *)(ra_real + i);
        else for (int k = 0; k < 4; k++) { if (self[i + k] == ra_ahead[i + k]) self[i + k] = ra_real[i + k]; else ra_ext++; }
    }
}
static void __attribute__((thiscall)) hk_frame(void *obj) {
    unsigned char *self = obj;
    if (obj != ra_obj) {
        SIZE_T n = HeapValidate(GetProcessHeap(), 0, obj) ? HeapSize(GetProcessHeap(), 0, obj) : (SIZE_T)-1;
        ra_pending = 0; ra_obj = NULL;
        if (ra_real) { VirtualFree(ra_real, 0, MEM_RELEASE); VirtualFree(ra_ahead, 0, MEM_RELEASE); ra_real = ra_ahead = NULL; }
        if (n != (SIZE_T)-1 && n > 0x1000 && n < 0x1000000 && !(n & 3)) {
            ra_real = VirtualAlloc(NULL, n, MEM_COMMIT, PAGE_READWRITE); ra_ahead = VirtualAlloc(NULL, n, MEM_COMMIT, PAGE_READWRITE);
            if (ra_real && ra_ahead) { ra_obj = obj; ra_size = n; logf_("runahead: object %p, %u bytes", obj, (unsigned)n); }
        } else logf_("runahead: object size unavailable, frames run normally");
    }
    ra_rewind(self);
    real_frame(obj);
    if (ra_obj == obj) {
        memcpy(ra_real, self, ra_size);
        uint32_t lo = ra_gctr ? ra_gctr[0] : 0, hi = ra_gctr ? ra_gctr[1] : 0;
        real_frame(obj);                                   /* hidden frame: its picture and audio are used */
        if (ra_gctr) { ra_gctr[0] = lo; ra_gctr[1] = hi; }
        memcpy(ra_ahead, self, ra_size);
        ra_pending = 1;
    }
    ra_frames++;
    DWORD now = GetTickCount();
    if (now - ra_rep >= 5000) {
        logf_("runahead: ON | frames=%ld, rewinds skipped (load/reset)=%ld, bytes the game changed between frames=%ld",
              ra_frames, ra_skips, ra_ext);
        ra_rep = now; ra_frames = ra_skips = ra_ext = 0;
    }
}
static void runahead_install(void) {
    unsigned char *f = NULL; int n = 0;
    for (unsigned char *p = text; p < textend - 160; p++) {
        if (p[0] != 0x56 || !eq(p, "56 8B F1 8B 06 FF 86 ?? ?? ?? ?? C7 86 ?? ?? ?? ?? 00 00 00 00 FF 50 14")) continue;
        int limit = 0; for (int i = 24; i < 128; i++) if (eq(p + i, "68 55 74 00 00")) limit = 1;
        if (limit) { f = p; n++; }
    }
    if (n != 1) { logf_("runahead: NOT installed (%d matching frame functions)", n); return; }
    for (int i = 24; i < 160; i++) if (f[i] == 0x83 && f[i + 1] == 0x05 && f[i + 6] == 0x01) { ra_gctr = (uint32_t *)(uintptr_t)*(uint32_t *)(f + i + 2); break; }
    unsigned char *t = VirtualAlloc(NULL, 64, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    DWORD o, tmp; if (!t || !VirtualProtect(f, 5, PAGE_EXECUTE_READWRITE, &o)) { logf_("runahead: NOT installed (memory protection)"); return; }
    memcpy(t, f, 5); t[5] = 0xE9; *(int32_t *)(t + 6) = (int32_t)((f + 5) - (t + 10));
    real_frame = (frame_t)(uintptr_t)t;
    f[0] = 0xE9; *(int32_t *)(f + 1) = (int32_t)((unsigned char *)hk_frame - (f + 5));
    VirtualProtect(f, 5, o, &tmp); FlushInstructionCache(GetCurrentProcess(), f, 5); FlushInstructionCache(GetCurrentProcess(), t, 10);
    logf_("runahead: INSTALLED on frame function exe+0x%x (PROTEUS_RUNAHEAD=1)", (unsigned)(f - exebase));
}

static void scan(void) {
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(exebase + ((IMAGE_DOS_HEADER *)exebase)->e_lfanew);
    IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    for (int i = 0; i < nt->FileHeader.NumberOfSections; i++)
        if (!memcmp(sec[i].Name, ".text", 6)) { text = exebase + sec[i].VirtualAddress; textend = text + sec[i].Misc.VirtualSize; }
    if (!text) { logf_("no .text section found"); state = 1; return; }
    int found = 0; state = 1;
    { char v[8] = ""; if (GetEnvironmentVariableA("PROTEUS_PROBE", v, sizeof v) && v[0] == '1') probe_install(); }
    if (ra_want) runahead_install(); else logf_("runahead: OFF (set PROTEUS_RUNAHEAD=1 to enable)");
    if (apply_new()) return;
    for (unsigned char *p = text; p < textend - 96; p++) {
        int l1 = block(p, 8); if (!l1) continue;
        int l2 = block(p + l1, 4); if (!l2) continue;
        int l3 = block(p + l1 + l2, 8); if (!l3) continue;
        found++;
        int live = on_stack(p + l1);
        logf_("candidate %d at exe+0x%x: %s", found, (unsigned)(p - exebase), live ? "IS the running controller read" : "not on the current call path");
        dump("bytes", p, 8, l1 + l2 + l3);
        if (live) {
            late_ret = p + l1;
            logf_("CONFIRMED: controller is read at the END of the game update (input is one tick late)");
            if (fix_on) { if (apply(p, l1, p + l1, l2, p + l1 + l2, l3)) state = 2; }
            else logf_("LOG ONLY mode: nothing changed. Set PROTEUS_FIX=1 to apply the fix.");
            return;
        }
    }
    logf_("NO MATCH (%d candidates, none live). Nothing changed. Send this log.", found);
    /* 1) every genuine return address on the stack (newer compilers omit frame pointers) */
    uint32_t *sp = (uint32_t *)__builtin_frame_address(0);
    uint32_t *top = (uint32_t *)((NT_TIB *)NtCurrentTeb())->StackBase;
    unsigned char *got[10]; int n = 0;
    for (int i = 0; sp + i < top && i < 4096 && n < 10; i++) {
        unsigned char *r = (unsigned char *)(uintptr_t)sp[i];
        if (r <= text + 160 || r >= textend - 128) continue;
        int direct = 0;
        if (r[-5] == 0xE8) { unsigned char *t = r + *(int32_t *)(r - 4); direct = t >= text && t < textend; }
        int indirect = (r[-3] == 0xFF && (r[-2] & 0xF8) == 0x50) || (r[-2] == 0xFF && (r[-1] & 0xF8) == 0xD0) ||
                       (r[-2] == 0xFF && (r[-1] & 0xF8) == 0x10) || (r[-6] == 0xFF && (r[-5] & 0xF8) == 0x90);
        if (!direct && !indirect) continue;
        int dup = 0; for (int k = 0; k < n; k++) if (got[k] == r) dup = 1;
        if (dup) continue;
        got[n] = r;
        logf_("stack %d: %s call returns to exe+0x%x (depth %d)", n, indirect ? "virtual" : "direct", (unsigned)(r - exebase), i);
        dump("stack", r, 128, 96);
        n++;
    }
    /* 2) looser shape: three "mov ecx,[global] ... call [reg+slot]" blocks in a row (log only) */
    int shown = 0;
    for (unsigned char *p = text + 32; p < textend - 128 && shown < 6; p++) {
        unsigned char *q = p; int k;
        for (k = 0; k < 3; k++) {
            if (q[0] != 0x8B || q[1] != 0x0D) break;
            int len = 0;
            for (int m = 6; m <= 30; m++)
                if (q[m] == 0xFF && (q[m + 1] & 0xF8) == 0x50) { len = m + 3; break; }
            if (!len) break;
            q += len;
        }
        if (k == 3) { logf_("loose match %d at exe+0x%x", shown, (unsigned)(p - exebase)); dump("loose", p, 32, (int)(q - p) + 16); shown++; p = q; }
    }
    logf_("analysis done: %d stack entries, %d loose matches", n, shown);
}

static void tick(DWORD pad, DWORD result) {
    static int busy; static DWORD last; static int confirmed;
    static int good; static DWORD first; static int seen[4] = {-1, -1, -1, -1};
    if (pad < 4 && seen[pad] != (result == 0)) { seen[pad] = (result == 0); logf_("controller slot %lu: %s", pad, result == 0 ? "CONNECTED" : "not connected"); }
    if (busy) return; busy = 1;
    InterlockedIncrement(&calls);
    if (!first) first = GetTickCount();
    if (result == 0) good++;
    /* wait for normal play (not startup code) before looking */
    if (state == 0 && (good >= 120 || GetTickCount() - first > 30000)) {
        logf_("analysing now: %d successful reads so far", good);
        scan();
    }
    else if (state == 2) {
        if (on_stack(stub_ret)) { InterlockedIncrement(&early);
            if (!confirmed) { confirmed = 1; logf_("WORKING: controller is now read BEFORE game logic"); } }
        else if (on_stack(late_ret)) InterlockedIncrement(&late);
    }
    DWORD now = GetTickCount();
    if (now - last >= 5000) {
        logf_("status: %s | XInputGetState calls=%ld, early-path=%ld, late-path=%ld",
              state == 2 ? "PATCHED" : "unpatched", calls, early, late);
        last = now; calls = early = late = 0;
    }
    busy = 0;
}

typedef DWORD (WINAPI *get_t)(DWORD, void *);
typedef DWORD (WINAPI *two_t)(DWORD, void *);
typedef DWORD (WINAPI *three_t)(DWORD, DWORD, void *);
typedef void (WINAPI *en_t)(BOOL);
static FARPROC fn(const char *n) {
    if (!real) {
        const char *names[] = {"\\xinput1_4.dll", "\\xinput9_1_0.dll"};
        for (int i = 0; i < 2 && !real; i++) { char p[MAX_PATH]; GetSystemDirectoryA(p, MAX_PATH); strcat(p, names[i]); real = LoadLibraryA(p); }
        logf_(real ? "system XInput loaded" : "ERROR: could not load the system XInput");
    }
    return real ? GetProcAddress(real, n) : NULL;
}
#define FWD(type, name, ...) type f = (type)fn(name); return f ? f(__VA_ARGS__) : ERROR_DEVICE_NOT_CONNECTED
DWORD WINAPI XInputGetState(DWORD i, void *s) {
    get_t f = (get_t)fn("XInputGetState");
    DWORD r = f ? f(i, s) : ERROR_DEVICE_NOT_CONNECTED;
    if (r == 0) { long long n = qpc(); if (n - t_last > qf.QuadPart / 500) { t_prev = t_last; t_last = n; } }
    tick(i, r);
    return r;
}
DWORD WINAPI XInputSetState(DWORD i, void *v) { FWD(two_t, "XInputSetState", i, v); }
DWORD WINAPI XInputGetCapabilities(DWORD i, DWORD fl, void *c) { FWD(three_t, "XInputGetCapabilities", i, fl, c); }
void WINAPI XInputEnable(BOOL e) { en_t f = (en_t)fn("XInputEnable"); if (f) f(e); }
DWORD WINAPI XInputGetBatteryInformation(DWORD i, BYTE t, void *b) { typedef DWORD (WINAPI *bt)(DWORD, BYTE, void *); FWD(bt, "XInputGetBatteryInformation", i, t, b); }
DWORD WINAPI XInputGetKeystroke(DWORD i, DWORD r, void *k) { FWD(three_t, "XInputGetKeystroke", i, r, k); }


/* ---- timing: age of the input behind each presented frame (measurement only) ---- */
static double age_sum, age_max, blk_sum, blk_max; static long frames; static DWORD rep;
typedef long (__stdcall *present_t)(void *, unsigned, unsigned);
static present_t real_present;
static long __stdcall hk_present(void *sc, unsigned sync, unsigned flags) {
    long long a = qpc();
    long r = real_present(sc, sync, flags);
    long long b = qpc();
    /* patched: this tick's poll fed the frame. unpatched: the poll before it did. */
    long long used = state == 2 ? t_last : t_prev;
    if (used && qf.QuadPart) {
        double age = (a - used) * 1000.0 / qf.QuadPart, blk = (b - a) * 1000.0 / qf.QuadPart;
        age_sum += age; blk_sum += blk; frames++;
        if (age > age_max) age_max = age;
        if (blk > blk_max) blk_max = blk;
    }
    DWORD now = GetTickCount();
    if (now - rep >= 5000) {
        if (frames) logf_("latency (%s): input read -> Present avg %.2f ms, max %.2f | inside Present avg %.2f ms, max %.2f | frames=%ld, game sync interval=%u",
                          state == 2 ? "patched" : "unpatched", age_sum / frames, age_max, blk_sum / frames, blk_max, frames, sync);
        rep = now; age_sum = age_max = blk_sum = blk_max = 0; frames = 0;
    }
    return r;
}
static void hook_slot(void **slot, void *fnew, void **old) {
    DWORD o, t; if (!VirtualProtect(slot, sizeof *slot, PAGE_EXECUTE_READWRITE, &o)) return;
    if (old) *old = *slot;
    *slot = fnew; VirtualProtect(slot, sizeof *slot, o, &t);
}
typedef long (__stdcall *create_t)(void *, int, void *, unsigned, const void *, unsigned, unsigned, const void *, void **, void **, void *, void **);
static create_t real_create;
static long __stdcall hk_create(void *a, int b, void *c, unsigned d, const void *e, unsigned f, unsigned g, const void *h, void **sc, void **dev, void *lv, void **ctx) {
    long r = real_create(a, b, c, d, e, f, g, h, sc, dev, lv, ctx);
    if (r >= 0 && sc && *sc) {
        void **vt = *(void ***)*sc;
        if (vt[8] != (void *)hk_present) { hook_slot(&vt[8], (void *)hk_present, (void **)&real_present); logf_("timing: Present hooked"); }
    }
    return r;
}
static void hook_create(void) {
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(exebase + ((IMAGE_DOS_HEADER *)exebase)->e_lfanew);
    DWORD rva = nt->OptionalHeader.DataDirectory[1].VirtualAddress;
    for (IMAGE_IMPORT_DESCRIPTOR *d = (void *)(exebase + rva); rva && d->Name; d++) {
        if (lstrcmpiA((char *)(exebase + d->Name), "d3d11.dll")) continue;
        IMAGE_THUNK_DATA *names = (void *)(exebase + d->OriginalFirstThunk), *iat = (void *)(exebase + d->FirstThunk);
        for (; names->u1.AddressOfData; names++, iat++) {
            if (names->u1.Ordinal & IMAGE_ORDINAL_FLAG32) continue;
            IMAGE_IMPORT_BY_NAME *n = (void *)(exebase + names->u1.AddressOfData);
            if (!strcmp((char *)n->Name, "D3D11CreateDeviceAndSwapChain")) {
                hook_slot((void **)&iat->u1.Function, (void *)hk_create, (void **)&real_create);
                logf_("timing: watching for device creation"); return;
            }
        }
    }
    logf_("timing: d3d11 import not found, no latency figures");
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD why, LPVOID r) {
    if (why == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(h);
        GetModuleFileNameA(h, logpath, MAX_PATH);
        char *s = strrchr(logpath, '\\'); strcpy(s ? s + 1 : logpath, "proteus_fix.log");
        exebase = (unsigned char *)GetModuleHandleA(NULL);
        char v[8] = ""; fix_on = GetEnvironmentVariableA("PROTEUS_FIX", v, sizeof v) && v[0] == '1';
        FILE *f = fopen(logpath, "w"); if (f) fclose(f);
        logf_("proteus fix DLL v10 loaded, mode: %s", fix_on ? "FIX (PROTEUS_FIX=1)" : "LOG ONLY");
        QueryPerformanceFrequency(&qf);
        { char r[8] = ""; ra_want = GetEnvironmentVariableA("PROTEUS_RUNAHEAD", r, sizeof r) && r[0] == '1'; }
        hook_create();
        if (fix_on) { HMODULE m = LoadLibraryA("winmm.dll"); FARPROC p = m ? GetProcAddress(m, "timeBeginPeriod") : NULL; if (p) ((UINT (WINAPI *)(UINT))p)(1); }
    }
    return TRUE;
}
