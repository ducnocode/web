// DeviceSpoof.m
// Giả thông tin thiết bị iOS cho TikTok (và app dùng chung bundle id).
//   - sysctlbyname("hw.machine")      -> iPhone19,4  (18 Pro Max)
//   - sysctl(MIB {CTL_HW, HW_MACHINE}) -> như trên
//   - uname()->machine                -> như trên
//   - hw.memsize / hw.ncpu / hw.model
//   - UIDevice.name / identifierForVendor
//   - NSProcessInfo.physicalMemory / processorCount
//   - UIScreen.nativeBounds / nativeScale
//   - bypass vài check jailbreak thường gặp
//
// Dùng được cả 2 kiểu:
//   A) Máy đã jailbreak  -> cài .deb (substrate hook nếu có)
//   B) Máy không JB      -> chèn dylib vào IPA rồi ký lại (ESign / Sideloadly / Azule)
//      Khi đó hooks chạy qua method swizzling + fishhook, không cần substrate.

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <dispatch/dispatch.h>
#import <sys/sysctl.h>
#import <sys/utsname.h>
#import <sys/types.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>
#import <string.h>
#import <stdlib.h>
#import <stdio.h>
#import <errno.h>

#include "deviceconfig.h"
#include "fishhook_min.h"

#pragma mark - runtime config (có thể override bằng plist, không cần build lại)

static NSDictionary *gCfg = nil;

static NSString *cfgStr(NSString *key, const char *def) {
    id v = gCfg[key];
    if ([v isKindOfClass:[NSString class]] && [(NSString *)v length]) return v;
    return def ? @(def) : @"";
}

static unsigned long long cfgULL(NSString *key, unsigned long long def) {
    id v = gCfg[key];
    if ([v respondsToSelector:@selector(unsignedLongLongValue)]) {
        unsigned long long x = [v unsignedLongLongValue];
        if (x) return x;
    }
    return def;
}

static double cfgDouble(NSString *key, double def) {
    id v = gCfg[key];
    if ([v respondsToSelector:@selector(doubleValue)]) {
        double x = [v doubleValue];
        if (x > 0) return x;
    }
    return def;
}

static int cfgInt(NSString *key, int def) {
    id v = gCfg[key];
    if ([v respondsToSelector:@selector(intValue)]) return [v intValue];
    return def;
}

static void loadRuntimeConfig(void) {
    gCfg = @{};
    NSArray<NSString *> *paths = @[
        @"/var/mobile/Library/Preferences/com.zaka.devicespoof.plist",
        [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/DeviceSpoof.plist"],
        [NSHomeDirectory() stringByAppendingPathComponent:@"Library/Preferences/com.zaka.devicespoof.plist"],
    ];
    for (NSString *p in paths) {
        NSDictionary *d = [NSDictionary dictionaryWithContentsOfFile:p];
        if (d) { gCfg = d; break; }
    }
}

static NSString *S(const char *c) { return [NSString stringWithUTF8String:c]; }

#pragma mark - sysctl helpers

static int ds_out_cstr(const char *v, void *oldp, size_t *oldlenp) {
    size_t need = strlen(v) + 1;
    if (!oldp) { if (oldlenp) *oldlenp = need; return 0; }
    if (!oldlenp) return EINVAL;
    size_t cap = *oldlenp;
    size_t cp = cap < need ? cap : need;
    memcpy(oldp, v, cp);
    if (cp) ((char *)oldp)[cp - 1] = 0;
    *oldlenp = need;
    return (cap < need) ? ENOMEM : 0;
}

static int ds_out_mem(const void *v, size_t n, void *oldp, size_t *oldlenp) {
    if (!oldp) { if (oldlenp) *oldlenp = n; return 0; }
    if (!oldlenp) return EINVAL;
    size_t cap = *oldlenp;
    size_t cp = cap < n ? cap : n;
    memcpy(oldp, v, cp);
    *oldlenp = n;
    return (cap < n) ? ENOMEM : 0;
}

#pragma mark - C function hooks

static int (*orig_sysctlbyname)(const char *, void *, size_t *, void *, size_t) = NULL;
static int (*orig_sysctl)(int *, u_int, void *, size_t *, void *, size_t) = NULL;
static int (*orig_uname)(struct utsname *) = NULL;

static const char *fakeMachine(void) {
    static char buf[64]; buf[0] = 0;
    strncpy(buf, cfgStr(@"Machine", CFG_FAKE_MACHINE).UTF8String, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = 0;
    return buf;
}

static const char *fakeHWModel(void) {
    static char buf[64]; buf[0] = 0;
    strncpy(buf, cfgStr(@"HWModel", CFG_FAKE_HW_MODEL).UTF8String, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = 0;
    return buf;
}

static int hook_sysctlbyname(const char *name, void *oldp, size_t *oldlenp,
                             void *newp, size_t newlen) {
    if (name) {
        if (strcmp(name, "hw.machine") == 0)
            return ds_out_cstr(fakeMachine(), oldp, oldlenp);
        if (strcmp(name, "hw.model") == 0 && fakeHWModel()[0])
            return ds_out_cstr(fakeHWModel(), oldp, oldlenp);
        if (strcmp(name, "hw.memsize") == 0) {
            unsigned long long v = cfgULL(@"RAMBytes", CFG_FAKE_RAM_BYTES);
            return ds_out_mem(&v, sizeof(v), oldp, oldlenp);
        }
        if (strcmp(name, "hw.ncpu") == 0 || strcmp(name, "hw.logicalcpu") == 0
            || strcmp(name, "hw.physicalcpu") == 0 || strcmp(name, "hw.availablecpu") == 0) {
            int v = cfgInt(@"NCPU", CFG_FAKE_NCPU);
            return ds_out_mem(&v, sizeof(v), oldp, oldlenp);
        }
        NSString *osv = cfgStr(@"OSVersion", CFG_FAKE_OSVERSION);
        if (strcmp(name, "kern.osproductversion") == 0 && osv.length)
            return ds_out_cstr(osv.UTF8String, oldp, oldlenp);
    }
    return orig_sysctlbyname ? orig_sysctlbyname(name, oldp, oldlenp, newp, newlen) : -1;
}

static int hook_sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp,
                       void *newp, size_t newlen) {
#ifndef CTL_HW
#define CTL_HW 6
#endif
    if (name && namelen >= 2 && name[0] == CTL_HW) {
        switch (name[1]) {
            case 1: /* HW_MACHINE */
                return ds_out_cstr(fakeMachine(), oldp, oldlenp);
            case 2: /* HW_MODEL */
                if (fakeHWModel()[0]) return ds_out_cstr(fakeHWModel(), oldp, oldlenp);
                break;
            case 3: { /* HW_NCPU */
                int v = cfgInt(@"NCPU", CFG_FAKE_NCPU);
                return ds_out_mem(&v, sizeof(v), oldp, oldlenp);
            }
            case 5: { /* HW_PHYSMEM (32-bit) */
                unsigned int v = (unsigned int)cfgULL(@"RAMBytes", CFG_FAKE_RAM_BYTES);
                return ds_out_mem(&v, sizeof(v), oldp, oldlenp);
            }
            case 24: { /* HW_MEMSIZE */
                unsigned long long v = cfgULL(@"RAMBytes", CFG_FAKE_RAM_BYTES);
                return ds_out_mem(&v, sizeof(v), oldp, oldlenp);
            }
            default: break;
        }
    }
    return orig_sysctl ? orig_sysctl(name, namelen, oldp, oldlenp, newp, newlen) : -1;
}

static int hook_uname(struct utsname *u) {
    int r = orig_uname ? orig_uname(u) : -1;
    if (r == 0 && u) {
        strncpy(u->machine, fakeMachine(), sizeof(u->machine) - 1);
        u->machine[sizeof(u->machine) - 1] = 0;
    }
    return r;
}

#pragma mark - hook install

typedef void (*DSMSHookFunction)(void *symbol, void *replace, void **result);

static DSMSHookFunction ds_mshook(void) {
    static DSMSHookFunction fn = NULL;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        void *h = dlopen(NULL, RTLD_NOW);
        if (h) fn = (DSMSHookFunction)dlsym(h, "MSHookFunction");
        if (!fn) {
            const char *libs[] = { "/usr/lib/libsubstrate.dylib",
                                   "/usr/lib/libellekit.dylib",
                                   "/usr/lib/libhooker.dylib" };
            for (int i = 0; i < 3 && !fn; i++) {
                void *lh = dlopen(libs[i], RTLD_NOW);
                if (lh) fn = (DSMSHookFunction)dlsym(lh, "MSHookFunction");
            }
        }
    });
    return fn;
}

static void hook_c_symbol(const char *sym, void *repl, void **orig) {
    DSMSHookFunction ms = ds_mshook();
    if (ms) {
        void *func = dlsym(RTLD_DEFAULT, sym);
        if (func) {
            void *o = NULL;
            ms(func, repl, &o);
            if (o) { if (orig) *orig = o; return; }
        }
    }
    void *o = NULL;
    if (fh_rebind_symbol(sym, repl, &o) && o && orig) *orig = o;
}

static void ds_swizzle(Class cls, SEL sel, IMP newImp, IMP *orig) {
    if (!cls || !sel) return;
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) return;
    if (orig) *orig = method_getImplementation(m);
    method_setImplementation(m, newImp);
}

#pragma mark - ObjC hooks

static NSString *ds_uid_name(id self, SEL _cmd) {
    return cfgStr(@"DeviceName", CFG_FAKE_DEVICE_NAME);
}

static NSString *ds_uid_model(id self, SEL _cmd) {
    return @"iPhone";
}

static NSString *ds_uid_localizedModel(id self, SEL _cmd) {
    return @"iPhone";
}

static NSUUID *ds_uid_idfv(id self, SEL _cmd) {
    static NSUUID *uuid = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSUserDefaults *d = [NSUserDefaults standardUserDefaults];
        NSString *s = [d stringForKey:@"DSIdentifierForVendor"];
        if (!s.length) {
            s = [[NSUUID UUID] UUIDString];
            [d setObject:s forKey:@"DSIdentifierForVendor"];
            [d synchronize];
        }
        uuid = [[NSUUID alloc] initWithUUIDString:s] ?: [NSUUID UUID];
    });
    return uuid;
}

static NSString *ds_platform(id self, SEL _cmd) {
    return cfgStr(@"Machine", CFG_FAKE_MACHINE);
}

static NSString *ds_platformString(id self, SEL _cmd) {
    return cfgStr(@"ProductName", CFG_FAKE_PRODUCT_NAME);
}

static unsigned long long ds_physmem(id self, SEL _cmd) {
    return cfgULL(@"RAMBytes", CFG_FAKE_RAM_BYTES);
}

static NSUInteger ds_proc_count(id self, SEL _cmd) {
    int n = cfgInt(@"NCPU", CFG_FAKE_NCPU);
    return n > 0 ? (NSUInteger)n : 1;
}

static CGRect ds_nativeBounds(id self, SEL _cmd) {
    return CGRectMake(0, 0,
                      cfgDouble(@"ScreenW", CFG_FAKE_SCREEN_W),
                      cfgDouble(@"ScreenH", CFG_FAKE_SCREEN_H));
}

static CGFloat ds_nativeScale(id self, SEL _cmd) {
    return (CGFloat)cfgDouble(@"ScreenScale", CFG_FAKE_SCREEN_SCALE);
}

#pragma mark - anti jailbreak

static IMP orig_fileExists = NULL;
static IMP orig_isWritable = NULL;
static IMP orig_canOpenURL = NULL;

static BOOL ds_fileExists(id self, SEL _cmd, NSString *path) {
    static NSArray<NSString *> *bad = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        bad = @[ @"/Applications/Cydia.app", @"/Applications/Sileo.app",
                 @"/Applications/Zebra.app", @"/Applications/TrollStore.app",
                 @"/Library/MobileSubstrate", @"/usr/sbin/sshd", @"/bin/bash",
                 @"/etc/apt", @"/private/var/lib/apt", @"/usr/bin/ssh",
                 @"/var/jb", @"/var/checkra1n", @"/jb", @"/.installed_unc0ver",
                 @"/usr/lib/libsubstrate.dylib", @"/usr/lib/libhooker.dylib",
                 @"/usr/lib/libellekit.dylib", @"/usr/lib/frida" ];
    });
    if ([path isKindOfClass:[NSString class]] && path.length) {
        for (NSString *b in bad) {
            if ([path hasPrefix:b]) return NO;
        }
    }
    if (!orig_fileExists) return NO;
    return ((BOOL (*)(id, SEL, id))orig_fileExists)(self, _cmd, path);
}

static BOOL ds_canOpenURL(id self, SEL _cmd, NSURL *url) {
    NSString *s = url.absoluteString.lowercaseString;
    if ([s hasPrefix:@"cydia://"] || [s hasPrefix:@"sileo://"] ||
        [s hasPrefix:@"zbra://"] || [s hasPrefix:@"filza://"] ||
        [s hasPrefix:@"undecimus://"] || [s hasPrefix:@"trollstore://"])
        return NO;
    if (!orig_canOpenURL) return NO;
    return ((BOOL (*)(id, SEL, id))orig_canOpenURL)(self, _cmd, url);
}

static BOOL ds_isWritable(id self, SEL _cmd, NSString *path) {
    if ([path hasPrefix:@"/private/"] || [path hasPrefix:@"/var/jb"] ||
        [path hasPrefix:@"/etc"])
        return NO;
    if (!orig_isWritable) return NO;
    return ((BOOL (*)(id, SEL, id))orig_isWritable)(self, _cmd, path);
}

static pid_t ds_fork(void) { return -1; }


#pragma mark - MobileGestalt (iOS 15 -> 27 đọc thông tin máy qua đây)

typedef const void *(*MGStringAnswer_t)(CFStringRef key);
typedef BOOL (*MGBoolAnswer_t)(CFStringRef key);

static MGStringAnswer_t orig_MGGetStringAnswer = NULL;
static MGBoolAnswer_t   orig_MGGetBoolAnswer   = NULL;

static const void *hook_MGGetStringAnswer(CFStringRef key) {
    if (key) {
        NSString *k = (__bridge NSString *)key;
        NSString *v = nil;
        if ([k isEqualToString:@"ProductType"]) {
            v = cfgStr(@"Machine", CFG_FAKE_MACHINE);
        } else if ([k isEqualToString:@"HWModelStr"]) {
            v = cfgStr(@"HWModel", CFG_FAKE_HW_MODEL);
        } else if ([k isEqualToString:@"HardwarePlatform"]) {
            v = cfgStr(@"HardwarePlatform", CFG_FAKE_HW_PLATFORM);
        }
        if (v.length) {
            // giữ 1 bản trong cache + trả +1 -> app có CFRelease kiểu gì cũng không chết
            static NSMutableDictionary<NSString *, NSString *> *cache;
            static dispatch_once_t once;
            dispatch_once(&once, ^{ cache = [NSMutableDictionary dictionary]; });
            @synchronized (cache) { cache[v] = v; }
            return (const void *)CFRetain((__bridge CFStringRef)v);
        }
    }
    return orig_MGGetStringAnswer ? orig_MGGetStringAnswer(key) : NULL;
}

static BOOL hook_MGGetBoolAnswer(CFStringRef key) {
    // Có vài key dò jailbreak / debugger, chặn luôn
    if (key) {
        NSString *k = (__bridge NSString *)key;
        if ([k.lowercaseString containsString:@"jailbreak"]) return NO;
    }
    return orig_MGGetBoolAnswer ? orig_MGGetBoolAnswer(key) : NO;
}

#pragma mark - install

static void ds_install(void) {
    loadRuntimeConfig();

    // ---- C level ----
    hook_c_symbol("sysctlbyname", (void *)hook_sysctlbyname, (void **)&orig_sysctlbyname);
    hook_c_symbol("sysctl",       (void *)hook_sysctl,       (void **)&orig_sysctl);
    hook_c_symbol("uname",        (void *)hook_uname,        (void **)&orig_uname);

    hook_c_symbol("MGGetStringAnswer", (void *)hook_MGGetStringAnswer, (void **)&orig_MGGetStringAnswer);
    hook_c_symbol("MGGetBoolAnswer",   (void *)hook_MGGetBoolAnswer,   (void **)&orig_MGGetBoolAnswer);

    // ---- ObjC level ----
    ds_swizzle([UIDevice class], @selector(name),           (IMP)ds_uid_name, NULL);
    ds_swizzle([UIDevice class], @selector(model),          (IMP)ds_uid_model, NULL);
    ds_swizzle([UIDevice class], @selector(localizedModel), (IMP)ds_uid_localizedModel, NULL);
    ds_swizzle([UIDevice class], @selector(identifierForVendor), (IMP)ds_uid_idfv, NULL);
    ds_swizzle([UIDevice class], @selector(platform),       (IMP)ds_platform, NULL);
    ds_swizzle([UIDevice class], @selector(platformString), (IMP)ds_platformString, NULL);

    ds_swizzle([NSProcessInfo class], @selector(physicalMemory),   (IMP)ds_physmem, NULL);
    ds_swizzle([NSProcessInfo class], @selector(processorCount),   (IMP)ds_proc_count, NULL);
    ds_swizzle([NSProcessInfo class], @selector(activeProcessorCount), (IMP)ds_proc_count, NULL);

    ds_swizzle([UIScreen class], @selector(nativeBounds), (IMP)ds_nativeBounds, NULL);
    ds_swizzle([UIScreen class], @selector(nativeScale),  (IMP)ds_nativeScale, NULL);

#if CFG_ANTI_JAILBREAK
    ds_swizzle([NSFileManager class], @selector(fileExistsAtPath:), (IMP)ds_fileExists, &orig_fileExists);
    ds_swizzle([NSFileManager class], @selector(isWritableFileAtPath:), (IMP)ds_isWritable, &orig_isWritable);
    ds_swizzle([UIApplication class], @selector(canOpenURL:), (IMP)ds_canOpenURL, &orig_canOpenURL);
    hook_c_symbol("fork", (void *)ds_fork, NULL);
#endif

#if CFG_LOG
    NSLog(@"[DeviceSpoof] installed: machine=%s ram=%llu", CFG_FAKE_MACHINE, CFG_FAKE_RAM_BYTES);
#endif
}

__attribute__((constructor))
static void ds_ctor(void) {
    ds_install();
}
