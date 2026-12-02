const HIDE_STRINGS = ["frida", "sys_upd", "libsys", "27042", "gum-js", "linjector", "gmain", "gdbus", "pool-spawner"];
const HIDE_ENTRIES = ["frida-server", "libsys.so", "sys_upd"];
function isHidden(path) {
    if (!path) return false;
    const p = path.toLowerCase();
    return HIDE_STRINGS.some(s => p.includes(s)) || HIDE_ENTRIES.some(s => p.includes(s));
}
const libc = Process.getModuleByName("libc.so");
["open", "access", "stat", "lstat", "fopen", "opendir"].forEach(fn => {
    try {
        const original = libc.getExportByName(fn);
        if (!original) return;
        const origFn = new NativeFunction(original, 'pointer', ['pointer', 'pointer', 'pointer', 'pointer', 'pointer']);
        Interceptor.replace(original, new NativeCallback(function (pathPtr, ...rest) {
            if (!pathPtr.isNull()) {
                const path = pathPtr.readUtf8String();
                if (isHidden(path)) {
                    const errnoPtr = libc.getExportByName("__errno");
                    const errno = new NativeFunction(errnoPtr, 'pointer', [])();
                    errno.writeS32(2);
                    return ptr(-1);
                }
            }
            return origFn(pathPtr, ...rest);
        }, 'pointer', ['pointer', 'pointer', 'pointer', 'pointer', 'pointer']));
    } catch (e) {}
});
try {
    const readPtr = libc.getExportByName("read");
    const origRead = new NativeFunction(readPtr, 'ssize_t', ['int', 'pointer', 'size_t']);
    let mapsFd = -1;
    const origOpen = libc.getExportByName("open");
    const realOpen = new NativeFunction(origOpen, 'int', ['pointer', 'int', 'int']);
    Interceptor.replace(origOpen, new NativeCallback(function (pathPtr, flags, mode) {
        const path = pathPtr.isNull() ? "" : pathPtr.readUtf8String();
        const fd = realOpen(pathPtr, flags, mode);
        if (path && path.includes("/maps")) mapsFd = fd;
        return fd;
    }, 'int', ['pointer', 'int', 'int']));
    Interceptor.replace(readPtr, new NativeCallback(function (fd, buf, count) {
        const ret = origRead(fd, buf, count);
        if (fd === mapsFd && ret > 0) {
            let text = buf.readUtf8String(ret);
            let changed = false;
            HIDE_STRINGS.forEach(s => {
                if (text.toLowerCase().includes(s)) {
                    const re = new RegExp(s, 'gi');
                    text = text.replace(re, "x".repeat(s.length));
                    changed = true;
                }
            });
            if (changed) buf.writeUtf8String(text);
        }
        return ret;
    }, 'ssize_t', ['int', 'pointer', 'size_t']));
} catch (e) {}
["strstr", "strcasestr"].forEach(fn => {
    try {
        const orig = libc.getExportByName(fn);
        const origFn = new NativeFunction(orig, 'pointer', ['pointer', 'pointer']);
        Interceptor.replace(orig, new NativeCallback(function (haystack, needle) {
            if (needle.isNull()) return origFn(haystack, needle);
            const n = needle.readUtf8String().toLowerCase();
            if (HIDE_STRINGS.some(s => n.includes(s))) return ptr(0);
            return origFn(haystack, needle);
        }, 'pointer', ['pointer', 'pointer']));
    } catch (e) {}
});
try {
    const pthreadGetName = libc.getExportByName("pthread_getname_np");
    if (pthreadGetName) {
        const origFn = new NativeFunction(pthreadGetName, 'int', ['pointer', 'pointer', 'size_t']);
        Interceptor.replace(pthreadGetName, new NativeCallback(function (thread, buf, len) {
            const ret = origFn(thread, buf, len);
            if (ret === 0 && !buf.isNull()) {
                const name = buf.readUtf8String().toLowerCase();
                if (HIDE_STRINGS.some(s => name.includes(s))) {
                    buf.writeUtf8String("pool-spawner".substring(0, len - 1));
                }
            }
            return ret;
        }, 'int', ['pointer', 'pointer', 'size_t']));
    }
} catch (e) {}
