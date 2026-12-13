(function() {
    var libc = Process.getModuleByName("libc.so");
    var HIDE = ["frida", "gum-js", "gmain", "gdbus", "gum-js-loop", "linjector", "pool-frida", "pool-spawner", "sys_upd", "libsys"];
    var PORTS = ["69A2", "69A3", "A4CB", "15B3"];

    function errno(n) {
        var p = libc.getExportByName("__errno");
        new NativeFunction(p, "pointer", [])()[0].writeS32(n);
    }

    var openPtr = libc.getExportByName("open");
    var realOpen = new NativeFunction(openPtr, "int", ["pointer", "int", "int"]);
    var mapsFd = -1;
    var netFds = {};
    var taskFds = {};

    Interceptor.replace(openPtr, new NativeCallback(function(p, f, m) {
        if (!p.isNull()) {
            var path = p.readUtf8String().toLowerCase();
            for (var i = 0; i < HIDE.length; i++) {
                if (path.indexOf(HIDE[i]) !== -1) { errno(2); return -1; }
            }
        }
        var fd = realOpen(p, f, m);
        if (fd >= 0 && !p.isNull()) {
            var orig = p.readUtf8String();
            if (orig.indexOf("/proc/self/maps") !== -1) mapsFd = fd;
            if (orig.indexOf("/tcp") !== -1) netFds[fd] = true;
            if (orig.indexOf("/proc/self/task/") !== -1) taskFds[fd] = true;
            if (orig.indexOf("/proc/self/status") !== -1) taskFds[fd] = true;
        }
        return fd;
    }, "int", ["pointer", "int", "int"]));

    ["access", "stat", "lstat", "readlink"].forEach(function(n) {
        try {
            var pt = libc.getExportByName(n);
            if (!pt) return;
            var fn = new NativeFunction(pt, "int", ["pointer", "pointer", "pointer"]);
            Interceptor.replace(pt, new NativeCallback(function(pp, a2, a3) {
                if (!pp.isNull()) {
                    var path = pp.readUtf8String().toLowerCase();
                    for (var i = 0; i < HIDE.length; i++) {
                        if (path.indexOf(HIDE[i]) !== -1) { errno(2); return -1; }
                    }
                }
                return fn(pp, a2, a3);
            }, "int", ["pointer", "pointer", "pointer"]));
        } catch (e) {}
    });

    var readPtr = libc.getExportByName("read");
    var realRead = new NativeFunction(readPtr, "ssize_t", ["int", "pointer", "size_t"]);

    Interceptor.replace(readPtr, new NativeCallback(function(fd, buf, count) {
        var ret = realRead(fd, buf, count);
        if (ret <= 0) return ret;

        if (fd === mapsFd) {
            var t = buf.readUtf8String(ret);
            var changed = false;
            for (var i = 0; i < HIDE.length; i++) {
                var re = new RegExp(HIDE[i], "gi");
                if (re.test(t)) { t = t.replace(re, "x".repeat(HIDE[i].length)); changed = true; }
            }
            if (changed) { buf.writeUtf8String(t); return t.length; }
        } else if (netFds[fd]) {
            var lines = buf.readUtf8String(ret).split("\n");
            var kept = [];
            for (var j = 0; j < lines.length; j++) {
                var parts = lines[j].trim().split(/\s+/);
                if (parts.length < 2) { kept.push(lines[j]); continue; }
                var port = parts[1].split(":")[1];
                if (PORTS.indexOf(port) === -1) kept.push(lines[j]);
            }
            var nt = kept.join("\n");
            if (nt.length !== ret) { buf.writeUtf8String(nt); return nt.length; }
        } else if (taskFds[fd]) {
            var t2 = buf.readUtf8String(ret);
            if (t2.indexOf("TracerPid:") !== -1) {
                t2 = t2.replace(/TracerPid:\s*\d+/g, "TracerPid:\t0");
                buf.writeUtf8String(t2);
                return t2.length;
            }
            for (var k = 0; k < HIDE.length; k++) {
                if (t2.toLowerCase().indexOf(HIDE[k]) !== -1) {
                    var t3 = t2.replace(new RegExp(HIDE[k], "gi"), "pool-spawner");
                    buf.writeUtf8String(t3);
                    return t3.length;
                }
            }
        }
        return ret;
    }, "ssize_t", ["int", "pointer", "size_t"]));

    Java.perform(function() {
        try {
            var att = Java.use("com.oculus.attestation.OculusAttestation");
            att.generateToken.implementation = function() {
                return "ATTESTATION_TOKEN";
            };
        } catch (e) {}
    });
})();