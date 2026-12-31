#!/usr/bin/env python3
"""portal_hook.py — attach the offline cold-start Frida hooks to PlayStation Portal Qmaster.

Loads portal_offline_hook.js (prefixed with the bundled frida-java-bridge) into the Qmaster
process over Frida (default 127.0.0.1:27045 via adb forward). Re-attaches automatically if Qmaster is
restarted (e.g. after portal_inject.py).

Hooks installed in Qmaster:
  - LandspeederModule.getAccessToken / signIn -> local in-memory offline UI session stub
  - RemotePlayClientModule.connectViaHomeAndInternetInParallel -> fills empty account fields
    from the app DBs, initializes RpNativeCoreLibrary/RemotePlayClientManager if needed.
"""
import argparse
import json
import os
import sys
import time

import frida

HERE = os.path.dirname(os.path.abspath(__file__))
PREFIX = os.path.join(HERE, "frida_java_bridge_prefix.js")
HOOK = os.path.join(HERE, "portal_offline_hook.js")


def build_src(key_class="auto", sysver="auto", eternal=False):
    with open(PREFIX, "r", encoding="utf-8") as f:
        pre = f.read()
    with open(HOOK, "r", encoding="utf-8") as f:
        tail = f.read()
    if eternal:
        tail = tail.replace("var ETERNAL_MODE = false;", "var ETERNAL_MODE = true;", 1)
    if key_class and key_class != "auto":
        tail = tail.replace("var KEY_CLASS = 'auto';", "var KEY_CLASS = %s;" % json.dumps(key_class), 1)
    if sysver and sysver != "auto":
        tail = tail.replace("var SYSVER_OVERRIDE = 'auto';", "var SYSVER_OVERRIDE = %s;" % json.dumps(sysver), 1)
    return pre + "\n" + tail


def redact_msg(m):
    if isinstance(m, dict) and m.get("type") == "send" and isinstance(m.get("payload"), dict):
        p = dict(m["payload"])
        for k in ("accountId", "onlineId", "token"):
            if p.get(k):
                p[k] = "<redacted>"
        if isinstance(p.get("repl"), dict):
            r = dict(p["repl"])
            for k in ("accountId", "onlineId"):
                if r.get(k):
                    r[k] = "<redacted>"
            p["repl"] = r
        return dict(m, payload=p)
    return m


def log_line(path, text):
    print(text, flush=True)
    if path:
        try:
            with open(path, "a", encoding="utf-8") as f:
                f.write(text + "\n")
        except Exception:
            pass


def find_qmaster(dev, exclude_pid=None):
    for p in dev.enumerate_processes():
        if "qmaster" in p.name.lower() and (exclude_pid is None or p.pid != exclude_pid):
            return p
    return None


def run_eternalize(args, src):
    """Attach to Qmaster, verify all hooks installed cleanly, eternalize in RAM, and detach."""
    dm = frida.get_device_manager()
    deadline = time.time() + args.timeout
    waited_boot = False

    while time.time() < deadline:
        dev = None
        p = None
        try:
            dev = dm.add_remote_device(args.device)
            p = find_qmaster(dev, exclude_pid=args.exclude_pid)
        except Exception as e:  # noqa: BLE001
            log_line(args.log, "[hook] device lookup retry: %r" % (e,))
            time.sleep(0.5)
            continue

        if p is None:
            time.sleep(0.4)
            continue

        # When attaching to a newly restarted Qmaster, allow Android Application init to finish.
        if args.exclude_pid is not None and not waited_boot:
            waited_boot = True
            time.sleep(1.5)

        sess = None
        sc = None
        events = []
        try:
            sess = dev.attach(p.pid)
            sc = sess.create_script(src)

            def on_msg(m, d):
                events.append(m)
                log_line(args.log, "[hook] " + json.dumps(redact_msg(m), ensure_ascii=False)[:1200])

            sc.on("message", on_msg)
            sc.load()

            t_wait = time.time() + min(12.0, max(2.0, deadline - time.time()))
            status = None
            while time.time() < t_wait:
                for m in list(events):
                    if m.get("type") == "send":
                        tag = (m.get("payload") or {}).get("t")
                        if tag in ("HOOK_READY", "HOOK_ALREADY_ACTIVE", "HOOK_INCOMPLETE"):
                            status = tag
                            break
                if status:
                    break
                time.sleep(0.2)

            if status == "HOOK_ALREADY_ACTIVE":
                log_line(args.log, "[hook] hooks already resident in Qmaster pid=%d (no action needed)" % p.pid)
                try:
                    sc.unload()
                except Exception:
                    pass
                try:
                    sess.detach()
                except Exception:
                    pass
                return 0

            if status == "HOOK_READY":
                sc.eternalize()
                try:
                    sess.detach()
                except Exception:
                    pass
                log_line(args.log, "[hook] eternalized in Qmaster pid=%d (PC no longer required until Portal reboot)" % p.pid)
                return 0

            # Qmaster may still be initializing its React Native classes; unload and retry cleanly.
            log_line(args.log, "[hook] Qmaster pid=%d not ready yet (%s); retrying..." % (p.pid, status or "timeout"))
            try:
                sc.unload()
            except Exception:
                pass
            try:
                sess.detach()
            except Exception:
                pass
            time.sleep(1.5)
        except Exception as e:  # noqa: BLE001
            log_line(args.log, "[hook] eternalize attempt failed on pid=%d: %r" % (p.pid, e))
            if sc is not None:
                try:
                    sc.unload()
                except Exception:
                    pass
            if sess is not None:
                try:
                    sess.detach()
                except Exception:
                    pass
            time.sleep(1.5)

    log_line(args.log, "[hook] ERROR: timed out after %.0fs waiting to eternalize hooks in Qmaster" % args.timeout)
    return 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--device", default=os.environ.get("PORTAL_FRIDA", "127.0.0.1:27045"))
    ap.add_argument("--log", default=os.path.join(HERE, "portal_hook.log"))
    ap.add_argument("--once", action="store_true", help="exit when the Qmaster session detaches")
    ap.add_argument("--eternalize", action="store_true",
                    help="leave hooks resident in Qmaster RAM via Script.eternalize() and exit")
    ap.add_argument("--exclude-pid", type=int, default=None,
                    help="wait for a new Qmaster PID different from this PID (used with --eternalize after restart)")
    ap.add_argument("--timeout", type=float, default=35.0,
                    help="timeout in seconds for --eternalize mode (default: 35)")
    ap.add_argument("--key-class", default="auto",
                    help="SQLCipher passphrase provider class in Qmaster, or 'auto' (default: auto via AndroidKeyStore)")
    ap.add_argument("--sysver", default="auto",
                    help="DWC version string passed to RpNativeCoreLibrary.init, or 'auto' (default: auto-detected from Qmaster)")
    args = ap.parse_args()

    src = build_src(args.key_class, args.sysver, eternal=args.eternalize)
    if args.eternalize:
        return run_eternalize(args, src)
    dm = frida.get_device_manager()
    sess = None
    attached_pid = None
    detached_once = {"flag": False}

    def on_detach(reason, *_):
        log_line(args.log, "[hook] detached: %s" % reason)
        if args.once:
            detached_once["flag"] = True

    while True:
        if args.once and detached_once["flag"]:
            return 0
        try:
            dev = dm.add_remote_device(args.device)
            p = find_qmaster(dev)
            if p is None:
                sess = None
                attached_pid = None
                log_line(args.log, "[hook] Qmaster not found; retrying...")
                time.sleep(2)
                continue
            if sess is None or attached_pid != p.pid:
                try:
                    if sess is not None:
                        try:
                            sess.detach()
                        except Exception:
                            pass
                    sess = dev.attach(p.pid)
                    attached_pid = p.pid
                    sc = sess.create_script(src)
                    sc.on("message", lambda m, d: log_line(args.log, "[hook] " + json.dumps(redact_msg(m), ensure_ascii=False)[:1200]))
                    sc.on("destroyed", lambda *_: log_line(args.log, "[hook] script destroyed"))
                    sess.on("detached", on_detach)
                    sc.load()
                    log_line(args.log, "[hook] attached to Qmaster pid=%d" % p.pid)
                except Exception as e:  # noqa: BLE001
                    log_line(args.log, "[hook] attach/load error: %r" % (e,))
                    sess = None
                    attached_pid = None
                    time.sleep(2)
        except KeyboardInterrupt:
            return 0
        except Exception as e:  # noqa: BLE001
            log_line(args.log, "[hook] loop error: %r" % (e,))
        time.sleep(2)


if __name__ == "__main__":
    sys.exit(main())
