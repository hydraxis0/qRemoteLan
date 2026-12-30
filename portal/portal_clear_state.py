#!/usr/bin/env python3
"""Clears ONLY the injected PS5/DWC state in Qmaster without touching
onboarding, language, or user preferences.

Removes:
  - user-data.db  -> encrypted_persistent_data: selectedDuid, hasSelectedConsoleBefore
  - core_cache.db -> core_cache: row rn-remote-play-host-info-context
  - shared_prefs/qmaster.xml -> RemotePlayState with hasSelectedConsole=false
  - files/data.bin (encrypted DWC container)

Requires frida-server running on the Portal and Qmaster active.
Usage: python3 portal_clear_state.py --device 127.0.0.1:27045
"""
import argparse
import datetime
import json
import os
import sys
import time

import frida

HERE = os.path.dirname(os.path.abspath(__file__))
PREFIX = os.path.join(HERE, "frida_java_bridge_prefix.js")


def prefix():
    with open(PREFIX, "r", encoding="utf-8") as f:
        return f.read()


def attach_qmaster(dev):
    for p in dev.enumerate_processes():
        if "qmaster" in p.name.lower():
            return p
    raise RuntimeError("Qmaster process not found over Frida (%s)" % dev)


def run_messages(device, src, timeout=15.0):
    dev = frida.get_device_manager().add_remote_device(device)
    p = attach_qmaster(dev)
    sess = dev.attach(p.pid)
    sc = sess.create_script(src)
    msgs = []

    def on_msg(m, d):
        msgs.append(m)

    sc.on("message", on_msg)
    sc.load()
    t0 = time.time()
    res = {}
    while time.time() - t0 < timeout:
        for m in msgs:
            if m.get("type") == "send":
                payload = m.get("payload") or {}
                res[payload.get("t")] = payload
            else:
                res.setdefault("_errors", []).append(m)
        if "CLEAR_DONE" in res or "CLEAR_ERR" in res:
            break
        time.sleep(0.2)
    try:
        sess.detach()
    except Exception:
        pass
    return res


def clear_state_src(key_class="fc.b"):
    cgs = ('{"cgsStatus":0,"isNetworkQualityLow":false,"gameTitle":"","iconUri":"",'
           '"maxResolution":1080,"hqMode":0}')
    quick = '{"mode":"home","isHQModeSupported":true}'
    rp = {
        "remotePlayState": "Idle",
        "isNetworkQualityLow": False,
        "isStreamingProhibited": False,
        "passcodeStatus": 0,
        "hasSelectedConsole": False,
        "selectedConsoleTitle": "",
        "bitrateMode": "High",
    }
    import xml.sax.saxutils as sx
    rp_s = json.dumps(rp, separators=(",", ":"))
    xml = (
        "<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\n"
        "<map>\n"
        '    <string name="CGSState">%s</string>\n'
        '    <string name="QuickMenuState">%s</string>\n'
        '    <string name="RemotePlayState">%s</string>\n'
        "</map>\n" % (sx.escape(cgs), sx.escape(quick), sx.escape(rp_s))
    )
    xmlhex = ",".join(str(b) for b in xml.encode("utf-8"))
    tail = r"""
init_frida_java_bridge();
(function() {
  var J = frida_java_bridge_default;
  function s(x) { try { return "" + x; } catch (e) { return "ERR"; } }
  J.perform(function() {
    try {
      var AT = J.use('android.app.ActivityThread');
      var ctx = AT.currentApplication().getApplicationContext();
      var KB = J.use(__KEY_CLASS__);
      var pass = "" + KB.$new(ctx).b();
      var SQLDB = J.use('net.sqlcipher.database.SQLiteDatabase');
      var base = "/data/user/0/com.playstation.qlite.qmaster";
      function ex(db, sql) {
        try { db.execSQL(sql); return "ok"; } catch (e) { return "ERR:" + e; }
      }
      var db1 = SQLDB.openDatabase(base + '/databases/user-data.db', pass, null, 0);
      send({t: 'DEL_DUID', v: ex(db1, "DELETE FROM encrypted_persistent_data WHERE key='selectedDuid'")});
      send({t: 'DEL_HAS', v: ex(db1, "DELETE FROM encrypted_persistent_data WHERE key='hasSelectedConsoleBefore'")});
      try { db1.close(); } catch (e) {}
      var db2 = SQLDB.openDatabase(base + '/databases/core_cache.db', pass, null, 0);
      send({t: 'DEL_CACHE', v: ex(db2, "DELETE FROM core_cache WHERE module='rn-remote-play-host-info-context'")});
      try { db2.close(); } catch (e) {}
      var XMLHEX = "__XMLHEX__";
      var xnums = XMLHEX.split(',').map(function(x) { return parseInt(x, 10); });
      var xarr = J.array('byte', xnums);
      var fos = J.use('java.io.FileOutputStream').$new(base + '/shared_prefs/qmaster.xml');
      fos.write(xarr);
      fos.close();
      send({t: 'W_XML', n: xnums.length});
      try {
        var F = J.use('java.io.File');
        var f = F.$new(base + '/files/data.bin');
        if (f.exists()) { send({t: 'DEL_DATA_BIN', v: f.delete() ? 'ok' : 'err'}); }
        else { send({t: 'DEL_DATA_BIN', v: 'absent'}); }
      } catch (e) { send({t: 'DEL_DATA_BIN', v: 'ERR:' + e}); }
      send({t: 'CLEAR_DONE'});
    } catch (e) {
      send({t: 'CLEAR_ERR', e: s(e), st: s(e.stack || '')});
    }
  });
})();
"""
    # The Frida Java bridge prefix opens an IIFE that must be closed at the end.
    return prefix() + "\n" + tail.replace("__XMLHEX__", xmlhex).replace("__KEY_CLASS__", json.dumps(key_class)) + "\n})();\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--device", default=os.environ.get("PORTAL_FRIDA", "127.0.0.1:27045"))
    ap.add_argument("--key-class", default="fc.b",
                    help="SQLCipher passphrase provider class in Qmaster (default: fc.b for Qmaster 7.3.0)")
    args = ap.parse_args()
    res = run_messages(args.device, clear_state_src(args.key_class))
    print(json.dumps(res, ensure_ascii=False, indent=1)[:2000])
    if "CLEAR_DONE" not in res or "CLEAR_ERR" in res:
        print("ERROR: failed to clear PS5 state in Qmaster", file=sys.stderr)
        return 2
    # Missing-table errors are acceptable on an already clean Qmaster state.
    for k in ("DEL_DUID", "DEL_HAS", "DEL_CACHE"):
        v = str(res.get(k, {}).get("v", ""))
        if v.startswith("ERR:") and "no such table" not in v.lower():
            print("ERROR: %s -> %s" % (k, v), file=sys.stderr)
            return 3
    print("OK: PS5/DWC state cleared from Qmaster (DBs and qmaster.xml); onboarding preserved")
    return 0


if __name__ == "__main__":
    sys.exit(main())
