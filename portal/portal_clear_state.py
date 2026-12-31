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


def clear_state_src(key_class="auto"):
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
  function getDbPass(ctx, keyClass) {
    if (keyClass && keyClass !== 'auto') {
      var KB = J.use(keyClass);
      var inst = KB.$new(ctx);
      if (typeof inst.b === 'function') return '' + inst.b();
      if (typeof inst.c === 'function') return '' + inst.c();
      throw new Error('key class ' + keyClass + ' has no b()/c() method');
    }
    var sp = ctx.getSharedPreferences('mdbek', 0);
    var encStr = sp.getString('encrypted_key', null);
    var ivStr = sp.getString('iv', null);
    if (encStr !== null && encStr !== undefined && ivStr !== null && ivStr !== undefined) {
      var B64 = J.use('android.util.Base64');
      var enc = B64.decode.overload('java.lang.String', 'int').call(B64, encStr, 0);
      var iv = B64.decode.overload('java.lang.String', 'int').call(B64, ivStr, 0);
      var KS = J.use('java.security.KeyStore');
      var ks = KS.getInstance.overload('java.lang.String').call(KS, 'AndroidKeyStore');
      ks.load.overload('java.security.KeyStore$LoadStoreParameter').call(ks, null);
      var key = ks.getKey('db_encryption_key', null);
      if (!key) throw new Error('AndroidKeyStore alias db_encryption_key not found');
      var Cipher = J.use('javax.crypto.Cipher');
      var IvSpec = J.use('javax.crypto.spec.IvParameterSpec');
      var c = Cipher.getInstance.overload('java.lang.String').call(Cipher, 'AES/CBC/PKCS7Padding');
      c.init.overload('int', 'java.security.Key', 'java.security.spec.AlgorithmParameterSpec')
        .call(c, 2, key, IvSpec.$new(iv));
      var dec = c.doFinal.overload('[B').call(c, enc);
      var parts = [];
      for (var i = 0; i < dec.length; i++) {
        var v = dec[i] & 0xff;
        parts.push(String(v > 127 ? v - 256 : v));
      }
      return parts.join(',');
    }
    var fallbacks = ['fc.b', 'wb.b'];
    for (var k = 0; k < fallbacks.length; k++) {
      try { return '' + J.use(fallbacks[k]).$new(ctx).b(); } catch (_) {}
    }
    throw new Error('mdbek SharedPreferences empty and no fallback key provider matched (pass --key-class)');
  }
  function openCipherDb(path, pass, flags) {
    var SQLDB = null;
    try { SQLDB = J.use('net.sqlcipher.database.SQLiteDatabase'); } catch (_) {}
    if (SQLDB) {
      return SQLDB.openDatabase(path, pass, null, flags);
    }
    var ZDB = J.use('net.zetetic.database.sqlcipher.SQLiteDatabase');
    return ZDB.openDatabase.overload(
      'java.lang.String', 'java.lang.String',
      'net.zetetic.database.sqlcipher.SQLiteDatabase$CursorFactory', 'int',
      'net.zetetic.database.DatabaseErrorHandler'
    ).call(ZDB, path, pass, null, flags, null);
  }
  J.perform(function() {
    try {
      var AT = J.use('android.app.ActivityThread');
      var ctx = AT.currentApplication().getApplicationContext();
      var pass = getDbPass(ctx, __KEY_CLASS__);
      var base = "/data/user/0/com.playstation.qlite.qmaster";
      function ex(db, sql) {
        try { db.execSQL(sql); return "ok"; } catch (e) { return "ERR:" + e; }
      }
      var db1 = openCipherDb(base + '/databases/user-data.db', pass, 0);
      send({t: 'DEL_DUID', v: ex(db1, "DELETE FROM encrypted_persistent_data WHERE key='selectedDuid'")});
      send({t: 'DEL_HAS', v: ex(db1, "DELETE FROM encrypted_persistent_data WHERE key='hasSelectedConsoleBefore'")});
      try { db1.close(); } catch (e) {}
      var db2 = openCipherDb(base + '/databases/core_cache.db', pass, 0);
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
    ap.add_argument("--key-class", default="auto",
                    help="SQLCipher passphrase provider class in Qmaster, or 'auto' (default: auto via AndroidKeyStore)")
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
