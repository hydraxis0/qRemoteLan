#!/usr/bin/env python3
"""portal_inject.py — inject a PS5 DWC profile (data.bin TLV) into PlayStation Portal Qmaster.

What it does (over Frida, inside the Qmaster process; no root needed for the writes):
  1. Captures Qmaster's 16-byte data.bin encryption key from libremoteplay.so
     (locates the key constructor dynamically via ARM64 pattern scan for inline
     "data.bin" construction, storing the key at object+8; triggered via
     rpCoreGetRegisteredDeviceInfo).
  2. Builds the 688-byte encrypted container Qmaster expects for files/data.bin:
        header 32 B: [0]=0x00, [1]=0x02, IV at [7..22] (rest unused)
        from +0x20:  AES-128-CBC / PKCS#7 of the 643-byte TLV
  3. Writes:
        files/data.bin
        shared_prefs/qmaster.xml (RemotePlayState: hasSelectedConsole=true, title=<nickname>)
        databases/user-data.db: selectedDuid=<DUID>, hasSelectedConsoleBefore=YES
        databases/core_cache.db: rn-remote-play-host-info-context / fetchClientList:
                                 {"parsedBody":{"clients":[{duid, device:{name, deviceType:"PS5"}}]}}
  4. Prints a reminder to restart Qmaster and run portal_hook.py (runtime Frida hooks).

Usage:
    python3 portal_inject.py --tlv data.bin
    python3 portal_inject.py --ps5 http://192.168.1.50:19100
    python3 portal_inject.py --ps5 http://192.168.1.50:19100 --device 127.0.0.1:27045

Requires: frida (python), cryptography, and frida-server reachable over TCP
(default 127.0.0.1:27045 via `adb forward` from start_portal_frida.sh).
"""
import argparse
import base64
import datetime
import hashlib
import json
import os
import secrets
import struct
import sys
import time
import urllib.request

import frida

HERE = os.path.dirname(os.path.abspath(__file__))
PREFIX = os.path.join(HERE, "frida_java_bridge_prefix.js")
PORTAL_BASE = "/data/user/0/com.playstation.qlite.qmaster"
DATA_PATH = PORTAL_BASE + "/files/data.bin"
DB_PATH = PORTAL_BASE + "/databases"
QMASTER_DEFAULT = "127.0.0.1:27045"
KEY_OFFSET_DEFAULT = None
KEY_CLASS_DEFAULT = "auto"

JS_DB_HELPERS = r"""
  function getDbPass(J, ctx, keyClass) {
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
  function openCipherDb(J, path, pass, flags) {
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
"""


def parse_key_offset(val):
    if val is None or str(val).strip().lower() == "auto":
        return None
    return int(str(val), 0)

TAG1_LEN = 0x1A2
OFF_NICK = 0xD3
OFF_MAC = 0xBF
OFF_DUID = 0x161


def cstr(b):
    return b.split(b"\x00", 1)[0].decode("utf-8", "replace")


def parse_tlv(data):
    if len(data) != 0x283:
        raise SystemExit("ERROR: expected 643-byte TLV data.bin, got %d bytes" % len(data))
    i = 0
    tag1 = None
    while i + 8 <= len(data):
        tag, ln = struct.unpack_from("<II", data, i)
        i += 8
        if tag == 0xFFFFFFFF:
            break
        payload = data[i:i + ln]
        if len(payload) < ln:
            raise SystemExit("ERROR: truncated TLV tag %d" % tag)
        i += ln
        if tag == 1:
            tag1 = payload
    if tag1 is None or len(tag1) < TAG1_LEN:
        raise SystemExit("ERROR: no valid tag1 in TLV")
    duid = cstr(tag1[OFF_DUID:OFF_DUID + 0x40])
    if len(duid) != 0x40:
        raise SystemExit("ERROR: DUID length %d (expected 64)" % len(duid))
    return {
        "duid": duid,
        "nickname": cstr(tag1[OFF_NICK:OFF_NICK + 0x7D]) or "PS5",
        "mac": cstr(tag1[OFF_MAC:OFF_MAC + 12]),
    }


def load_tlv(args):
    if args.ps5:
        url = args.ps5.rstrip("/")
        if not url.endswith("/data.bin"):
            url += "/data.bin"
        with urllib.request.urlopen(url, timeout=10) as r:
            data = r.read()
    else:
        with open(args.tlv, "rb") as f:
            data = f.read()
    return data


def prefix():
    with open(PREFIX, "r", encoding="utf-8") as f:
        return f.read()


def attach_qmaster(dev):
    for p in dev.enumerate_processes():
        if "qmaster" in p.name.lower():
            return p
    raise SystemExit("ERROR: Qmaster process not found over Frida (%s)" % dev)


def run_messages(src, want, timeout=12.0):
    """Load a temporary script, collect messages until all names in want are seen."""
    dev = frida.get_device_manager().add_remote_device(DEVICE)
    p = attach_qmaster(dev)
    sess = dev.attach(p.pid)
    sc = sess.create_script(src)
    msgs = []

    def on_msg(m, d):
        msgs.append(m)

    sc.on("message", on_msg)
    sc.load()
    t0 = time.time()
    seen = set()
    while time.time() - t0 < timeout:
        for m in msgs:
            if m.get("type") == "send":
                seen.add((m.get("payload") or {}).get("t"))
        if want and want.issubset(seen):
            break
        time.sleep(0.2)
    try:
        sess.detach()
    except Exception:
        pass
    out = {}
    for m in msgs:
        if m.get("type") == "send":
            out[(m.get("payload") or {}).get("t")] = (m.get("payload") or {})
        else:
            out.setdefault("_errors", []).append(m)
    return out


def phase_a_src(key_offset=KEY_OFFSET_DEFAULT, key_class=KEY_CLASS_DEFAULT):
    tail = r"""
init_frida_java_bridge();
(function() {
  var J = frida_java_bridge_default;
__DB_HELPERS__
  function findDataKeyOffset(mod) {
    var ranges = mod.enumerateRanges('r-x');
    var seen = {};
    var hits = [];
    var CHUNK = 1048576;
    var OVERLAP = 512;
    for (var r = 0; r < ranges.length; r++) {
      var rg = ranges[r];
      if (rg.size < 64) continue;
      for (var pos = 0; pos < rg.size; pos += CHUNK) {
        var start = pos >= OVERLAP ? (pos - OVERLAP) : 0;
        var end = Math.min(rg.size, pos + CHUNK);
        var bytesLen = (end - start) & ~3;
        if (bytesLen < 64) continue;
        var raw = rg.base.add(start).readByteArray(bytesLen);
        if (!raw) continue;
        var u32 = new Uint32Array(raw);
        var n = u32.length;
        for (var i = 0; i + 10 < n; i++) {
          var w = u32[i];
          if (((w & 0xFFFFFFE0) >>> 0) !== 0xD28C2C80) continue;
          var reg = w & 0x1F;
          var k1 = false, k2 = false, k3 = false;
          for (var j = 1; j < 10; j++) {
            var wj = u32[i + j];
            if ((wj & 0x1F) !== reg) continue;
            var op = (wj & 0xFFFFFFE0) >>> 0;
            if (op === 0xF2AC2E80) k1 = true;
            else if (op === 0xF2CC45C0) k2 = true;
            else if (op === 0xF2EDCD20) k3 = true;
          }
          if (!k1 || !k2 || !k3) continue;
          for (var back = 1; back < 80 && (i - back) >= 1; back++) {
            var pw = u32[i - back];
            if (((pw & 0xFFC003FF) >>> 0) === 0xD10003FF) {
              var prev = u32[i - back - 1];
              var isBound = (prev === 0xD65F03C0) ||
                            (((prev >>> 26) & 0x3F) === 0x25) ||
                            (prev === 0xD503201F) ||
                            (prev === 0xD4200020);
              if (isBound) {
                var rel = rg.base.add(start + (i - back) * 4).sub(mod.base);
                var key = rel.toString();
                if (!seen[key]) {
                  seen[key] = true;
                  hits.push(rel);
                }
                break;
              }
            }
          }
        }
      }
    }
    return hits;
  }
  try {
    var mod = Process.getModuleByName('libremoteplay.so');
    var explicitOff = __KEY_OFFSET__;
    var targetOff = null;
    if (explicitOff !== null) {
      targetOff = ptr(explicitOff);
      send({t: 'KEY_OFF', offset: targetOff.toString(), mode: 'explicit'});
    } else {
      var hits = findDataKeyOffset(mod);
      if (hits.length !== 1) {
        send({t: 'NATIVE_HOOK_ERR', e: 'expected 1 data.bin key function in libremoteplay.so, found ' + hits.length + ' (override with --key-offset)'});
      } else {
        targetOff = hits[0];
        send({t: 'KEY_OFF', offset: targetOff.toString(), mode: 'scan'});
      }
    }
    if (targetOff !== null) {
      Interceptor.attach(mod.base.add(targetOff), {
        onEnter: function(args) { this.obj = args[0]; },
        onLeave: function(ret) {
          try {
            var b = new Uint8Array(this.obj.add(8).readByteArray(16));
            var s = '';
            for (var i = 0; i < 16; i++) s += ('0' + b[i].toString(16)).slice(-2);
            send({t: 'DATA_KEY', key: s});
          } catch (e) { send({t: 'DATA_KEY_ERR', e: '' + e}); }
        }
      });
    }
  } catch (e) { send({t: 'NATIVE_HOOK_ERR', e: '' + e}); }
  J.perform(function() {
    try {
      var AT = J.use('android.app.ActivityThread');
      var ctx = AT.currentApplication().getApplicationContext();
      var pass = getDbPass(J, ctx, __KEY_CLASS__);
      send({t: 'DB_PASS', pass: pass});
      try {
        var RPN = J.use('com.playstation.newcore.RpNativeCoreLibrary');
        var Info = J.use('com.playstation.newcore.RpNativeCoreLibrary$RPCoreRegisteredInfo');
        var info = Info.$new();
        RPN.rpCoreGetRegisteredDeviceInfo(info);
      } catch (e) { send({t: 'TRIGGER_ERR', e: '' + e}); }
    } catch (e) { send({t: 'PHASE_A_ERR', e: '' + e, st: '' + (e.stack || '')}); }
    send({t: 'PHASE_A_DONE'});
  });
})();
})();
"""
    off_js = "null" if key_offset is None else hex(key_offset)
    tail = (tail.replace("__DB_HELPERS__", JS_DB_HELPERS)
                .replace("__KEY_OFFSET__", off_js)
                .replace("__KEY_CLASS__", json.dumps(key_class)))
    return prefix() + "\n" + tail


def build_container(tlv, key):
    from cryptography.hazmat.primitives import padding as sympadding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    iv = secrets.token_bytes(16)
    padder = sympadding.PKCS7(128).padder()
    padded = padder.update(tlv) + padder.finalize()
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    ct = enc.update(padded) + enc.finalize()
    hdr = bytearray(32)
    hdr[0] = 0x00
    hdr[1] = 0x02
    hdr[7:23] = iv
    out = bytes(hdr) + ct
    assert len(out) == 688, len(out)
    return out


def xml_escape(s):
    return (s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
             .replace('"', "&quot;"))


def build_qmaster_xml(nickname):
    rp_state = {
        "remotePlayState": "Idle",
        "isNetworkQualityLow": False,
        "isStreamingProhibited": False,
        "passcodeStatus": 0,
        "hasSelectedConsole": True,
        "selectedConsoleTitle": nickname,
        "bitrateMode": "High",
    }
    rp_s = json.dumps(rp_state, separators=(",", ":"))
    cgs_s = ('{"cgsStatus":0,"isNetworkQualityLow":false,"gameTitle":"","iconUri":"",'
             '"maxResolution":1080,"hqMode":0}')
    quick_s = '{"mode":"home","isHQModeSupported":true}'
    return (
        "<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\n"
        "<map>\n"
        '    <string name="CGSState">%s</string>\n'
        '    <string name="QuickMenuState">%s</string>\n'
        '    <string name="RemotePlayState">%s</string>\n'
        "</map>\n" % (xml_escape(cgs_s), xml_escape(quick_s), xml_escape(rp_s))
    )


def sql_escape(s):
    return s.replace("'", "''")


def phase_b_src(tlv_info, container, qmaster_xml, key_class=KEY_CLASS_DEFAULT):
    duid = tlv_info["duid"]
    name = tlv_info["nickname"]
    now = datetime.datetime.now(datetime.timezone.utc)
    iso = now.strftime("%Y-%m-%dT%H:%M:%S.") + ("%03dZ" % (now.microsecond // 1000))
    http_date = now.strftime("%a, %d %b %Y %H:%M:%S GMT")
    cached = {
        "parsedBody": {"clients": [{
            "duid": duid,
            "device": {"name": name, "deviceType": "PS5", "updatedDateTime": iso},
            "deviceProperties": [],
        }]},
        "headers": {"map": {
            "cache-control": "no-store, max-age=0",
            "content-length": "210",
            "content-type": "application/json",
            "date": http_date,
            "server": "BaseHTTP/0.6 Python/3.14.7",
        }},
    }
    cached_s = json.dumps(cached, separators=(",", ":"))
    hexbytes = ",".join(str(b) for b in container)
    payload = {
        "duid": duid, "name": name, "cached": cached_s, "iso": iso,
        "xml": qmaster_xml, "base": PORTAL_BASE, "key_class": key_class,
    }
    # JS string literals via JSON dumps
    pj = json.dumps(payload)
    tail = r"""
init_frida_java_bridge();
(function() {
  var J = frida_java_bridge_default;
  var P = __PAYLOAD__;
  var HEX = "__HEX__";
  function s(x) { try { return "" + x; } catch (e) { return "ERR:" + e; } }
__DB_HELPERS__
  J.perform(function() {
    try {
      var AT = J.use('android.app.ActivityThread');
      var ctx = AT.currentApplication().getApplicationContext();
      var pass = getDbPass(J, ctx, P.key_class);
      function exec(db, sql) {
        try { db.execSQL(sql); return "ok"; } catch (e) { return "ERR:" + e; }
      }
      function q(db, sql) {
        var cur = null;
        var c = null;
        try {
          cur = db.rawQuery.overload('java.lang.String', '[Ljava.lang.String;').call(db, sql, null);
          if (!cur) return "";
          c = J.cast(cur, J.use('android.database.Cursor'));
          if (!c.moveToFirst() || c.isNull(0)) return "";
          var val = c.getString(0);
          return (val === null || val === undefined) ? "" : ("" + val);
        } catch (e) {
          return "ERR:" + e;
        } finally {
          try { if (c) c.close(); else if (cur) cur.close(); } catch (_) {}
        }
      }
      // user-data.db
      var db1 = openCipherDb(J, P.base + '/databases/user-data.db', pass, 0);
      send({t: 'U1', v: exec(db1, "INSERT OR REPLACE INTO encrypted_persistent_data(key,data) VALUES('selectedDuid','" + P.duid.replace(/'/g, "''") + "')")});
      send({t: 'U2', v: exec(db1, "INSERT OR REPLACE INTO encrypted_persistent_data(key,data) VALUES('hasSelectedConsoleBefore','YES')")});
      try { db1.close(); } catch (e) {}
      // core_cache.db
      var db2 = openCipherDb(J, P.base + '/databases/core_cache.db', pass, 0);
      var csql = "INSERT OR REPLACE INTO core_cache(module,key,data,timeStamp) VALUES('rn-remote-play-host-info-context','fetchClientList:','" +
                 P.cached.replace(/'/g, "''") + "','" + P.iso.replace(/'/g, "''") + "')";
      send({t: 'C1', v: exec(db2, csql)});
      try { db2.close(); } catch (e) {}
      // verify
      var db3 = openCipherDb(J, P.base + '/databases/user-data.db', pass, 1);
      send({t: 'V_DUID', v: q(db3, "SELECT data FROM encrypted_persistent_data WHERE key='selectedDuid'")});
      try { db3.close(); } catch (e) {}
      var db4 = openCipherDb(J, P.base + '/databases/core_cache.db', pass, 1);
      send({t: 'V_CACHE', v: q(db4, "SELECT data FROM core_cache WHERE module='rn-remote-play-host-info-context'")});
      try { db4.close(); } catch (e) {}
      // write data.bin (688-byte encrypted container)
      var nums = HEX.split(',').map(function(x) { return parseInt(x, 10); });
      var arr = J.array('byte', nums);
      var fos = J.use('java.io.FileOutputStream').$new(P.base + '/files/data.bin');
      fos.write(arr);
      fos.close();
      send({t: 'W_DATA', n: nums.length});
      // write qmaster.xml (bytes via FileOutputStream: avoids FileWriter overload issues)
      var XML_HEX = "__XMLHEX__";
      var xnums = XML_HEX.split(',').map(function(x) { return parseInt(x, 10); });
      var xarr = J.array('byte', xnums);
      var fos2 = J.use('java.io.FileOutputStream').$new(P.base + '/shared_prefs/qmaster.xml');
      fos2.write(xarr);
      fos2.close();
      send({t: 'W_XML', n: xnums.length});
      send({t: 'PHASE_B_DONE'});
    } catch (e) {
      send({t: 'PHASE_B_ERR', e: s(e), st: s(e.stack || '')});
    }
  });
})();
})();
"""
    xmlhex = ",".join(str(b) for b in qmaster_xml.encode("utf-8"))
    tail = (tail.replace("__DB_HELPERS__", JS_DB_HELPERS)
                .replace("__PAYLOAD__", pj)
                .replace("__HEX__", hexbytes)
                .replace("__XMLHEX__", xmlhex))
    return prefix() + "\n" + tail


def main():
    global DEVICE
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--tlv", help="path to 643-byte TLV data.bin (PS5 payload /data.bin)")
    g.add_argument("--ps5", help="http://<ps5>:19100 (downloads /data.bin)")
    ap.add_argument("--device", default=os.environ.get("PORTAL_FRIDA", QMASTER_DEFAULT))
    ap.add_argument("--key-offset", type=parse_key_offset, default=KEY_OFFSET_DEFAULT,
                    help="offset in libremoteplay.so for the 16-byte data.bin key, or 'auto' (default: auto-detected at runtime)")
    ap.add_argument("--key-class", default=KEY_CLASS_DEFAULT,
                    help="SQLCipher passphrase provider class in Qmaster, or 'auto' (default: auto via AndroidKeyStore)")
    ap.add_argument("--show-secrets", action="store_true",
                    help="print captured AES/DB keys in plaintext (omitted by default to avoid terminal/log leaks)")
    args = ap.parse_args()
    DEVICE = args.device

    tlv = load_tlv(args)
    info = parse_tlv(tlv)
    print("TLV: %d bytes  name=%s  mac=%s  duid=%s" % (len(tlv), info["nickname"], info["mac"], info["duid"]))

    # Phase A: DB passphrase + native data key
    res = run_messages(phase_a_src(args.key_offset, args.key_class), {"DB_PASS", "DATA_KEY", "PHASE_A_DONE"}, timeout=12)
    if "KEY_OFF" in res:
        ko = res["KEY_OFF"]
        print("Resolved libremoteplay.so key function: %s (%s)" % (ko.get("offset"), ko.get("mode")))
    if "DB_PASS" not in res or "DATA_KEY" not in res:
        safe_res = {}
        for k, v in res.items():
            if not args.show_secrets and k in ("DB_PASS", "DATA_KEY") and isinstance(v, dict):
                safe_res[k] = {sk: ("<redacted>" if sk in ("pass", "key") else sv) for sk, sv in v.items()}
            else:
                safe_res[k] = v
        print("ERROR: phase A failed:", json.dumps(safe_res, ensure_ascii=False)[:1500], file=sys.stderr)
        return 2
    key_hex = res["DATA_KEY"].get("key", "")
    try:
        key = bytes.fromhex(key_hex)
    except Exception as e:
        shown = key_hex if args.show_secrets else ("<redacted len=%d>" % len(key_hex))
        print("ERROR: bad data key %r (%s)" % (shown, e), file=sys.stderr)
        return 2
    if args.show_secrets:
        print("Captured Qmaster data key:", key_hex)
    else:
        print("Captured Qmaster data key: <redacted %d bytes>" % len(key))

    container = build_container(tlv, key)
    print("688-byte container: sha256=%s" % hashlib.sha256(container).hexdigest())
    print("  header: %s" % container[:32].hex())

    xml = build_qmaster_xml(info["nickname"])
    resb = run_messages(phase_b_src(info, container, xml, args.key_class), {"PHASE_B_DONE"}, timeout=12)
    ok = ("PHASE_B_DONE" in resb) and all(resb.get(k, {}).get("v") == "ok" for k in ("U1", "U2", "C1"))
    for k in ("U1", "U2", "C1", "V_DUID", "V_CACHE", "W_DATA", "W_XML", "PHASE_B_ERR", "PHASE_B_DONE"):
        if k in resb:
            print("  %-12s %s" % (k, json.dumps(resb[k], ensure_ascii=False)[:220]))
    if not ok:
        print("ERROR: phase B did not complete cleanly", file=sys.stderr)
        return 3

    print("\nOK. data.bin (688 B) + qmaster.xml + user-data/core_cache rows injected.")
    print("Next:")
    print("  1. Keep OTA updates blocked on your LAN or device (e.g. block dwc.dl.playstation.net).")
    print("  2. Restart Qmaster (e.g. adb shell 'am force-stop com.playstation.qlite.qmaster; am start -n com.playstation.qlite.qmaster/.MainActivity').")
    print("     -- portal_hook.py may be left running; it re-attaches to the new Qmaster PID.")
    print("  3. Run: python3 portal_hook.py --device %s    (attach the offline Frida hooks)" % DEVICE)
    print("  4. Press 'Connect' on the Portal.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
