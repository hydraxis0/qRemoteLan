// portal_offline_hook.js — Frida runtime hooks for PS Portal Qmaster (LAN-only cold start)
//
// This file is a "tail" intended to be concatenated after frida_java_bridge_prefix.js:
//     full_script = prefix + "\n" + this_file
// It must end with `})();` to close the prefix's IIFE.
//
// Hooks
//   1. LandspeederModule.getAccessToken(...) / signIn(...) -> resolves the local React Native
//      Promise with an in-memory offline UI session stub so Qmaster's local state machine
//      allows initiating LAN discovery without contacting ca.account.sony.com.
//   2. RemotePlayClientModule.connectViaHomeAndInternetInParallel(...):
//        - fills empty accountId/legalCountry/onlineId/commDomain (cold start only has partial
//          AccountContext from user-data.db; values are read from the app's SQLCipher DBs)
//        - if RemotePlayClientManager is not running (field e == false), initializes
//          RpNativeCoreLibrary (DWC platform) + rpCoreSetNpEnv("np") + manager.d()
//        - calls the original connect method.
//
// The Qmaster process must be running; the runner (portal_hook.py) re-attaches if the process
// restarts.

init_frida_java_bridge();
frida_java_bridge_default.perform(function() {
  var J = frida_java_bridge_default;
  var ETERNAL_MODE = false;
  var ETERNAL_PROP = 'qremotelan.eternal';
  var KEY_CLASS = 'auto';
  var SYSVER_OVERRIDE = 'auto';
  function emit(obj) { try { send(obj); } catch (_) {} }
  function s(x) { try { return "" + x; } catch (e) { return "ERR:" + e; } }
  function sstr(x) { var v = s(x); return (v === "null" || v === "undefined") ? "" : v; }

  // ---- guard against double-hooking when hooks are already eternalized in this process
  var Sys = null;
  try {
    Sys = J.use('java.lang.System');
    if (s(Sys.getProperty(ETERNAL_PROP)) === '1') {
      emit({t: 'HOOK_ALREADY_ACTIVE'});
      return;
    }
  } catch (_) {}

  // ---- version-agnostic helpers (SQLCipher passphrase, SQLiteDatabase, sysver)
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
    throw new Error('mdbek SharedPreferences empty and no fallback key provider matched');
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
  function detectSysver(ctx) {
    if (SYSVER_OVERRIDE && SYSVER_OVERRIDE !== 'auto') return SYSVER_OVERRIDE;
    try {
      var pi = ctx.getPackageManager().getPackageInfo(ctx.getPackageName(), 0);
      var raw = (pi.versionName && pi.versionName.value !== undefined) ? pi.versionName.value : pi.versionName;
      var vn = sstr(raw);
      var m = vn.match(/^(\d+\.\d+\.\d+)/);
      if (m) return 'DWC' + m[1];
    } catch (_) {}
    return 'DWC7.3.0';
  }

  // ---- read account info / region / onlineId from Qmaster SQLCipher DBs
  var acct = { accountId: "", region: "", language: "", onlineId: "" };
  var acctOk = false;
  var detectedSysver = (SYSVER_OVERRIDE && SYSVER_OVERRIDE !== 'auto') ? SYSVER_OVERRIDE : 'DWC7.3.0';
  try {
    var AT = J.use('android.app.ActivityThread');
    var app = AT.currentApplication();
    if (!app) throw new Error('currentApplication is null (app still starting)');
    var ctx = app.getApplicationContext();
    detectedSysver = detectSysver(ctx);
    var pass = getDbPass(ctx, KEY_CLASS);
    var base = '/data/user/0/com.playstation.qlite.qmaster/databases/';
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
        emit({t: 'HOOK_DB_QUERY_ERR', e: s(e)});
        return "";
      } finally {
        try { if (c) c.close(); else if (cur) cur.close(); } catch (_) {}
      }
    }
    var db1 = openCipherDb(base + 'user-data.db', pass, 1);
    acct.accountId = q(db1, "SELECT data FROM encrypted_persistent_data WHERE key='accountId'");
    acct.region = q(db1, "SELECT data FROM encrypted_persistent_data WHERE key='accountRegion'");
    acct.language = q(db1, "SELECT data FROM encrypted_persistent_data WHERE key='accountLanguage'");
    try { db1.close(); } catch (e) {}
    var db2 = openCipherDb(base + 'core_cache.db', pass, 1);
    var prof = q(db2, "SELECT data FROM core_cache WHERE module='rn-profile' LIMIT 1");
    try { db2.close(); } catch (e) {}
    var m = prof.match(/"onlineId"\s*:\s*"([^"]*)"/);
    if (m) acct.onlineId = m[1];
    acctOk = true;
    emit({t: 'HOOK_ACCT', sysver: detectedSysver, accountId: acct.accountId, region: acct.region, language: acct.language, onlineId: acct.onlineId});
  } catch (e) {
    emit({t: 'HOOK_ACCT_ERR', e: s(e)});
  }

  // ---- helpers: RemotePlayClientManager state/start (reflection-based across obfuscated builds)
  function findMgrRunningField(mgr) {
    var cls = mgr.getClass();
    var fields = cls.getDeclaredFields();
    for (var i = 0; i < fields.length; i++) {
      var f = fields[i];
      if (s(f.getType().getName()) === 'boolean') {
        f.setAccessible(true);
        return f;
      }
    }
    var fb = cls.getDeclaredField('e');
    fb.setAccessible(true);
    return fb;
  }
  function mgrRunning(inst) {
    try {
      var mgr = inst.remotePlayClientManager.value;
      return s(findMgrRunningField(mgr).get(mgr)) === 'true';
    } catch (e) { return false; }
  }
  function startMgr(mgr) {
    var Mod = J.use('java.lang.reflect.Modifier');
    var cls = mgr.getClass();
    var methods = cls.getDeclaredMethods();
    for (var i = 0; i < methods.length; i++) {
      var m = methods[i];
      var mod = m.getModifiers();
      if (Mod.isPublic(mod) && !Mod.isStatic(mod) &&
          m.getParameterTypes().length === 0 &&
          s(m.getReturnType().getName()) === 'void') {
        var mname = s(m.getName());
        mgr[mname].overload().call(mgr);
        return mname;
      }
    }
    mgr.d();
    return 'd';
  }

  // ---- helper: initialize RpNativeCoreLibrary + start RemotePlayClientManager
  function autoInit(inst, duid) {
    try {
      var RPN = J.use('com.playstation.newcore.RpNativeCoreLibrary');
      var AT2 = J.use('android.app.ActivityThread');
      var c2 = AT2.currentApplication().getApplicationContext();
      var sysver = detectSysver(c2);
      // [len_hi, len_lo] + decoded DUID bytes (matches RemotePlayClientModule.initialize)
      var rawHex = '';
      if (duid && duid.length >= 2 && (duid.length % 2) === 0 && /^[0-9a-fA-F]+$/.test(duid)) {
        rawHex = duid;
      } else {
        for (var i = 0; i < duid.length; i++) rawHex += ('0' + duid.charCodeAt(i).toString(16)).slice(-2);
      }
      var n = rawHex.length / 2;
      if (n > 256) n = 256;
      var arr = [(n >> 8) & 255, n & 255];
      for (var i = 0; i < n; i++) arr.push(parseInt(rawHex.substr(i * 2, 2), 16));
      var b = J.array('byte', arr);
      var Cert = J.use('com.playstation.newcore.RpNativeCoreLibrary$RPCoreCertInfo');
      var cert = Cert.$new();
      cert.mCurlCAPath.value = '/system/etc/security/cacerts/';
      cert.mCurlCAInfo.value = '/data/data/' + (sstr(c2.getPackageName()) || 'com.playstation.qlite.qmaster') + '/cache/cabundle.pem';
      var ok = false;
      var initMode = '5-arg';
      var init5 = null;
      try {
        init5 = RPN.init.overload(
          'android.content.Context', '[B', 'java.lang.String',
          'com.playstation.newcore.RpNativeCoreLibrary$RPCoreCertInfo',
          'com.playstation.newcore.RpNativeCoreLibrary$RPCorePlatformType'
        );
      } catch (_) {}
      if (init5) {
        var PT = J.use('com.playstation.newcore.RpNativeCoreLibrary$RPCorePlatformType');
        var pt = PT.RP_CORE_PLATFORM_TYPE_DWC.value;
        ok = init5.call(RPN, c2, b, sysver, cert, pt);
      } else {
        initMode = '4-arg';
        var init4 = RPN.init.overload(
          'android.content.Context', '[B', 'java.lang.String',
          'com.playstation.newcore.RpNativeCoreLibrary$RPCoreCertInfo'
        );
        ok = init4.call(RPN, c2, b, sysver, cert);
      }
      var setnp = RPN.rpCoreSetNpEnv('np');
      emit({t: 'HOOK_AUTO_INIT', ok: s(ok), setnp: s(setnp), sysver: sysver, initMode: initMode});
      if (s(ok) === 'true' && s(setnp) === '0') {
        var mgr = inst.remotePlayClientManager.value;
        var startedFn = startMgr(mgr);
        emit({t: 'HOOK_AUTO_INIT_STARTED', running: mgrRunning(inst), method: startedFn});
      }
    } catch (e) {
      emit({t: 'HOOK_AUTO_INIT_ERR', e: s(e), st: s(e.stack || '')});
    }
  }

  // ---- helper: base64 (ASCII payload) and local-only offline UI state stub
  //      Satisfies Qmaster's React Native UI state contract when operating offline on LAN;
  //      never valid for or intended to authenticate against PSN servers.
  function b64ascii(str) {
    var chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
    var bytes = [];
    for (var i = 0; i < str.length; i++) bytes.push(str.charCodeAt(i) & 255);
    var out = '';
    for (var i = 0; i < bytes.length; i += 3) {
      var a = bytes[i], b = (i + 1 < bytes.length) ? bytes[i + 1] : 0, c = (i + 2 < bytes.length) ? bytes[i + 2] : 0;
      out += chars[a >> 2] + chars[((a & 3) << 4) | (b >> 4)];
      out += (i + 1 < bytes.length) ? chars[((b & 15) << 2) | (c >> 6)] : '=';
      out += (i + 2 < bytes.length) ? chars[c & 63] : '=';
    }
    return out;
  }
  var DEFAULT_ACCOUNT_ID = '1000000000000000001';
  var DEFAULT_ONLINE_ID = 'Player';
  function makeOfflineUiClaims() {
    var region = (acct.region || 'us');
    var lang = (acct.language || 'en');
    var payload = {
      sub: acct.accountId || DEFAULT_ACCOUNT_ID,
      online_id: acct.onlineId || DEFAULT_ONLINE_ID,
      comm_domain: 'np',
      legal_country: region.toUpperCase(),
      locale: lang + '-' + region.toUpperCase(),
      age: '3',
      birthdate: '1990-01-01',
      content_ctrl: 1,
      is_child: false
    };
    return b64ascii('{}') + '.' + b64ascii(JSON.stringify(payload)) + '.offline';
  }
  function offlineUiSessionStub() {
    var map = Args.createMap();
    map.putString('access_token', '00000000-0000-4000-8000-000000000000');
    map.putString('user_id', acct.accountId || DEFAULT_ACCOUNT_ID);
    map.putDouble('expiry_date', Date.now() + 3600000);
    map.putString('id_token', makeOfflineUiClaims());
    return map;
  }

  // ---- hook 1: local UI session stub (Landspeeder.getAccessToken / signIn)
  var lmOk = false;
  var signInOk = false;
  try {
    var LM = J.use('com.sony.sie.mps.rn.account.ls.module.LandspeederModule');
    var Args = J.use('com.facebook.react.bridge.Arguments');
    LM.getAccessToken.implementation = function() {
      try {
        var n = arguments.length;
        var pr = arguments[n - 1];
        emit({t: 'HOOK_GETACCESSTOKEN', n: n});
        pr.resolve(offlineUiSessionStub());
      } catch (err) {
        emit({t: 'HOOK_TOKEN_ERR', e: s(err), st: s(err.stack || '')});
      }
    };
    // Landspeeder.signIn(String x5, ReadableMap x2, Boolean x2, Promise)
    try {
      var signInOv = LM.signIn.overload('java.lang.String', 'java.lang.String', 'java.lang.String', 'java.lang.String', 'java.lang.String',
        'com.facebook.react.bridge.ReadableMap', 'com.facebook.react.bridge.ReadableMap',
        'java.lang.Boolean', 'java.lang.Boolean', 'com.facebook.react.bridge.Promise');
      signInOv.implementation = function() {
        try {
          var n = arguments.length;
          var pr = arguments[n - 1];
          emit({t: 'HOOK_SIGNIN', n: n});
          pr.resolve(offlineUiSessionStub());
        } catch (err) {
          emit({t: 'HOOK_SIGNIN_ERR', e: s(err), st: s(err.stack || '')});
        }
      };
      signInOk = true;
      emit({t: 'HOOK_SIGNIN_OK'});
    } catch (e) { emit({t: 'HOOK_SIGNIN_HOOK_ERR', e: s(e)}); }
    lmOk = true;
    emit({t: 'HOOK_LM_OK'});
  } catch (e) {
    emit({t: 'HOOK_LM_ERR', e: s(e)});
  }

  // ---- hook 2: connect + auto-init + fill empty account fields
  var rmOk = false;
  try {
    var RM = J.use('com.playstation.mobile.rn.remoteplay.client.RemotePlayClientModule');
    var initOv = RM.initialize.overload('java.lang.String', 'java.lang.String', 'java.lang.String', 'com.facebook.react.bridge.Promise');
    initOv.implementation = function(npEnv, duid, sysver, promise) {
      emit({t: 'HOOK_RP_INIT', npEnv: s(npEnv), duid: s(duid), sysver: s(sysver)});
      return initOv.call(this, npEnv, duid, sysver, promise);
    };
    var connOv = RM.connectViaHomeAndInternetInParallel.overload('java.lang.String', 'java.lang.String', 'java.lang.String', 'java.lang.String', 'java.lang.String', 'java.lang.String', 'int', 'boolean', 'boolean', 'boolean', 'com.facebook.react.bridge.Promise');
    connOv.implementation = function(accountId, accessToken, duid, legalCountry, onlineId, commDomain, pauseMode, b1, b2, b3, promise) {
      var running = mgrRunning(this);
      var a0 = sstr(accountId), cp = sstr(legalCountry), oi = sstr(onlineId), cd = sstr(commDomain);
      var aId = a0 || acct.accountId || DEFAULT_ACCOUNT_ID;
      var country = cp || acct.region || 'us';
      var online = oi || acct.onlineId || DEFAULT_ONLINE_ID;
      var comm = cd || 'np';
      emit({t: 'HOOK_CONNECT', running: running, accountId: a0, country: cp, onlineId: oi, commDomain: cd,
            token: sstr(accessToken).substring(0, 24), duid: sstr(duid),
            repl: {accountId: aId, country: country, onlineId: online, commDomain: comm}});
      if (!running) autoInit(this, sstr(duid));
      return connOv.call(this, aId, accessToken, duid, country, online, comm, pauseMode, b1, b2, b3, promise);
    };
    rmOk = true;
    emit({t: 'HOOK_RM_OK'});
  } catch (e) {
    emit({t: 'HOOK_RM_ERR', e: s(e), st: s(e.stack || '')});
  }

  // ---- debug-only hook (--keep-hooks): log native Remote Play state transitions & exact errors
  if (!ETERNAL_MODE) {
    try {
      var RPNev = J.use('com.playstation.newcore.RpNativeCoreLibrary');
      var evOv = RPNev.rpCoreGetEvent.overload('com.playstation.newcore.RpNativeCoreLibrary$RPCoreEvent', 'int');
      evOv.implementation = function(ev, timeout) {
        var ok = evOv.call(this, ev, timeout);
        if (ok && ev) {
          try {
            var id = s(ev.mEventId.value);
            var out = {t: 'HOOK_RP_EVENT', id: id};
            if (id === 'RP_CORE_EVENT_ERROR' && ev.mEventData && ev.mEventData.value) {
              var ErrCls = J.use('com.playstation.newcore.RpNativeCoreLibrary$RPCoreErrorInfo');
              var ei = J.cast(ev.mEventData.value, ErrCls);
              var exc = 0;
              try { exc = Number(ei.mExceptionalErrorCode.value) >>> 0; } catch (_) {}
              out.errorCode = s(ei.mErrorCode.value);
              out.exceptionalHex = '0x' + exc.toString(16);
              out.disconnectReason = s(ei.mDisconnectReason.value);
              out.connectPath = s(ei.mConnectPathType.value);
              out.progress = s(ei.mProgressStatus.value);
            }
            emit(out);
          } catch (ee) { emit({t: 'HOOK_RP_EVENT_ERR', e: s(ee)}); }
        }
        return ok;
      };
      emit({t: 'HOOK_RPEV_OK'});
    } catch (e) { emit({t: 'HOOK_RPEV_ERR', e: s(e)}); }
  }

  if (acctOk && lmOk && signInOk && rmOk) {
    if (ETERNAL_MODE && Sys) {
      try { Sys.setProperty(ETERNAL_PROP, '1'); } catch (_) {}
    }
    emit({t: 'HOOK_READY', already: false, eternal: ETERNAL_MODE});
  } else {
    emit({t: 'HOOK_INCOMPLETE', acctOk: acctOk, lmOk: lmOk, signInOk: signInOk, rmOk: rmOk});
  }
});
})();
