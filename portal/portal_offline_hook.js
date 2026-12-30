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

  // ---- read account info / region / onlineId from Qmaster SQLCipher DBs
  var acct = { accountId: "", region: "", language: "", onlineId: "" };
  var acctOk = false;
  try {
    var AT = J.use('android.app.ActivityThread');
    var app = AT.currentApplication();
    if (!app) throw new Error('currentApplication is null (app still starting)');
    var ctx = app.getApplicationContext();
    var KB = J.use('fc.b');
    var pass = "" + KB.$new(ctx).b();
    var SQLDB = J.use('net.sqlcipher.database.SQLiteDatabase');
    var base = '/data/user/0/com.playstation.qlite.qmaster/databases/';
    function q(db, sql) { try { return "" + db.compileStatement(sql).simpleQueryForString(); } catch (e) { return ""; } }
    var db1 = SQLDB.openDatabase(base + 'user-data.db', pass, null, 1);
    acct.accountId = q(db1, "SELECT data FROM encrypted_persistent_data WHERE key='accountId'");
    acct.region = q(db1, "SELECT data FROM encrypted_persistent_data WHERE key='accountRegion'");
    acct.language = q(db1, "SELECT data FROM encrypted_persistent_data WHERE key='accountLanguage'");
    try { db1.close(); } catch (e) {}
    var db2 = SQLDB.openDatabase(base + 'core_cache.db', pass, null, 1);
    var prof = q(db2, "SELECT data FROM core_cache WHERE module='rn-profile' LIMIT 1");
    try { db2.close(); } catch (e) {}
    var m = prof.match(/"onlineId"\s*:\s*"([^"]*)"/);
    if (m) acct.onlineId = m[1];
    acctOk = true;
    emit({t: 'HOOK_ACCT', accountId: acct.accountId, region: acct.region, language: acct.language, onlineId: acct.onlineId});
  } catch (e) {
    emit({t: 'HOOK_ACCT_ERR', e: s(e)});
  }

  // ---- helper: is RemotePlayClientManager running? (private boolean field 'e')
  function mgrRunning(inst) {
    try {
      var mgr = inst.remotePlayClientManager.value;
      var f = mgr.getClass().getDeclaredField('e');
      f.setAccessible(true);
      return s(f.get(mgr)) === 'true';
    } catch (e) { return false; }
  }

  // ---- helper: initialize RpNativeCoreLibrary + start RemotePlayClientManager
  function autoInit(inst, duid) {
    try {
      var RPN = J.use('com.playstation.newcore.RpNativeCoreLibrary');
      var AT2 = J.use('android.app.ActivityThread');
      var c2 = AT2.currentApplication().getApplicationContext();
      // [len_hi, len_lo] + bytes of duid (ASCII); pass hex-looking bytes to Java init
      var dhex = '';
      for (var i = 0; i < duid.length; i++) dhex += ('0' + duid.charCodeAt(i).toString(16)).slice(-2);
      var n = dhex.length / 2;
      if (n > 256) n = 256;
      var arr = [(n >> 8) & 255, n & 255];
      for (var i = 0; i < n; i++) arr.push(parseInt(dhex.substr(i * 2, 2), 16));
      var b = J.array('byte', arr);
      var Cert = J.use('com.playstation.newcore.RpNativeCoreLibrary$RPCoreCertInfo');
      var cert = Cert.$new();
      cert.mCurlCAPath.value = '/system/etc/security/cacerts/';
      cert.mCurlCAInfo.value = '/data/data/com.playstation.qlite.qmaster/cache/cabundle.pem';
      var PT = J.use('com.playstation.newcore.RpNativeCoreLibrary$RPCorePlatformType');
      var pt = PT.RP_CORE_PLATFORM_TYPE_DWC.value;
      var ok = RPN.init(c2, b, 'DWC7.3.0', cert, pt);
      var setnp = RPN.rpCoreSetNpEnv('np');
      emit({t: 'HOOK_AUTO_INIT', ok: s(ok), setnp: s(setnp)});
      if (s(ok) === 'true' && s(setnp) === '0') {
        var mgr = inst.remotePlayClientManager.value;
        mgr.d();
        emit({t: 'HOOK_AUTO_INIT_STARTED', running: mgrRunning(inst)});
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
  function makeOfflineUiClaims() {
    var region = (acct.region || 'us');
    var lang = (acct.language || 'en');
    var payload = {
      sub: acct.accountId || '0',
      online_id: acct.onlineId || 'offline',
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
    map.putString('user_id', acct.accountId || '0');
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
      var aId = a0 || acct.accountId;
      var country = cp || acct.region || 'us';
      var online = oi || acct.onlineId;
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
