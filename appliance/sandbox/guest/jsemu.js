// Émulation de WScript, ActiveX, DOM et Acrobat pour QuickJS : le script malveillant croit être sous Windows Script Host,
// dans un navigateur ou dans Acrobat ; ce qu'il tente est noté, une ligne JSON par événement.
//   qjs --std jsemu.js MODE ÉVÉNEMENTS DÉPÔT SCRIPT...     MODE : wscript | dom | pdf ; « +natif » : eval non instrumenté
// Rien n'est réellement téléchargé ni lancé. Ce fichier tourne dans la microVM, sous le compte « victime ».
(function (global) {
  "use strict";
  const [, MODE_ARG, EVENTS, DROPS, ...SCRIPTS] = scriptArgs;
  const MODE = MODE_ARG.split("+")[0], NATIVE_EVAL = MODE_ARG.includes("+natif");
  const out = std.open(EVENTS, "w"), realEval = global.eval, RealFunction = global.Function, RealDate = global.Date;
  const load = std.loadFile, evalScript = std.evalScript, open = std.open, exit = std.exit;
  const BAIT = "LEURRE-SPAMBUNTU";
  let count = 0, skew = 0, dropped = 0;
  const cut = (v, n) => { let s; try { s = String(v); } catch (e) { s = "?"; } return s.length > n ? s.slice(0, n) + "…" : s; };
  function emit(kind, data) {
    if (++count > 3000) return;
    out.puts(JSON.stringify(Object.assign({ kind }, data)) + "\n");
    out.flush();
  }
  const seenCode = new Set();
  function sawCode(origin, code) {
    if (typeof code !== "string" || code.length < 12 || seenCode.has(code)) return;
    if (seenCode.size < 40) { seenCode.add(code); emit("code", { origin, text: cut(code, 200000) }); }
  }

  // ---- fichiers virtuels de Windows, recopiés dans DÉPÔT pour être analysés à leur tour
  const vfs = new Map();
  function drop(path, data, how) {
    path = cut(path, 400);
    const entry = { path, data, how };
    vfs.set(path.toLowerCase(), entry);
    if (dropped < 30 && data.length <= 20000000) {
      const f = open(DROPS + "/" + dropped, "wb"), bytes = new Uint8Array(data.length);
      for (let i = 0; i < data.length; i++) bytes[i] = data.charCodeAt(i) & 255;
      f.write(bytes.buffer, 0, bytes.length);
      f.close();
      emit("drop", { path, index: dropped++, size: data.length, how, downloaded: data.includes(BAIT) });
    }
  }
  function touches(cmd) {
    const low = String(cmd).toLowerCase();
    for (const [path, entry] of vfs) if (low.includes(path) || low.includes(path.split("\\").pop())) return entry;
    return null;
  }
  function run(cmd, how) {
    const file = touches(cmd);
    emit("exec", { cmd: cut(cmd, 4000), how, dropped: !!file, downloaded: !!file && file.data.includes(BAIT) });
  }
  function fetched(method, url, body) {
    emit("net", { method: cut(method, 12), url: cut(url, 1000), sent: body ? String(body).length : 0 });
    const ext = String(url).split("?")[0].split(".").pop().toLowerCase();
    if (["exe", "dll", "scr", "bin"].includes(ext)) return "MZ" + "\0".repeat(62) + BAIT + "\0".repeat(400);
    if (["html", "htm", "php"].includes(ext)) return "<!-- " + BAIT + " -->";
    return "/* " + BAIT + " */";
  }

  // ---- horloge virtuelle : les attentes sont comptées, jamais subies
  function wait(ms) { ms = Number(ms) || 0; if (ms > 0) { skew += ms; emit("sleep", { ms: Math.min(ms, 1e9) }); } }
  class FakeDate extends RealDate {
    constructor(...a) { if (a.length) super(...a); else { skew += 25; super(RealDate.now() + skew); } }
    static now() { skew += 25; return RealDate.now() + skew; }
  }
  global.Date = FakeDate;

  // ---- objets COM : noms insensibles à la casse, membres inconnus notés et tolérés
  function com(name, impl) {
    const map = new Map();
    for (const k of Object.keys(impl)) map.set(k.toLowerCase(), k);
    return new Proxy(function () {}, {
      get(_, p) {
        if (typeof p === "symbol") return p === Symbol.toPrimitive ? () => ("$text" in impl ? impl.$text : name) : p === Symbol.iterator ? undefined : undefined;
        if (p === "toString" || p === "valueOf") return () => ("$text" in impl ? impl.$text : name);
        const k = map.get(p.toLowerCase());
        if (k !== undefined) { const v = impl[k]; return typeof v === "function" && v.$get ? v() : v; }
        emit("com", { object: name, member: cut(p, 80) });
        return unknown(name + "." + p);
      },
      set(_, p, v) {
        const low = String(p).toLowerCase(), k = map.get(low);
        if (impl["$set_" + low]) impl["$set_" + low](v);
        else if (k !== undefined) impl[k] = v;
        else { map.set(low, low); impl[low] = v; }
        return true;
      },
      has: () => true,
      apply(_, __, args) { return impl.$call ? impl.$call(...args) : com(name + "()", {}); },
      construct() { return com(name, impl); },
    });
  }
  const getter = f => { f.$get = true; return f; };
  function unknown(name) {
    return com(name, { $call: (...args) => { emit("com", { object: name, args: args.map(a => cut(a, 300)).slice(0, 6) }); return unknown(name + "()"); }, $text: "", length: 0, count: 0 });
  }
  const TEMP = "C:\\Users\\victime\\AppData\\Local\\Temp";
  const ENV = { temp: TEMP, tmp: TEMP, appdata: "C:\\Users\\victime\\AppData\\Roaming", localappdata: "C:\\Users\\victime\\AppData\\Local", userprofile: "C:\\Users\\victime",
    username: "victime", computername: "PC-COMPTA-07", userdomain: "COMPTA", comspec: "C:\\Windows\\System32\\cmd.exe", windir: "C:\\Windows", systemroot: "C:\\Windows",
    programfiles: "C:\\Program Files", programdata: "C:\\ProgramData", allusersprofile: "C:\\ProgramData", public: "C:\\Users\\Public", processor_architecture: "AMD64", number_of_processors: "4", os: "Windows_NT" };
  const expand = s => String(s).replace(/%([^%]+)%/g, (m, n) => ENV[n.toLowerCase()] ?? m);
  const FOLDERS = { startup: ENV.appdata + "\\Microsoft\\Windows\\Start Menu\\Programs\\Startup", desktop: ENV.userprofile + "\\Desktop", mydocuments: ENV.userprofile + "\\Documents", appdata: ENV.appdata };

  function shell() {
    return com("WScript.Shell", {
      Run: (c, s, w) => { run(expand(c), "WScript.Shell.Run"); return 0; },
      Exec: c => { run(expand(c), "WScript.Shell.Exec"); return com("WshScriptExec", { Status: 1, ExitCode: 0, ProcessID: 4242, StdOut: stream(""), StdErr: stream(""), StdIn: stream(""), Terminate() {} }); },
      ExpandEnvironmentStrings: expand, CurrentDirectory: TEMP,
      Environment: () => com("Environment", { $call: n => ENV[String(n).toLowerCase()] ?? "", Item: n => ENV[String(n).toLowerCase()] ?? "" }),
      SpecialFolders: com("SpecialFolders", { $call: n => FOLDERS[String(n).toLowerCase()] ?? ENV.userprofile, Item: n => FOLDERS[String(n).toLowerCase()] ?? ENV.userprofile }),
      RegWrite: (k, v) => emit("registry", { op: "write", key: cut(k, 400), value: cut(v, 400) }),
      RegRead: k => { emit("registry", { op: "read", key: cut(k, 400) }); return ""; },
      RegDelete: k => emit("registry", { op: "delete", key: cut(k, 400) }),
      CreateShortcut: p => { const s = { TargetPath: "", Arguments: "", WindowStyle: 1, IconLocation: "", Description: "", WorkingDirectory: "", Hotkey: "", Save() { emit("shortcut", { path: cut(p, 300), target: cut(sc.TargetPath + " " + sc.Arguments, 1000) }); } }; const sc = com("Shortcut", s); return sc; },
      Popup: t => { emit("message", { text: cut(t, 300) }); return 1; }, SendKeys: k => emit("com", { object: "WScript.Shell", member: "SendKeys", args: [cut(k, 100)] }), AppActivate: () => true, LogEvent: () => true,
    });
  }
  function stream(text) { let pos = 0; return com("TextStream", { ReadAll: () => { const r = text.slice(pos); pos = text.length; return r; }, ReadLine: () => "", AtEndOfStream: getter(() => pos >= text.length), Write() {}, WriteLine() {}, Close() {} }); }
  function fso() {
    const norm = p => String(p);
    const writer = (path, start) => { let data = start; return com("TextStream", { Write: t => { data += String(t); }, WriteLine: t => { data += String(t ?? "") + "\r\n"; }, WriteBlankLines: n => { data += "\r\n".repeat(n); }, Close: () => drop(path, data, "FileSystemObject"), ReadAll: () => data, AtEndOfStream: true }); };
    const file = p => com("File", { Path: p, Name: p.split("\\").pop(), Size: (vfs.get(p.toLowerCase()) || { data: "" }).data.length, ShortPath: p, ShortName: p.split("\\").pop(), Attributes: 0, Delete: () => emit("delete", { path: cut(p, 400) }), OpenAsTextStream: () => stream(""), Copy: d => copy(p, d), Move: d => copy(p, d), $text: p });
    const copy = (s, d) => { s = norm(s); d = norm(d); const e = vfs.get(s.toLowerCase()); if (d.endsWith("\\")) d += s.split("\\").pop(); if (e) drop(d, e.data, "copie"); else emit("copy", { src: cut(s, 400), dst: cut(d, 400) }); };
    return com("Scripting.FileSystemObject", {
      CreateTextFile: p => writer(norm(p), ""), OpenTextFile: (p, m) => (m === 2 || m === 8 ? writer(norm(p), m === 8 ? (vfs.get(norm(p).toLowerCase()) || { data: "" }).data : "") : stream(norm(p).toLowerCase() === String(scriptPath).toLowerCase() ? source : (vfs.get(norm(p).toLowerCase()) || { data: "" }).data)),
      FileExists: p => vfs.has(norm(p).toLowerCase()) || /\\(cmd|powershell|wscript|mshta|regsvr32|rundll32|certutil|bitsadmin)\.exe$/i.test(p), FolderExists: () => true, DriveExists: d => /^c/i.test(d),
      GetSpecialFolder: n => com("Folder", { Path: [ENV.windir, ENV.windir + "\\System32", TEMP][n] || TEMP, $text: [ENV.windir, ENV.windir + "\\System32", TEMP][n] || TEMP }),
      GetTempName: () => "rad" + (10000 + dropped * 7).toString(16).toUpperCase() + ".tmp", BuildPath: (a, b) => String(a).replace(/\\$/, "") + "\\" + b, GetFileName: p => norm(p).split("\\").pop(), GetBaseName: p => norm(p).split("\\").pop().replace(/\.[^.]*$/, ""),
      GetExtensionName: p => norm(p).split(".").pop(), GetParentFolderName: p => norm(p).split("\\").slice(0, -1).join("\\"), GetAbsolutePathName: p => (/^[a-z]:/i.test(p) ? p : TEMP + "\\" + p),
      GetFile: p => file(norm(p)), GetFolder: p => com("Folder", { Path: p, Files: com("Files", { Count: 0 }), SubFolders: com("Folders", { Count: 0 }), $text: String(p) }), CreateFolder: p => { emit("copy", { src: "", dst: cut(p, 400) }); return com("Folder", { Path: p, $text: String(p) }); },
      DeleteFile: p => emit("delete", { path: cut(p, 400) }), DeleteFolder: p => emit("delete", { path: cut(p, 400) }), CopyFile: copy, MoveFile: copy, CopyFolder: copy,
      Drives: com("Drives", { Count: 1 }), GetDrive: () => com("Drive", { SerialNumber: 305419896, DriveType: 2, TotalSize: 2.5e11, FreeSpace: 1.1e11, VolumeName: "Systeme" }),
    });
  }
  function http(name) {
    let method = "GET", url = "", body = "";
    const o = { Open: (m, u) => { method = String(m); url = String(u); }, SetRequestHeader() {}, Send: d => { body = fetched(method, url, d); if (typeof o.onreadystatechange === "function") o.onreadystatechange(); }, Option: 0, SetOption() {}, SetTimeouts() {}, WaitForResponse: () => true, Abort() {},
      Status: 200, StatusText: "OK", ReadyState: 4, ResponseText: getter(() => body), ResponseBody: getter(() => body), ResponseStream: getter(() => body), GetResponseHeader: () => "", GetAllResponseHeaders: () => "", onreadystatechange: null };
    return com(name, o);
  }
  function adodb() {
    let data = "", pos = 0;
    return com("ADODB.Stream", { Type: 1, Mode: 3, Charset: "utf-8", State: 1, Open() {}, Close() {}, Position: 0, $set_position: v => { pos = Number(v) || 0; }, Write: d => { data += String(d ?? ""); }, WriteText: d => { data += String(d ?? ""); },
      SaveToFile: p => drop(expand(p), data, "ADODB.Stream"), LoadFromFile: p => { data = (vfs.get(String(p).toLowerCase()) || { data: "" }).data; pos = 0; }, Read: () => data.slice(pos), ReadText: () => data.slice(pos), Size: getter(() => data.length), CopyTo: d => d.Write(data), SetEOS() {}, Flush() {} });
  }
  const b64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", lookup = new Uint8Array(128);
  for (let i = 0; i < 64; i++) lookup[b64.charCodeAt(i)] = i;
  function atob(text) {
    text = String(text).replace(/[^A-Za-z0-9+/]/g, "");
    const parts = [];
    let chunk = "";
    for (let i = 0; i + 1 < text.length; i += 4) {
      const n = (lookup[text.charCodeAt(i)] << 18) | (lookup[text.charCodeAt(i + 1)] << 12) | ((i + 2 < text.length ? lookup[text.charCodeAt(i + 2)] : 0) << 6) | (i + 3 < text.length ? lookup[text.charCodeAt(i + 3)] : 0);
      chunk += String.fromCharCode(n >> 16 & 255);
      if (i + 2 < text.length) chunk += String.fromCharCode(n >> 8 & 255);
      if (i + 3 < text.length) chunk += String.fromCharCode(n & 255);
      if (chunk.length > 8192) { parts.push(chunk); chunk = ""; }
    }
    parts.push(chunk);
    return parts.join("");
  }
  function btoa(text) {
    text = String(text); let r = "";
    for (let i = 0; i < text.length; i += 3) {
      const n = (text.charCodeAt(i) << 16) | ((text.charCodeAt(i + 1) || 0) << 8) | (text.charCodeAt(i + 2) || 0);
      r += b64[n >> 18 & 63] + b64[n >> 12 & 63] + (i + 1 < text.length ? b64[n >> 6 & 63] : "=") + (i + 2 < text.length ? b64[n & 63] : "=");
    }
    return r;
  }
  function xmlNode() { const n = { dataType: "", text: "", $set_text: v => { n.text = String(v); }, nodeTypedValue: getter(() => /base64/i.test(n.datatype ?? n.dataType) ? atob(n.text) : n.text), $set_datatype: v => { n.datatype = n.dataType = String(v); } }; return com("XMLNode", n); }
  function wmi() {
    return com("SWbemServices", {
      ConnectServer: () => wmi(), Security_: com("Security", {}), InstancesOf: () => com("Set", { Count: 0 }),
      ExecQuery: q => { emit("wmi", { query: cut(q, 500) }); return com("Set", { Count: 1, ItemIndex: () => com("Object", { Caption: "Microsoft Windows 10 Professionnel", Manufacturer: "Dell Inc.", Model: "OptiPlex 7090", Name: "PC-COMPTA-07", TotalPhysicalMemory: 17179869184 }) }); },
      Get: c => com(String(c), { Create: cmd => { run(cmd, "WMI Win32_Process.Create"); return 0; }, SpawnInstance_: () => com("Instance", {}), Methods_: com("Methods", {}) }),
      ExecMethod: (c, m, p) => { run(String(c) + "." + m, "WMI"); return com("Result", { ReturnValue: 0 }); },
    });
  }
  function scheduler() {
    const def = com("TaskDefinition", { RegistrationInfo: com("Info", {}), Settings: com("Settings", {}), Principal: com("Principal", {}), Triggers: com("Triggers", { Create: () => com("Trigger", { Repetition: com("Repetition", {}) }) }),
      Actions: com("Actions", { Create: () => { const a = { Path: "", Arguments: "", $set_path: v => { a.Path = v; emit("task", { command: cut(v, 500) }); }, $set_arguments: v => { a.Arguments = v; emit("task", { command: cut(a.Path + " " + v, 1000) }); } }; return com("Action", a); } }) });
    return com("Schedule.Service", { Connect() {}, GetFolder: () => com("TaskFolder", { RegisterTaskDefinition: n => { emit("task", { command: "tâche « " + cut(n, 100) + " »" }); return com("Task", {}); }, GetTasks: () => com("Tasks", { Count: 0 }) }), NewTask: () => def });
  }
  const PROGIDS = [
    [/^wscript\.shell/i, shell], [/^scripting\.filesystemobject/i, fso], [/^adodb\.stream/i, adodb],
    [/xmlhttp|winhttprequest/i, http], [/^wbemscripting\.swbemlocator/i, wmi], [/^schedule\.service/i, scheduler],
    [/^shell\.application/i, () => com("Shell.Application", { ShellExecute: (f, a, d, v) => run(cut(f, 2000) + " " + cut(a ?? "", 2000), "Shell.Application.ShellExecute"), Open: f => run(f, "Shell.Application.Open"), NameSpace: p => com("Folder", { CopyHere: s => emit("copy", { src: cut(s, 300), dst: cut(p, 300) }), Items: () => com("Items", { Count: 0 }), Self: com("Item", { Path: String(p) }) }), Windows: () => com("Windows", { Count: 0 }), MinimizeAll() {} })],
    [/domdocument/i, () => com("MSXML2.DOMDocument", { createElement: xmlNode, load: u => { fetched("GET", u); return true; }, loadXML: () => true, documentElement: xmlNode(), async: false, transformNode: () => { emit("com", { object: "DOMDocument", member: "transformNode" }); return ""; } })],
    [/^scripting\.dictionary/i, () => { const d = new Map(); return com("Dictionary", { Add: (k, v) => { d.set(k, v); }, Exists: k => d.has(k), Item: k => d.get(k), $call: k => d.get(k), Count: getter(() => d.size), Keys: () => [...d.keys()], Items: () => [...d.values()] }); }],
    [/^wscript\.network/i, () => com("WScript.Network", { ComputerName: ENV.computername, UserName: ENV.username, UserDomain: ENV.userdomain })],
  ];
  function ActiveXObject(progid) {
    progid = String(progid);
    emit("object", { progid: cut(progid, 100) });
    for (const [rx, make] of PROGIDS) if (rx.test(progid)) return make(progid);
    return unknown(cut(progid, 60));
  }
  const source = SCRIPTS.map(p => load(p) ?? "").join("\n;\n"), scriptPath = TEMP + "\\piece_jointe.js";

  // ---- code produit pendant l'exécution
  if (!NATIVE_EVAL) global.eval = code => { if (typeof code !== "string") return code; sawCode("eval", code); return realEval(prepare(code)); };
  const WrappedFunction = function (...args) { sawCode("Function", String(args[args.length - 1] ?? "")); return RealFunction(...args.map((a, i) => (i === args.length - 1 ? prepare(String(a)) : a))); };
  WrappedFunction.prototype = RealFunction.prototype;
  global.Function = WrappedFunction;
  Object.defineProperty(RealFunction.prototype, "constructor", { value: WrappedFunction, writable: true, configurable: true });
  function prepare(code) { return code.replace(/\/\*@cc_on\b/gi, "").replace(/@\*\//g, "").replace(/^\s*@(if|elif|else|end|set)\b.*$/gim, "").replace(/<!--/g, "//"); }

  // ---- minuteries
  const timers = [];
  let timerId = 0;
  function later(fn, ms) { ms = Number(ms) || 0; if (timers.length < 2000) timers.push({ id: ++timerId, at: skew + ms, fn }); return timerId; }
  function drain(limit) {
    for (let n = 0; timers.length && n < limit; n++) {
      timers.sort((a, b) => a.at - b.at);
      const t = timers.shift();
      if (t.at > skew) { if (t.at - skew > 5000) emit("sleep", { ms: Math.min(t.at - skew, 1e9) }); skew = t.at; }
      guard(() => (typeof t.fn === "function" ? t.fn() : (sawCode("setTimeout", String(t.fn)), realEval(prepare(String(t.fn))))));
    }
  }
  const QUIT = { quit: true };
  function guard(f) { try { return f(); } catch (e) { if (e !== QUIT) emit("error", { text: cut(e && e.message ? e.name + ": " + e.message : e, 300) }); else throw e; } }

  global.atob = atob; global.btoa = btoa;

  if (MODE === "wscript" || MODE === "dom") {
    global.ActiveXObject = ActiveXObject;
    global.GetObject = p => { emit("object", { progid: cut(p, 200) }); if (/^winmgmts/i.test(p)) return /win32_process\b/i.test(p) ? wmi().Get("Win32_Process") : wmi(); if (/^script:/i.test(p)) fetched("GET", String(p).slice(7)); return unknown(cut(p, 60)); };
    global.Enumerator = function (c) { let i = 0; return { atEnd: () => i > 0 || !c || !c.Count, moveNext: () => { i++; }, moveFirst: () => { i = 0; }, item: () => (c.ItemIndex ? c.ItemIndex(i) : undefined) }; };
    global.VBArray = function (a) { return { toArray: () => Array.from(a ?? []), getItem: i => (a ?? [])[i], ubound: () => (a ?? []).length - 1, lbound: () => 0 }; };
    global.ScriptEngine = () => "JScript"; global.ScriptEngineMajorVersion = () => 5; global.ScriptEngineMinorVersion = () => 8; global.ScriptEngineBuildVersion = () => 16384;
    global.CollectGarbage = () => {};
  }
  if (MODE === "wscript") {
    global.WScript = global.WSH = com("WScript", { CreateObject: ActiveXObject, GetObject: global.GetObject, Echo: (...a) => emit("message", { text: cut(a.join(" "), 300) }), Sleep: wait, Quit: () => { throw QUIT; }, ScriptFullName: scriptPath, ScriptName: "piece_jointe.js", Name: "Windows Script Host", Path: "C:\\Windows\\System32", FullName: "C:\\Windows\\System32\\wscript.exe", Version: "5.812",
      Arguments: com("Arguments", { length: 0, Count: () => 0, Item: () => "", Named: com("Named", { Exists: () => false }), Unnamed: com("Unnamed", { Count: 0 }) }), StdOut: stream(""), StdErr: stream(""), StdIn: stream(""), Interactive: true, BuildVersion: 19041 });
  }

  if (MODE === "dom") {
    const elements = [], listeners = [];
    const blobs = new Map();
    const text = d => { if (typeof d === "string") return unescape(encodeURIComponent(d)); if (d instanceof FakeBlob) return d.$data; const b = d instanceof ArrayBuffer ? new Uint8Array(d) : ArrayBuffer.isView(d) ? new Uint8Array(d.buffer, d.byteOffset, d.byteLength) : null; if (!b) return String(d); const p = []; for (let i = 0; i < b.length; i += 4096) p.push(String.fromCharCode.apply(null, b.subarray(i, i + 4096))); return p.join(""); };
    class FakeBlob { constructor(parts, o) { this.$data = (parts || []).map(text).join(""); this.size = this.$data.length; this.type = (o && o.type) || ""; } slice() { return this; } async text() { return this.$data; } async arrayBuffer() { return Uint8Array.from(this.$data, c => c.charCodeAt(0)).buffer; } }
    class FakeURL { constructor(u, b) { this.href = String(u); const m = /^(\w+:)\/\/([^/?#]*)([^?#]*)(\?[^#]*)?(#.*)?/.exec(this.href) || []; this.protocol = m[1] || ""; this.host = this.hostname = m[2] || ""; this.pathname = m[3] || ""; this.search = m[4] || ""; this.hash = m[5] || ""; } toString() { return this.href; } static createObjectURL(b) { const k = "blob:null/" + blobs.size; blobs.set(k, b); return k; } static revokeObjectURL() {} }
    const navigate = (u, how) => { u = String(u); if (/^(https?:)?\/\//i.test(u)) emit("navigate", { url: cut(u, 1000), how }); else if (/^javascript:/i.test(u)) { sawCode("lien", u.slice(11)); guard(() => realEval(u.slice(11))); } else if (/^(blob|data):/i.test(u)) save(u, "document"); else emit("navigate", { url: cut(u, 1000), how }); };
    const save = (u, name) => { let data = ""; if (blobs.has(u)) data = text(blobs.get(u)); else { const m = /^data:([^,]*),([\s\S]*)$/i.exec(u); if (m) data = /;base64/i.test(m[1]) ? atob(m[2]) : decodeURIComponent(m[2]); } drop("Téléchargements\\" + cut(name || "telechargement", 120), data, "enregistrement par la page"); emit("smuggling", { name: cut(name || "", 200), size: data.length }); };
    function html(markup, origin) { markup = String(markup); emit("html", { origin, text: cut(markup, 200000) }); for (const m of markup.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) { const src = /src\s*=\s*["']?([^"'\s>]+)/i.exec(m[1]); if (src) fetched("GET", src[1]); else if (m[2].trim()) { sawCode(origin, m[2]); guard(() => (0, evalScript)(prepare(m[2]))); } } }
    function element(tag) {
      tag = String(tag).toLowerCase();
      const e = { tagName: tag.toUpperCase(), nodeName: tag.toUpperCase(), attributes: {}, children: [], childNodes: [], style: {}, dataset: {}, classList: { add() {}, remove() {}, toggle() {}, contains: () => false }, value: "", textContent: "", innerText: "", id: "", className: "", $h: {},
        setAttribute(k, v) { this[k] = v; this.attributes[k] = v; }, getAttribute(k) { return this.attributes[k] ?? this[k] ?? null; }, hasAttribute(k) { return k in this.attributes; }, removeAttribute(k) { delete this.attributes[k]; },
        appendChild(c) { this.children.push(c); this.childNodes.push(c); if (c && c.tagName === "SCRIPT") { if (c.src) fetched("GET", c.src); const code = c.text || c.textContent || c.innerHTML; if (code) { sawCode("script ajouté", code); guard(() => (0, evalScript)(prepare(code))); } } else if (c && c.tagName === "IFRAME" && c.src) navigate(c.src, "iframe"); return c; }, append(...c) { c.forEach(x => this.appendChild(x)); }, prepend(...c) { c.forEach(x => this.appendChild(x)); }, insertBefore(c) { return this.appendChild(c); }, insertAdjacentHTML(p, h) { html(h, "insertAdjacentHTML"); }, removeChild(c) { return c; }, remove() {}, replaceWith() {}, cloneNode() { return element(tag); },
        addEventListener(n, f) { listeners.push([n, f, e]); }, removeEventListener() {}, dispatchEvent(ev) { if (ev && ev.type === "click") e.click(); return true; }, focus() {}, blur() {}, select() {}, querySelector: () => element("div"), querySelectorAll: () => [], getElementsByTagName: () => [], getBoundingClientRect: () => ({ x: 0, y: 0, width: 100, height: 20, top: 0, left: 0 }), getContext: () => unknown("canvas"),
        click() { if (tag === "a" && this.href) { if (this.download || /^(blob|data):/i.test(this.href)) save(String(this.href), this.download); else navigate(this.href, "lien cliqué par le script"); } if (typeof this.onclick === "function") guard(() => this.onclick({ type: "click", preventDefault() {}, target: e })); },
        submit() { emit("submit", { action: cut(this.action || "", 1000) }); }, contentWindow: global, parentNode: null, offsetWidth: 100, offsetHeight: 20 };
      Object.defineProperty(e, "innerHTML", { get() { return this.$html || ""; }, set(v) { this.$html = String(v); if (this.$html.length > 20) html(v, "innerHTML"); } });
      Object.defineProperty(e, "outerHTML", { get() { return this.$html || ""; }, set(v) { html(v, "outerHTML"); } });
      elements.push(e);
      return e;
    }
    const byId = new Map();
    const loc = { get href() { return "file:///C:/Users/victime/Downloads/piece_jointe.html"; }, set href(u) { navigate(u, "location.href"); }, assign: u => navigate(u, "location.assign"), replace: u => navigate(u, "location.replace"), reload() {}, protocol: "file:", host: "", hostname: "", pathname: "/piece_jointe.html", search: "", hash: "", origin: "null", toString() { return this.href; } };
    const doc = Object.assign(element("document"), { readyState: "complete", cookie: "", referrer: "", title: "", domain: "", URL: loc.href, characterSet: "UTF-8", documentElement: element("html"), head: element("head"), body: element("body"), hidden: false, visibilityState: "visible",
      createElement: element, createElementNS: (n, t) => element(t), createTextNode: t => ({ nodeType: 3, textContent: t }), createDocumentFragment: () => element("fragment"), createEvent: () => ({ initEvent(t) { this.type = t; }, initMouseEvent(t) { this.type = t; } }), createComment: () => ({}),
      getElementById: i => { if (!byId.has(i)) { const e = element("div"); e.id = i; const m = new RegExp("<(\\w+)[^>]*\\bid\\s*=\\s*[\"']?" + String(i).replace(/[^\w-]/g, "") + "[\"'\\s>][^>]*>([^<]*)", "i").exec(global.$page || ""); if (m) { e.tagName = m[1].toUpperCase(); e.textContent = e.innerText = m[2]; const v = /\bvalue\s*=\s*["']([^"']*)/i.exec(m[0]); if (v) e.value = v[1]; const h = /\b(?:href|src|data)\s*=\s*["']([^"']*)/i.exec(m[0]); if (h) e.href = e.src = e.data = h[1]; } byId.set(i, e); } return byId.get(i); },
      getElementsByClassName: () => [element("div")], getElementsByName: () => [element("input")], write: (...a) => html(a.join(""), "document.write"), writeln: (...a) => html(a.join(""), "document.write"), open() {}, close() {}, execCommand: () => true });
    Object.defineProperty(doc, "location", { get: () => loc, set: u => navigate(u, "document.location") });
    Object.defineProperty(global, "location", { get: () => loc, set: u => navigate(u, "location") });
    Object.assign(global, { window: global, self: global, top: global, parent: global, frames: [], document: doc, Blob: FakeBlob, File: class extends FakeBlob { constructor(p, n, o) { super(p, o); this.name = n; } }, URL: FakeURL, webkitURL: FakeURL,
      navigator: { userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36", platform: "Win32", language: "fr-FR", languages: ["fr-FR", "fr"], webdriver: false, plugins: [1, 2, 3], hardwareConcurrency: 8, cookieEnabled: true, onLine: true, msSaveOrOpenBlob: (b, n) => { drop("Téléchargements\\" + cut(n, 120), text(b), "msSaveOrOpenBlob"); emit("smuggling", { name: cut(n, 200), size: b.size }); }, sendBeacon: u => { fetched("POST", u, "x"); return true; }, clipboard: { writeText: t => { emit("clipboard", { text: cut(t, 2000) }); return Promise.resolve(); } } },
      screen: { width: 1920, height: 1080, availWidth: 1920, availHeight: 1040, colorDepth: 24 }, innerWidth: 1600, innerHeight: 900, outerWidth: 1600, outerHeight: 1000, devicePixelRatio: 1, history: { pushState() {}, replaceState() {}, back() {}, length: 1 },
      localStorage: { getItem: () => null, setItem() {}, removeItem() {}, clear() {} }, sessionStorage: { getItem: () => null, setItem() {}, removeItem() {}, clear() {} }, performance: { now: () => FakeDate.now() % 1e7 },
      alert: t => emit("message", { text: cut(t, 300) }), confirm: t => { emit("message", { text: cut(t, 300) }); return true; }, prompt: t => { emit("message", { text: cut(t, 300) }); return "leurre"; }, open: u => { navigate(u, "window.open"); return global; }, close() {}, focus() {}, print() {}, scrollTo() {}, postMessage() {}, getComputedStyle: () => ({ getPropertyValue: () => "" }), matchMedia: () => ({ matches: false, addListener() {}, addEventListener() {} }), requestAnimationFrame: f => later(f, 16),
      addEventListener: (n, f) => { listeners.push([n, f, global]); }, removeEventListener() {}, dispatchEvent: () => true, attachEvent: (n, f) => { listeners.push([n.replace(/^on/, ""), f, global]); }, Event: class { constructor(t) { this.type = t; } }, MouseEvent: class { constructor(t) { this.type = t; } }, CustomEvent: class { constructor(t) { this.type = t; } }, MutationObserver: class { observe() {} disconnect() {} },
      Image: function () { const i = element("img"); Object.defineProperty(i, "src", { set: u => fetched("GET", u), get: () => "" }); return i; }, XMLHttpRequest: function () { const h = { readyState: 4, status: 200, statusText: "OK", responseText: "", response: "", headers: {}, open(m, u) { this.$m = m; this.$u = u; }, setRequestHeader() {}, send(b) { this.responseText = this.response = fetched(this.$m, this.$u, b); later(() => { if (this.onreadystatechange) this.onreadystatechange(); if (this.onload) this.onload({ target: this }); }, 5); }, getResponseHeader: () => null, abort() {}, addEventListener(n, f) { this["on" + n] = f; } }; return h; },
      fetch: (u, o) => { const t = fetched((o && o.method) || "GET", u && u.url ? u.url : u, o && o.body); return Promise.resolve({ ok: true, status: 200, text: () => Promise.resolve(t), json: () => Promise.resolve({}), blob: () => Promise.resolve(new FakeBlob([t])), arrayBuffer: () => new FakeBlob([t]).arrayBuffer(), headers: { get: () => null } }); },
      TextEncoder: class { encode(s) { return Uint8Array.from(unescape(encodeURIComponent(s)), c => c.charCodeAt(0)); } }, TextDecoder: class { decode(b) { const s = b ? text(b) : ""; try { return decodeURIComponent(escape(s)); } catch (e) { return s; } } }, FormData: class { append() {} get() { return ""; } }, $page: "" });
    global.$finish = () => {
      for (const name of ["DOMContentLoaded", "readystatechange", "load", "pageshow", "mousemove", "mousedown", "keydown", "click", "submit"]) for (const [n, f, t] of listeners.slice(0, 200)) if (n === name) guard(() => (typeof f === "function" ? f.call(t, { type: n, target: t, currentTarget: t, preventDefault() {}, stopPropagation() {}, clientX: 200, clientY: 200, key: "a", isTrusted: true }) : f && f.handleEvent && f.handleEvent({ type: n })));
      for (const h of ["onload", "onclick", "onmousemove"]) for (const t of [global, doc, doc.body]) if (typeof t[h] === "function") guard(() => t[h]({ type: h.slice(2), preventDefault() {}, target: t }));
      for (const e of byId.values()) if (typeof e.onclick === "function") guard(() => e.click());
    };
  }

  if (MODE === "pdf") {
    const field = () => ({ value: "", display: 0, setAction() {}, hidden: false });
    const doc = { info: { title: "", author: "", subject: "", producer: "" }, numPages: 1, pageNum: 0, URL: "file:///C|/Users/victime/Downloads/piece_jointe.pdf", path: "/C/Users/victime/Downloads/piece_jointe.pdf", documentFileName: "piece_jointe.pdf", dataObjects: [], external: false, hidden: false,
      exportDataObject: o => { o = o || {}; emit("pdf_export", { name: cut(o.cName ?? o, 200), launch: Number(o.nLaunch) || 0 }); }, getAnnots: () => [], getAnnot: () => ({ subject: "" }), syncAnnotScan() {}, getField: field, addField: field, getURL: u => emit("navigate", { url: cut(u, 1000), how: "getURL" }), submitForm: o => emit("submit", { action: cut(o && o.cURL ? o.cURL : o, 1000) }), mailDoc: () => emit("submit", { action: "mailto:" }), print() {}, closeDoc() {}, calculateNow() {}, gotoNamedDest() {}, importDataObject() {}, createDataObject() {}, getDataObject: () => ({}), addScript() {}, setAction() {}, getPageNthWord: () => "", getPageNumWords: () => 0, media: { newPlayer: () => emit("exploit", { name: "media.newPlayer" }) }, Collab: null };
    const Collab = { collectEmailInfo: () => emit("exploit", { name: "Collab.collectEmailInfo" }), getIcon: () => emit("exploit", { name: "Collab.getIcon" }), addStateModel() {} };
    Object.assign(global, doc, { event: { target: doc, name: "Open", type: "Doc", value: "" }, Collab, console: { println() {}, show() {}, clear() {} }, color: {}, spell: { customDictionaryOpen: () => emit("exploit", { name: "spell.customDictionaryOpen" }) },
      util: { printf: (f, ...a) => { if (/%\d{4,}/.test(String(f))) emit("exploit", { name: "util.printf" }); return String(f); }, printd: () => "01/01/2026", byteToChar: c => String.fromCharCode(c), scand: () => new FakeDate(), stringFromStream: s => String(s) },
      app: { alert: t => { emit("message", { text: cut(t && t.cMsg ? t.cMsg : t, 300) }); return 1; }, launchURL: u => emit("navigate", { url: cut(u, 1000), how: "app.launchURL" }), openDoc: u => emit("navigate", { url: cut(u && u.cPath ? u.cPath : u, 1000), how: "app.openDoc" }), setTimeOut: (c, m) => later(String(c), m), setInterval: (c, m) => later(String(c), m), clearTimeOut() {}, clearInterval() {}, viewerVersion: 23, viewerType: "Reader", viewerVariation: "Reader", platform: "WIN", language: "FRA", plugIns: [{ name: "EScript", version: 23 }], doc, execMenuItem: m => emit("com", { object: "app", member: "execMenuItem", args: [cut(m, 100)] }), response: () => "", beep() {}, mailMsg: () => emit("submit", { action: "mailto:" }), newDoc: () => doc, activeDocs: [doc], trustedFunction: f => f } });
  }

  global.setTimeout = later; global.setInterval = (f, ms) => later(f, ms); global.setImmediate = f => later(f, 0); global.clearTimeout = global.clearInterval = id => { const i = timers.findIndex(t => t.id === id); if (i >= 0) timers.splice(i, 1); };
  delete global.std; delete global.os; delete global.scriptArgs;
  if (!global.console || MODE !== "pdf") global.console = { log() {}, warn() {}, error() {}, info() {}, debug() {}, clear() {}, table() {} };
  delete global.print;

  let status = "fin";
  try {
    for (const p of SCRIPTS) {
      const code = load(p);
      if (code === null) continue;
      if (MODE === "dom" && p.endsWith(".page")) { global.$page = code; continue; }
      guard(() => evalScript(prepare(code)));
    }
    if (global.$finish) global.$finish();
    drain(300);
  } catch (e) { status = e === QUIT ? "fin" : "erreur"; }
  // Les promesses en attente avancent quand le moteur rend la main : on lui laisse assez de tours, en vidant les minuteries.
  let turn = Promise.resolve();
  for (let i = 0; i < 60; i++) turn = turn.then(() => { if (i % 10 === 9) try { drain(50); } catch (e) {} });
  turn.then(() => { emit("end", { status, slept: Math.round(skew) }); out.close(); });
})(globalThis);
