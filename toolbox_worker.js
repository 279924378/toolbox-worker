// toolbox - subscription builder (adaptive edition)
// GET /sub -> builds a fresh subscription on each request, format picked by
//   the client User-Agent (or forced with ?format=):
//     mihomo   full mihomo YAML: front nodes + VPNGate OpenVPN relay exits
//              chained behind the front group via dialer-proxy
//     singbox  sing-box JSON: front nodes only (sing-box has no OpenVPN
//              outbound, so the relay exits cannot be expressed there)
//     links    base64 of the raw front links (v2rayNG / Shadowrocket / ...)
//
//   front nodes  <- your own subscription (env FRONT_SUB)
//   relay nodes  <- VPNGate public list (https://www.vpngate.net/api/iphone/)
//
//   v5 (2026-12-05, home-broadband tier): relay picks are ranked by
//   effective speed (line speed discounted by measured ping, unknown ping
//   demoted), capped harder per country, and split into a url-test fast
//   tier (🏠 家宽优选) over fallback spares (🏠 家宽自动).
//
// Env vars:
//   FRONT_SUB    your front subscription URL
//   KEY          optional access key; when set, requests must carry ?key=<KEY>
//   COUNTRIES    comma list, e.g. JP,KR,US (default: common set; "all" = no filter)
//   FRONT_LIMIT  max front nodes (default 60)
//   HOME_LIMIT   max relay nodes (default 40)
//   HOME_TOP     fast-tier size for the url-test group (default 12)
//   ECH          "on" = force ech-opts onto every TLS front node
//                (default: off; ech-opts are only added when the original
//                 link itself carries an ech parameter)

const DEFAULT_FRONT_SUB = "";
const LIST_API = "https://www.vpngate.net/api/iphone/";
const FRONT_GROUP = "⚡ 前置节点";
const SELECT_GROUP = "🚀 节点选择";
const DEFAULT_COUNTRIES = "JP,KR,US,SG,TW,HK,GB,DE,FR,CA,AU";

// ---------------------------------------------------------------- utils
function qs(u) {
  const q = {};
  for (const [k, v] of u.searchParams.entries()) q[k] = v;
  return q;
}

function b64decodeText(s) {
  const bin = atob(s.replace(/\s+/g, ""));
  const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  // ignoreBOM is spelled out on purpose: the Cloudflare dashboard editor's
  // type checker rejects { fatal } alone with TS2345 (the runtime does not).
    return new TextDecoder("utf-8", { fatal: false, ignoreBOM: false }).decode(bytes);
}

// base64 decode tolerant of url-safe alphabet and missing padding
function b64decodeLoose(s) {
  let t = String(s).replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
  while (t.length % 4) t += "=";
  return b64decodeText(t);
}

function b64encodeText(s) {
  const bytes = new TextEncoder().encode(s);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

function yamlScalar(v) {
  if (typeof v === "boolean") return v ? "true" : "false";
  if (typeof v === "number") return String(v);
  const s = String(v);
  if (/[:#\[\]{},"\n]|^\s|\s$/.test(s)) return '"' + s.replace(/\\/g, "\\\\").replace(/"/g, '\\"') + '"';
  return s;
}

function emitKv(lines, k, v, prefix, depth) {
  if (v && typeof v === "object" && !Array.isArray(v)) {
    lines.push(`${prefix}${k}:`);
    for (const [kk, vv] of Object.entries(v)) emitKv(lines, kk, vv, "  ".repeat(depth + 3), depth + 1);
  } else if (Array.isArray(v)) {
    lines.push(`${prefix}${k}: [ ` + v.map(yamlScalar).join(", ") + " ]");
  } else {
    lines.push(`${prefix}${k}: ${yamlScalar(v)}`);
  }
}

function emitProxy(lines, p, extra, anchors) {
  const items = Object.entries(p);
  if (extra) items.push(...extra);
  let first = true;
  for (const [k, v] of items) {
    emitKv(lines, k, v, first ? "  - " : "    ", 0);
    first = false;
  }
  if (anchors) {
    for (const [tag, pem] of Object.entries(anchors)) {
      lines.push(`    ${tag}: &jk${tag} |-`);
      for (const ln of pem.split("\n")) lines.push(`      ${ln}`);
    }
  }
}

// make node names unique: mihomo refuses the whole config on duplicates
function uniquifyNames(nodes) {
  const used = new Set();
  for (const n of nodes) {
    let name = n.name;
    let i = 2;
    while (used.has(name)) name = `${n.name}-${i++}`;
    n.name = name;
    used.add(name);
  }
}

// ---------------------------------------------------------------- front nodes
// every parser returns { node, dedupe } or null; never throws
function parseVlessTrojan(link, echForce) {
  let u;
  try { u = new URL(link); } catch { return null; }
  const q = qs(u);
  const name = u.hash ? decodeURIComponent(u.hash.slice(1)) : u.hostname;
  const p = { name, server: u.hostname, port: u.port ? parseInt(u.port) : 443, udp: true };
  // ech-opts only when the original link asks for ECH, or ECH=on forces it
  const wantEch = echForce || ("ech" in q);
  if (u.protocol === "vless:") {
    p.type = "vless";
    p.uuid = u.username;
    if (q.flow) p.flow = q.flow;
    const sec = q.security || "";
    if (sec === "tls" || sec === "reality") p.tls = true;
    if (sec === "tls" && wantEch) p["ech-opts"] = { enable: true, "query-server-name": "cloudflare-ech.com" };
    if (q.sni) p.servername = q.sni;
    if (q.fp) p["client-fingerprint"] = q.fp;
    if (sec === "reality") p["reality-opts"] = { "public-key": q.pbk || "", "short-id": q.sid || "" };
  } else if (u.protocol === "trojan:") {
    p.type = "trojan";
    try { p.password = decodeURIComponent(u.username); } catch { p.password = u.username; }
    p.tls = true;
    if (wantEch) p["ech-opts"] = { enable: true, "query-server-name": "cloudflare-ech.com" };
    if (q.sni) p.servername = q.sni;
    if (q.fp) p["client-fingerprint"] = q.fp;
  } else {
    return null;
  }
  const net = (q.type || "tcp").toLowerCase();
  if (net === "ws") {
    p.network = "ws";
    const ws = {};
    if (q.path) ws.path = q.path;
    const host = q.host || q.sni;
    if (host) ws.headers = { Host: host };
    if (Object.keys(ws).length) p["ws-opts"] = ws;
  } else if (net === "grpc") {
    p.network = "grpc";
    if (q.serviceName) p["grpc-opts"] = { "grpc-service-name": q.serviceName };
  } else if (net === "xhttp") {
    p.network = "xhttp";
    const x = {};
    if (q.path) x.path = q.path;
    if (q.host) x.host = q.host;
    if (q.mode) x.mode = q.mode;
    if (Object.keys(x).length) p["xhttp-opts"] = x;
  } else if (net === "tcp") {
    // plain tcp, nothing extra
  } else {
    return null; // unknown transport: skip instead of misparsing as tcp
  }
  const dedupe = `${p.type}|${p.server}|${p.port}|${q.path || ""}|${q.host || ""}`;
  return { node: p, dedupe };
}

function parseVmess(link) {
  try {
    const rest = link.slice("vmess://".length).split(/[#?]/)[0];
    const j = JSON.parse(b64decodeLoose(rest));
    const server = j.add;
    const port = parseInt(j.port);
    if (!server || !port || !j.id) return null;
    const p = {
      name: j.ps || server,
      type: "vmess",
      server,
      port,
      uuid: j.id,
      alterId: parseInt(j.aid) || 0,
      cipher: j.scy || "auto",
      udp: true,
    };
    if (j.tls === "tls") {
      p.tls = true;
      const sn = j.sni || j.host;
      if (sn) p.servername = sn;
    }
    const net = (j.net || "tcp").toLowerCase();
    if (net === "ws") {
      p.network = "ws";
      const ws = {};
      if (j.path) ws.path = j.path;
      if (j.host) ws.headers = { Host: j.host };
      if (Object.keys(ws).length) p["ws-opts"] = ws;
    } else if (net === "grpc") {
      p.network = "grpc";
      if (j.path) p["grpc-opts"] = { "grpc-service-name": j.path };
    } else if (net === "xhttp") {
      p.network = "xhttp";
      const x = {};
      if (j.path) x.path = j.path;
      if (j.host) x.host = j.host;
      if (j.type && j.type !== "none") x.mode = j.type;
      if (Object.keys(x).length) p["xhttp-opts"] = x;
    } else if (net === "h2") {
      p.network = "h2";
    } else if (net === "tcp") {
      // plain tcp
    } else {
      return null;
    }
    const dedupe = `vmess|${server}|${port}|${j.path || ""}|${j.host || ""}`;
    return { node: p, dedupe };
  } catch {
    return null;
  }
}

function parseSs(link) {
  try {
    let rest = link.slice("ss://".length);
    let name = "";
    const hashIdx = rest.indexOf("#");
    if (hashIdx >= 0) {
      try { name = decodeURIComponent(rest.slice(hashIdx + 1)); } catch { name = rest.slice(hashIdx + 1); }
      rest = rest.slice(0, hashIdx);
    }
    const qIdx = rest.indexOf("?");
    if (qIdx >= 0) rest = rest.slice(0, qIdx); // drop ?plugin=... etc.
    let cipher, password, server, port;
    if (rest.includes("@")) {
      // SIP002: base64(method:password)@host:port, or plain method:password@host:port
      const u = new URL("ss://" + rest);
      server = u.hostname;
      port = parseInt(u.port);
      if (u.password) {
        cipher = decodeURIComponent(u.username || "");
        password = decodeURIComponent(u.password);
      } else {
        const dec = b64decodeLoose(decodeURIComponent(u.username || ""));
        const ci = dec.indexOf(":");
        if (ci < 0) return null;
        cipher = dec.slice(0, ci);
        password = dec.slice(ci + 1);
      }
    } else {
      // legacy: whole payload base64(method:password@host:port)
      const dec = b64decodeLoose(rest);
      const at = dec.lastIndexOf("@");
      if (at < 0) return null;
      const cred = dec.slice(0, at);
      const hostport = dec.slice(at + 1);
      const ci = cred.indexOf(":");
      const pi = hostport.lastIndexOf(":");
      if (ci < 0 || pi < 0) return null;
      cipher = cred.slice(0, ci);
      password = cred.slice(ci + 1);
      server = hostport.slice(0, pi);
      port = parseInt(hostport.slice(pi + 1));
    }
    if (!cipher || !server || !port) return null;
    const p = { name: name || server, type: "ss", server, port, cipher, password: password || "", udp: true };
    return { node: p, dedupe: `ss|${server}|${port}||` };
  } catch {
    return null;
  }
}

function parseFrontLink(link, echForce) {
  link = link.trim();
  if (!link || link.startsWith("#")) return null;
  if (link.startsWith("vmess://")) return parseVmess(link);
  if (link.startsWith("ss://")) return parseSs(link);
  return parseVlessTrojan(link, echForce);
}

async function fetchFrontSub(url, limit, echForce) {
  const resp = await fetch(url, {
    headers: { "User-Agent": "Mozilla/5.0" },
    cf: { cacheTtl: 300, cacheEverything: true },
  });
  const text = await resp.text();
  const re = /(?:vless|trojan|vmess|ss):\/\/\S+/g;
  let links = text.match(re) || [];
  if (!links.length) {
    try { links = b64decodeText(text.trim()).match(re) || []; } catch {}
  }
  const seen = new Set();
  const nodes = [];
  const rawLinks = [];
  for (const lk of links) {
    const r = parseFrontLink(lk, echForce);
    if (!r) continue;
    if (seen.has(r.dedupe)) continue;
    seen.add(r.dedupe);
    nodes.push(r.node);
    rawLinks.push(lk); // keep the original link text for the "links" format
    if (limit && nodes.length >= limit) break;
  }
  uniquifyNames(nodes);
  return { nodes, rawLinks };
}

// ---------------------------------------------------------------- relay list
function parseOvpn(text) {
  const block = (tag) => {
    const m = text.match(new RegExp(`<${tag}>\\s*([\\s\\S]*?)</${tag}>`));
    return m ? m[1].trim() : null;
  };
  const remote = text.match(/^remote\s+(\S+)\s+(\d+)/m);
  if (!remote) return null;
  const protoM = text.match(/^proto\s+(\S+)/m);
  const proto = protoM ? protoM[1].toLowerCase() : "udp";
  const cipherM = text.match(/^cipher\s+(\S+)/m);
  const authM = text.match(/^auth\s+(\S+)/m);
  return {
    server: remote[1],
    port: parseInt(remote[2]),
    proto: proto.startsWith("tcp") ? "tcp" : "udp",
    cipher: cipherM ? cipherM[1] : "AES-128-CBC",
    auth: authM ? authM[1] : "SHA1",
    ca: block("ca"), cert: block("cert"), key: block("key"),
  };
}

async function fetchHomes(limit, countries, topN) {
  const resp = await fetch(LIST_API, {
    headers: { "User-Agent": "Mozilla/5.0" },
    cf: { cacheTtl: 600, cacheEverything: true },
  });
  const text = await resp.text();
  const lines = text.split(/\r?\n/).filter((l) => l && !l.startsWith("*"));
  if (!lines.length) return { nodes: [], shared: null };
  const header = lines[0].replace(/^#/, "").split(",");
  const idx = (name) => header.indexOf(name);
  // country / speed / ping / score sit in fixed columns on the left, before
  // the free-text Operator/Message columns, so header indexes stay valid
  // for them even when a message contains commas.
  const ccIdx = idx("CountryShort");
  const speedIdx = idx("Speed");
  const pingIdx = idx("Ping");
  const scoreIdx = idx("Score");
  const uptimeIdx = idx("Uptime");

  const cands = [];
  const seen = new Set();
  for (let i = 1; i < lines.length; i++) {
    const cols = lines[i].split(",");
    // the OpenVPN config is always the LAST column; never index it from the
    // header, because commas inside Operator/Message shift everything after
    const b64 = (cols[cols.length - 1] || "").trim();
    if (!b64) continue;
    let ovpn;
    try { ovpn = b64decodeText(b64); } catch { continue; }
    const cfg = parseOvpn(ovpn);
    if (!cfg || cfg.proto !== "tcp" || !cfg.ca) continue;
    const dedupeKey = `${cfg.server}|${cfg.port}`;
    if (seen.has(dedupeKey)) continue;
    seen.add(dedupeKey);
    cands.push({
      cc: (cols[ccIdx] || "??").toUpperCase(),
      speed: parseFloat(cols[speedIdx]) || 0,
      ping: parseFloat(cols[pingIdx]) || 99999,
      score: parseFloat(cols[scoreIdx]) || 0,
      uptime: uptimeIdx >= 0 ? (parseFloat(cols[uptimeIdx]) || 0) : 0,
      cfg,
    });
  }

  // drop listings whose measured ping is pathological (> 1000 ms): they are
  // usually stale or half-dead even when their line speed looks great.
  // ping 99999 is the "unknown" sentinel above and is kept as a spare,
  // but it never ranks into the fast tier (see below).
  const alive = cands.filter((c) => c.ping >= 99999 || c.ping <= 1000);

  // country filter; if it leaves too few, fall back to the full list
  let pool = alive;
  if (countries && countries.length) {
    const filtered = alive.filter((c) => countries.includes(c.cc));
    if (filtered.length >= 10) pool = filtered;
  }
  // rank by effective speed, not the raw advertised line speed: a 100 Mbps
  // listing at 800 ms is slower in practice than a 30 Mbps one at 30 ms.
  // eff = speed / (1 + ping/300); unknown ping counts as 1000 ms, so it
  // sinks below every measured node instead of topping the list on speed.
  // ties broken by score, then uptime, then ping.
  const eff = (c) => c.speed / (1 + (c.ping >= 99999 ? 1000 : c.ping) / 300);
  pool.sort((a, b) => (eff(b) - eff(a)) || (b.score - a.score) || (b.uptime - a.uptime) || (a.ping - b.ping));

  // per-country cap so one country cannot monopolise the relay list (if a
  // whole country's batch dies, the others still cover). First pass caps
  // each country at CAP; the second pass may add up to 2*CAP per country
  // but never more, so the cap is a real ceiling, not a suggestion the
  // fill pass ignores. Fewer, spread-out nodes beat 40 nodes from one
  // country when that country's batch goes dark.
  let picked;
  if (!limit) {
    picked = pool;
  } else {
    picked = [];
    const cap = Math.max(4, Math.ceil(limit / 5));
    const perCc = {};
    const take = (maxPerCc) => {
      for (const c of pool) {
        if (picked.length >= limit) break;
        if (picked.includes(c)) continue;
        if ((perCc[c.cc] || 0) >= maxPerCc) continue;
        perCc[c.cc] = (perCc[c.cc] || 0) + 1;
        picked.push(c);
      }
    };
    take(cap);
    take(2 * cap);
  }
  if (!picked.length) return { nodes: [], shared: null, top: [] };
  // cert sharing is only safe when one picked server carries the full set;
  // VPNGate servers share the same ca/cert/key, so any complete donor works.
  // Without a complete donor, skip the relay nodes instead of crashing.
  const donor = picked.find((c) => c.cfg.ca && c.cfg.cert && c.cfg.key);
  if (!donor) return { nodes: [], shared: null, top: [] };
  const shared = { ca: donor.cfg.ca, cert: donor.cfg.cert, key: donor.cfg.key };
  const counters = {};
  const nodes = picked.map((c) => {
    counters[c.cc] = (counters[c.cc] || 0) + 1;
    return {
      name: `🏠 ${c.cc}-家宽-${String(counters[c.cc]).padStart(2, "0")}`,
      type: "openvpn",
      server: c.cfg.server,
      port: c.cfg.port,
      proto: "tcp",
      username: "vpn",
      password: "vpn",
      cipher: c.cfg.cipher,
      auth: c.cfg.auth,
    };
  });
  // fast tier for the url-test group: measured ping only, line speed at
  // least 10 Mbps, in rank order. If the speed floor leaves the tier
  // short, fill it from the next-best measured nodes; unknown-ping nodes
  // stay in the fallback spares only. Names stay stable (no speed/ping
  // baked in): mihomo keys per-node delay history by name, and renaming
  // on every rebuild would wipe it.
  const top = [];
  const wantTop = Math.min(topN || 12, picked.length);
  for (let i = 0; i < picked.length && top.length < wantTop; i++) {
    const c = picked[i];
    if (c.ping >= 99999 || c.speed < 10000000) continue;
    top.push(nodes[i].name);
  }
  if (top.length < Math.min(wantTop, 4)) {
    for (let i = 0; i < picked.length && top.length < wantTop; i++) {
      const c = picked[i];
      if (c.ping >= 99999 || top.includes(nodes[i].name)) continue;
      top.push(nodes[i].name);
    }
  }
  return { nodes, shared, top };
}

// ---------------------------------------------------------------- mihomo yaml build
function buildYaml(front, homes, shared, top) {
  const out = [];
  out.push("# subscription (auto-built): front group first, then relay exits");
  out.push("# needs mihomo core >= 1.19.25; relay exits rotate automatically on failure");
  out.push("mixed-port: 7890");
  out.push("allow-lan: false");
  out.push("mode: rule");
  out.push("log-level: info");
  out.push("ipv6: false");
  out.push("unified-delay: true");
  out.push("tcp-concurrent: true");
  out.push("external-controller: 127.0.0.1:9090");
  out.push("dns:");
  out.push("  enable: true");
  out.push("  ipv6: false");
  out.push("  enhanced-mode: fake-ip");
  out.push("  fake-ip-range: 198.18.0.1/16");
  out.push("  nameserver:");
  out.push("    - https://223.5.5.5/dns-query");
  out.push("    - https://1.1.1.1/dns-query");
  out.push("");
  out.push("proxies:");
  for (const p of front) { emitProxy(out, p, null, null); out.push(""); }
  let firstHome = true;
  for (const h of homes) {
    const extra = [["dns", ["8.8.8.8", "1.1.1.1"]], ["dialer-proxy", FRONT_GROUP]];
    if (firstHome && shared) {
      emitProxy(out, h, extra, { ca: shared.ca, cert: shared.cert, key: shared.key });
      firstHome = false;
    } else {
      emitProxy(out, h, extra, null);
      if (shared) {
        out.push("    ca: *jkca");
        out.push("    cert: *jkcert");
        out.push("    key: *jkkey");
      }
    }
    out.push("");
  }
  out.push("proxy-groups:");
  out.push(`  - name: "${FRONT_GROUP}"`);
  out.push("    type: url-test");
  out.push("    url: https://www.gstatic.com/generate_204");
  out.push("    interval: 300");
  out.push("    tolerance: 50");
  out.push("    proxies:");
  for (const p of front) out.push(`      - "${p.name}"`);
  out.push("");
  // fast tier: url-test measures real delay through the front chain every
  // 5 minutes and keeps the quickest; only the top tier is probed this
  // often, so the check load stays bounded (12 nodes, not 40).
  if (top && top.length) {
    out.push('  - name: "🏠 家宽优选"');
    out.push("    type: url-test");
    out.push("    url: https://www.gstatic.com/generate_204");
    out.push("    interval: 300");
    out.push("    tolerance: 100");
    out.push("    proxies:");
    for (const n of top) out.push(`      - "${n}"`);
    out.push("");
  }
  out.push('  - name: "🏠 家宽自动"');
  out.push("    type: fallback");
  out.push("    url: https://www.gstatic.com/generate_204");
  out.push("    interval: 1800");
  out.push("    lazy: true");
  out.push("    proxies:");
  for (const h of homes) out.push(`      - "${h.name}"`);
  out.push("");
  out.push('  - name: "🏠 家宽节点"');
  out.push("    type: select");
  out.push("    proxies:");
  for (const h of homes) out.push(`      - "${h.name}"`);
  out.push("");
  out.push(`  - name: "${SELECT_GROUP}"`);
  out.push("    type: select");
  out.push("    proxies:");
  if (top && top.length) out.push('      - "🏠 家宽优选"');
  out.push('      - "🏠 家宽自动"');
  out.push('      - "🏠 家宽节点"');
  out.push(`      - "${FRONT_GROUP}"`);
  out.push("      - DIRECT");
  out.push("");
  out.push("rules:");
  out.push("  - GEOIP,LAN,DIRECT,no-resolve");
  out.push("  - GEOIP,CN,DIRECT,no-resolve");
  out.push(`  - MATCH,${SELECT_GROUP}`);
  out.push("");
  return out.join("\n");
}

// ---------------------------------------------------------------- sing-box build (front nodes only)
function frontToSingbox(p) {
  const o = {
    type: p.type === "ss" ? "shadowsocks" : p.type,
    tag: p.name,
    server: p.server,
    server_port: p.port,
  };
  if (p.type === "vless") {
    o.uuid = p.uuid;
    if (p.flow) o.flow = p.flow;
  } else if (p.type === "trojan") {
    o.password = p.password;
  } else if (p.type === "vmess") {
    o.uuid = p.uuid;
    o.alter_id = p.alterId || 0;
    o.security = p.cipher || "auto";
  } else if (p.type === "ss") {
    o.method = p.cipher;
    o.password = p.password;
  }
  if (p.tls) {
    const tls = { enabled: true };
    if (p.servername) tls.server_name = p.servername;
    if (p["client-fingerprint"]) tls.utls = { enabled: true, fingerprint: p["client-fingerprint"] };
    if (p["reality-opts"]) {
      tls.reality = {
        enabled: true,
        public_key: p["reality-opts"]["public-key"] || "",
        short_id: p["reality-opts"]["short-id"] || "",
      };
    }
    o.tls = tls;
  }
  if (p.network === "ws") {
    const t = { type: "ws" };
    const ws = p["ws-opts"] || {};
    if (ws.path) t.path = ws.path;
    if (ws.headers && ws.headers.Host) t.headers = { Host: ws.headers.Host };
    o.transport = t;
  } else if (p.network === "grpc") {
    const t = { type: "grpc" };
    const g = p["grpc-opts"] || {};
    if (g["grpc-service-name"]) t.service_name = g["grpc-service-name"];
    o.transport = t;
  } else if (p.network === "xhttp") {
    const t = { type: "xhttp" };
    const x = p["xhttp-opts"] || {};
    if (x.path) t.path = x.path;
    if (x.host) t.host = x.host;
    if (x.mode) t.mode = x.mode;
    o.transport = t;
  }
  return o;
}

function buildSingbox(front) {
  const outs = front.map(frontToSingbox);
  const tags = outs.map((o) => o.tag);
  return {
    log: { level: "info", timestamp: true },
    dns: {
      servers: [
        { type: "https", tag: "dns-remote", server: "1.1.1.1", server_port: 443, detour: SELECT_GROUP },
        { type: "udp", tag: "dns-local", server: "223.5.5.5", server_port: 53, detour: "direct" },
      ],
      final: "dns-remote",
      strategy: "prefer_ipv4",
    },
    inbounds: [
      { type: "mixed", tag: "mixed-in", listen: "127.0.0.1", listen_port: 7890 },
    ],
    outbounds: [
      ...outs,
      { type: "selector", tag: SELECT_GROUP, outbounds: tags, default: tags[0] },
      { type: "direct", tag: "direct" },
    ],
    route: {
      auto_detect_interface: true,
      rules: [
        { action: "sniff" },
        { protocol: "dns", action: "hijack-dns" },
      ],
      final: SELECT_GROUP,
    },
  };
}

// ---------------------------------------------------------------- format picking
function pickFormat(url, request) {
  const f = (url.searchParams.get("format") || "").toLowerCase();
  if (f === "mihomo" || f === "singbox" || f === "links") return f;
  const ua = (request.headers.get("User-Agent") || "").toLowerCase();
  if (ua.includes("sing-box") || ua.includes("singbox")) return "singbox";
  if (ua.includes("clash") || ua.includes("mihomo") || ua.includes("stash")) return "mihomo";
  return "links";
}

const FORMAT_META = {
  mihomo: { contentType: "text/yaml; charset=utf-8", filename: "jiakuan.yaml" },
  singbox: { contentType: "application/json; charset=utf-8", filename: "jiakuan.json" },
  links: { contentType: "text/plain; charset=utf-8", filename: "jiakuan.txt" },
};

// ---------------------------------------------------------------- entry
export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (url.pathname !== "/" && url.pathname !== "/sub") {
      return new Response("not found", { status: 404 });
    }
    // optional access key (applies to every format)
    const wantKey = env.KEY || "";
    if (wantKey && url.searchParams.get("key") !== wantKey) {
      return new Response("not found", { status: 404 });
    }

    const format = pickFormat(url, request);
    const meta = FORMAT_META[format];
    const cache = caches.default;
    // last-good cache is kept per format AND per effective parameter set,
// so a fallback never serves a build made for different parameters
// (e.g. different countries) than the ones requested.
// change 2026-12-05: key now fingerprints the effective params (v4),
// so a fallback only ever serves the same-parameter last-good build.
const fpParts = [
  "f=" + (url.searchParams.get("front") || env.FRONT_SUB || DEFAULT_FRONT_SUB),
  "fl=" + (url.searchParams.get("front_limit") || env.FRONT_LIMIT || "60"),
  "hl=" + (url.searchParams.get("home_limit") || env.HOME_LIMIT || "40"),
  "ht=" + (url.searchParams.get("home_top") || env.HOME_TOP || "12"),
  "cc=" + (url.searchParams.get("countries") || env.COUNTRIES || DEFAULT_COUNTRIES).trim().toUpperCase(),
  "ech=" + (/^on$/i.test(String(env.ECH || "").trim()) ? "on" : "off"),
    ];
    const cacheKey = new Request(url.origin + "/__last_good_v4_" + format + "_" + b64encodeText(fpParts.join("|")).replace(/=+$/g, "").replace(/\+/g, "-").replace(/\//g, "_"));
    try {
      const frontSub = url.searchParams.get("front") || env.FRONT_SUB || DEFAULT_FRONT_SUB;
      const frontLimit = parseInt(url.searchParams.get("front_limit") || env.FRONT_LIMIT || "60");
      const echForce = /^on$/i.test(String(env.ECH || "").trim());

      const { nodes: front, rawLinks } = await fetchFrontSub(frontSub, frontLimit, echForce);
      if (!front.length) throw new Error("front subscription returned no nodes");

      let body;
      if (format === "links") {
        body = b64encodeText(rawLinks.join("\n"));
      } else if (format === "singbox") {
        body = JSON.stringify(buildSingbox(front), null, 2);
      } else {
        const homeLimit = parseInt(url.searchParams.get("home_limit") || env.HOME_LIMIT || "40");
        const homeTop = parseInt(url.searchParams.get("home_top") || env.HOME_TOP || "12");
        const ccParam = (url.searchParams.get("countries") || env.COUNTRIES || DEFAULT_COUNTRIES).trim();
        const countries = /^all$/i.test(ccParam) ? [] : ccParam.split(",").map((s) => s.trim().toUpperCase()).filter(Boolean);
        const { nodes: homes, shared, top } = await fetchHomes(homeLimit, countries, homeTop);
        if (!homes.length) throw new Error("relay list temporarily unavailable");
        body = buildYaml(front, homes, shared, top);
      }

      // keep a last-good copy for fallback
      const stored = new Response(body, {
        headers: { "Content-Type": meta.contentType, "Cache-Control": "public, max-age=604800" },
      });
      ctx.waitUntil(cache.put(cacheKey, stored));
      return new Response(body, {
        headers: {
          "Content-Type": meta.contentType,
          "Content-Disposition": `attachment; filename="${meta.filename}"`,
          "Profile-Update-Interval": "24",
          "Cache-Control": "no-store",
        },
      });
    } catch (e) {
      // fallback: serve the last good build of this same format if we have one
      const hit = await cache.match(cacheKey);
      if (hit) {
        const body = await hit.text();
        return new Response(body, {
          headers: {
            "Content-Type": hit.headers.get("Content-Type") || meta.contentType,
            "Content-Disposition": `attachment; filename="${meta.filename}"`,
            "Profile-Update-Interval": "24",
            "Cache-Control": "no-store",
            "X-Fallback": "last-good",
          },
        });
      }
      return new Response("build failed: " + (e && e.message ? e.message : String(e)), { status: 502 });
    }
  },
};
