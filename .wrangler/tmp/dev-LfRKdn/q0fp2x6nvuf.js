var __defProp = Object.defineProperty;
var __name = (target, value) => __defProp(target, "name", { value, configurable: true });

// .wrangler/tmp/pages-DroOk9/functionsWorker-0.3820367741455204.mjs
var __defProp2 = Object.defineProperty;
var __name2 = /* @__PURE__ */ __name((target, value) => __defProp2(target, "name", { value, configurable: true }), "__name");
function b64Decode(str) {
  try {
    const padding2 = "=".repeat((4 - str.length % 4) % 4);
    const base64 = str.replace(/-/g, "+").replace(/_/g, "/") + padding2;
    return decodeURIComponent(
      atob(base64).split("").map((c) => "%" + ("00" + c.charCodeAt(0).toString(16)).slice(-2)).join("")
    );
  } catch (e) {
    try {
      return atob(str + padding);
    } catch {
      return str;
    }
  }
}
__name(b64Decode, "b64Decode");
__name2(b64Decode, "b64Decode");
function parseUrlParams(url) {
  const params = {};
  const idx = url.indexOf("?");
  if (idx === -1) return params;
  let search = url.slice(idx + 1);
  const hashIdx = search.indexOf("#");
  if (hashIdx !== -1) search = search.slice(0, hashIdx);
  for (const part of search.split("&")) {
    const [k, v] = part.split("=");
    if (k) params[decodeURIComponent(k)] = v ? decodeURIComponent(v) : "";
  }
  return params;
}
__name(parseUrlParams, "parseUrlParams");
__name2(parseUrlParams, "parseUrlParams");
function isBase64(str) {
  if (!str || str.length < 4) return false;
  const base64Regex = /^[A-Za-z0-9+/\-_]*={0,2}$/;
  return base64Regex.test(str) && str.length % 4 === 0;
}
__name(isBase64, "isBase64");
__name2(isBase64, "isBase64");
function safeDecode(uri) {
  try {
    return decodeURIComponent(uri);
  } catch {
    return uri;
  }
}
__name(safeDecode, "safeDecode");
__name2(safeDecode, "safeDecode");
function parseSS(link) {
  try {
    const url = new URL(link);
    const params = parseUrlParams(link);
    let name = safeDecode(url.hash.slice(1)) || "SS Node";
    let server = url.hostname;
    let port = parseInt(url.port, 10);
    let method, password;
    const userInfo = url.username;
    if (userInfo.includes(":")) {
      method = userInfo;
      password = url.password;
    } else {
      const decoded = b64Decode(userInfo);
      const idx = decoded.indexOf(":");
      if (idx > -1) {
        method = decoded.slice(0, idx);
        password = decoded.slice(idx + 1);
      } else {
        return null;
      }
    }
    if (!server || !port || !method || !password) return null;
    return {
      name,
      type: "ss",
      server,
      port,
      cipher: method,
      password,
      udp: true,
      plugin: params.plugin || void 0,
      "plugin-opts": params.plugin === "obfs" ? { mode: params["plugin-opts"]?.mode || "tls", host: params["plugin-opts"]?.host || "" } : void 0
    };
  } catch {
    return null;
  }
}
__name(parseSS, "parseSS");
__name2(parseSS, "parseSS");
function parseSSR(link) {
  try {
    const body = link.slice(6);
    const decoded = b64Decode(body);
    const qIdx = decoded.indexOf("/?");
    const mainPart = qIdx > -1 ? decoded.slice(0, qIdx) : decoded;
    const params = qIdx > -1 ? parseUrlParams(decoded.slice(qIdx)) : {};
    const parts = mainPart.split(":");
    if (parts.length < 6) return null;
    const server = parts[0];
    const port = parseInt(parts[1], 10);
    const protocol = parts[2];
    const method = parts[3];
    const obfs = parts[4];
    const password = b64Decode(parts[5]);
    const name = b64Decode(params.remarks || "") || "SSR Node";
    const obfsparam = b64Decode(params.obfsparam || "");
    const protoparam = b64Decode(params.protoparam || "");
    if (!server || !port || !method || !password) return null;
    const node = {
      name,
      type: "ss",
      server,
      port,
      cipher: method,
      password,
      udp: true
    };
    if (obfs && obfs !== "plain") {
      node.plugin = "obfs";
      node["plugin-opts"] = {
        mode: obfs === "tls1.2_ticket_auth" ? "tls" : "http",
        host: obfsparam || ""
      };
    }
    return node;
  } catch {
    return null;
  }
}
__name(parseSSR, "parseSSR");
__name2(parseSSR, "parseSSR");
function parseVmess(link) {
  try {
    const body = link.slice(8);
    const jsonStr = b64Decode(body);
    const obj = JSON.parse(jsonStr);
    const node = {
      name: obj.ps || obj.remark || "VMess Node",
      type: "vmess",
      server: obj.add || obj.host || "",
      port: parseInt(obj.port, 10),
      uuid: obj.id || obj.uuid || "",
      alterId: parseInt(obj.aid || obj.alterId || 0, 10),
      cipher: obj.scy || obj.cipher || "auto",
      tls: obj.tls === "tls" || obj.tls === true || obj.sni ? true : false,
      "skip-cert-verify": obj.verify_cert === false || obj.allowInsecure === true ? true : false,
      servername: obj.sni || obj.host || void 0,
      udp: true
    };
    const net = obj.net || obj.network || "tcp";
    if (net === "ws" || net === "websocket") {
      node.network = "ws";
      node["ws-opts"] = {
        path: obj.path || "/",
        headers: { Host: obj.host || obj.add || "" }
      };
    } else if (net === "h2") {
      node.network = "h2";
      node["h2-opts"] = {
        path: obj.path || "/",
        host: obj.host ? [obj.host] : [obj.add]
      };
    } else if (net === "grpc") {
      node.network = "grpc";
      node["grpc-opts"] = {
        "grpc-service-name": obj.path || obj.serviceName || ""
      };
    } else if (net === "xhttp") {
      node.network = "xhttp";
      node["xhttp-opts"] = {
        mode: obj.mode || "auto",
        path: obj.path || "/",
        headers: { Host: obj.host || obj.add || "" }
      };
    }
    if (obj.v && obj.v === "2") {
    }
    if (!node.server || !node.port || !node.uuid) return null;
    return node;
  } catch {
    return null;
  }
}
__name(parseVmess, "parseVmess");
__name2(parseVmess, "parseVmess");
function parseTrojan(link) {
  try {
    const url = new URL(link);
    const params = parseUrlParams(link);
    const name = safeDecode(url.hash.slice(1)) || "Trojan Node";
    const node = {
      name,
      type: "trojan",
      server: url.hostname,
      port: parseInt(url.port, 10) || 443,
      password: decodeURIComponent(url.username || url.password || ""),
      sni: params.sni || params.peer || void 0,
      "skip-cert-verify": params.allowInsecure === "1" || params.allowInsecure === "true" ? true : false,
      udp: true
    };
    if (params.type === "ws" || params.type === "websocket") {
      node.network = "ws";
      node["ws-opts"] = {
        path: params.path || "/",
        headers: { Host: params.host || params.sni || node.server }
      };
    } else if (params.type === "grpc") {
      node.network = "grpc";
      node["grpc-opts"] = {
        "grpc-service-name": params.serviceName || params.path || ""
      };
    } else if (params.type === "xhttp") {
      node.network = "xhttp";
      node["xhttp-opts"] = {
        mode: params.mode || "auto",
        path: params.path || "/",
        headers: { Host: params.host || params.sni || node.server }
      };
    }
    if (!node.server || !node.port || !node.password) return null;
    return node;
  } catch {
    return null;
  }
}
__name(parseTrojan, "parseTrojan");
__name2(parseTrojan, "parseTrojan");
function parseVless(link) {
  try {
    const url = new URL(link);
    const params = parseUrlParams(link);
    const name = safeDecode(url.hash.slice(1)) || "VLESS Node";
    const node = {
      name,
      type: "vless",
      server: url.hostname,
      port: parseInt(url.port, 10) || 443,
      uuid: decodeURIComponent(url.username || ""),
      tls: params.security === "tls" || params.security === "xtls" || params.tls === "true" ? true : false,
      "skip-cert-verify": params.allowInsecure === "1" || params.allowInsecure === "true" ? true : false,
      servername: params.sni || params.peer || void 0,
      udp: true
    };
    const netType = params.type || "tcp";
    if (netType === "ws" || netType === "websocket") {
      node.network = "ws";
      node["ws-opts"] = {
        path: params.path || "/",
        headers: { Host: params.host || params.sni || node.server }
      };
    } else if (netType === "grpc") {
      node.network = "grpc";
      node["grpc-opts"] = {
        "grpc-service-name": params.serviceName || params.path || ""
      };
    } else if (netType === "h2") {
      node.network = "h2";
      node["h2-opts"] = {
        path: params.path || "/",
        host: params.host ? [params.host] : [node.server]
      };
    } else if (netType === "xhttp") {
      node.network = "xhttp";
      node["xhttp-opts"] = {
        mode: params.mode || "auto",
        path: params.path || "/",
        headers: { Host: params.host || params.sni || node.server }
      };
    }
    if (params.flow) {
      node.flow = params.flow;
    }
    if (!node.server || !node.port || !node.uuid) return null;
    return node;
  } catch {
    return null;
  }
}
__name(parseVless, "parseVless");
__name2(parseVless, "parseVless");
function parseHysteria(link) {
  try {
    const url = new URL(link);
    const params = parseUrlParams(link);
    const name = safeDecode(url.hash.slice(1)) || "Hysteria Node";
    const node = {
      name,
      type: "hysteria",
      server: url.hostname,
      port: parseInt(url.port, 10) || 443,
      auth_str: params.auth || params.password || void 0,
      obfs: params.obfsParam || void 0,
      protocol: params.protocol || "udp",
      up: params.upmbps || params.up || "50",
      down: params.downmbps || params.down || "100",
      "skip-cert-verify": params.allowInsecure === "1" || params.allowInsecure === "true" ? true : false,
      sni: params.peer || params.sni || void 0,
      udp: true
    };
    if (!node.server || !node.port) return null;
    return node;
  } catch {
    return null;
  }
}
__name(parseHysteria, "parseHysteria");
__name2(parseHysteria, "parseHysteria");
function parseHysteria2(link) {
  try {
    const clean = link.replace(/^hy2:\/\//, "hysteria2://");
    const url = new URL(clean);
    const params = parseUrlParams(clean);
    const name = safeDecode(url.hash.slice(1)) || "Hysteria2 Node";
    const node = {
      name,
      type: "hysteria2",
      server: url.hostname,
      port: parseInt(url.port, 10) || 443,
      password: decodeURIComponent(url.username || url.password || ""),
      "skip-cert-verify": params.allowInsecure === "1" || params.allowInsecure === "true" ? true : false,
      sni: params.sni || params.peer || void 0,
      udp: true
    };
    if (params.obfs && params.obfs !== "none") {
      node.obfs = params.obfs;
      if (params["obfs-password"]) {
        node["obfs-password"] = params["obfs-password"];
      }
    }
    if (!node.server || !node.port || !node.password) return null;
    return node;
  } catch {
    return null;
  }
}
__name(parseHysteria2, "parseHysteria2");
__name2(parseHysteria2, "parseHysteria2");
function parseLink(link) {
  link = link.trim();
  if (!link) return null;
  if (link.startsWith("ss://")) return parseSS(link);
  if (link.startsWith("ssr://")) return parseSSR(link);
  if (link.startsWith("vmess://")) return parseVmess(link);
  if (link.startsWith("trojan://")) return parseTrojan(link);
  if (link.startsWith("vless://")) return parseVless(link);
  if (link.startsWith("hysteria://")) return parseHysteria(link);
  if (link.startsWith("hysteria2://") || link.startsWith("hy2://")) return parseHysteria2(link);
  return null;
}
__name(parseLink, "parseLink");
__name2(parseLink, "parseLink");
function parseSubscription(content) {
  const nodes = [];
  let text = content.trim();
  if (isBase64(text)) {
    try {
      text = b64Decode(text);
    } catch {
    }
  }
  const lines = text.split(/\r?\n/).filter((l) => l.trim());
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    let link = trimmed;
    if (isBase64(trimmed) && !trimmed.includes("://")) {
      try {
        link = b64Decode(trimmed);
      } catch {
      }
    }
    if (isBase64(trimmed) && !trimmed.includes("://")) {
      try {
        const decoded = b64Decode(trimmed);
        if (decoded.includes("://")) {
          const innerLines = decoded.split(/\r?\n/).filter((l) => l.trim());
          for (const inner of innerLines) {
            const node2 = parseLink(inner.trim());
            if (node2) nodes.push(node2);
          }
          continue;
        }
      } catch {
      }
    }
    const node = parseLink(link);
    if (node) nodes.push(node);
  }
  return nodes;
}
__name(parseSubscription, "parseSubscription");
__name2(parseSubscription, "parseSubscription");
async function generateYAML(nodes, options = {}) {
  const indent = "  ";
  let yaml = "# Clash \u914D\u7F6E\u6587\u4EF6\n";
  yaml += "# Generated by Sub2Meta\n";
  yaml += "# https://github.com/yourname/sub2meta\n\n";
  yaml += "mixed-port: 7890\n";
  yaml += "allow-lan: true\n";
  yaml += 'bind-address: "*"\n';
  yaml += "mode: rule\n";
  yaml += "log-level: info\n";
  yaml += "external-controller: 127.0.0.1:9090\n";
  yaml += "tcp-concurrent: true\n";
  yaml += "enable-process: true\n";
  yaml += "find-process-mode: strict\n";
  yaml += "dns:\n";
  yaml += "  enable: true\n";
  yaml += "  listen: 0.0.0.0:1053\n";
  yaml += "  ipv6: true\n";
  yaml += "  default-nameserver:\n";
  yaml += "    - 223.5.5.5\n";
  yaml += "    - 119.29.29.29\n";
  yaml += "  enhanced-mode: fake-ip\n";
  yaml += "  fake-ip-range: 198.18.0.1/16\n";
  yaml += "  use-hosts: true\n";
  yaml += "  nameserver:\n";
  yaml += "    - https://doh.pub/dns-query\n";
  yaml += "    - https://dns.alidns.com/dns-query\n";
  yaml += "  fallback:\n";
  yaml += "    - https://1.1.1.1/dns-query\n";
  yaml += "    - tls://8.8.8.8:853\n";
  yaml += "  fallback-filter:\n";
  yaml += "    geoip: true\n";
  yaml += "    geoip-code: CN\n";
  yaml += "    geosite:\n";
  yaml += "      - gfw\n";
  yaml += "    ipcidr:\n";
  yaml += "      - 240.0.0.0/4\n\n";
  yaml += "tun:\n";
  yaml += "  enable: true\n";
  yaml += "  stack: system\n";
  yaml += "  dns-hijack:\n";
  yaml += '    - "any:53"\n';
  yaml += "  auto-route: true\n";
  yaml += "  auto-detect-interface: true\n\n";
  yaml += "proxies:\n";
  if (nodes.length === 0) {
    yaml += '  - name: "DIRECT"\n';
    yaml += "    type: direct\n";
    yaml += "    udp: true\n";
  }
  for (const node of nodes) {
    yaml += '  - name: "' + (node.name || "Node").replace(/"/g, '\\"') + '"\n';
    yaml += "    type: " + node.type + "\n";
    yaml += "    server: " + node.server + "\n";
    yaml += "    port: " + node.port + "\n";
    if (node.uuid) {
      yaml += "    uuid: " + node.uuid + "\n";
    }
    if (node.password !== void 0) {
      yaml += '    password: "' + String(node.password).replace(/"/g, '\\"') + '"\n';
    }
    if (node.cipher) {
      yaml += "    cipher: " + node.cipher + "\n";
    }
    if (node.alterId !== void 0) {
      yaml += "    alterId: " + node.alterId + "\n";
    }
    if (node.tls !== void 0) {
      yaml += "    tls: " + node.tls + "\n";
    }
    if (node.sni !== void 0) {
      yaml += "    sni: " + node.sni + "\n";
    }
    if (node.servername !== void 0) {
      yaml += "    servername: " + node.servername + "\n";
    }
    if (node["skip-cert-verify"] !== void 0) {
      yaml += "    skip-cert-verify: " + node["skip-cert-verify"] + "\n";
    }
    if (node.network) {
      yaml += "    network: " + node.network + "\n";
    }
    if (node["ws-opts"]) {
      yaml += "    ws-opts:\n";
      yaml += '      path: "' + (node["ws-opts"].path || "/").replace(/"/g, '\\"') + '"\n';
      if (node["ws-opts"].headers) {
        yaml += "      headers:\n";
        for (const [k, v] of Object.entries(node["ws-opts"].headers)) {
          yaml += "        " + k + ": " + v + "\n";
        }
      }
    }
    if (node["h2-opts"]) {
      yaml += "    h2-opts:\n";
      yaml += "      host:\n";
      for (const h of node["h2-opts"].host || []) {
        yaml += "        - " + h + "\n";
      }
      yaml += '      path: "' + (node["h2-opts"].path || "/").replace(/"/g, '\\"') + '"\n';
    }
    if (node["grpc-opts"]) {
      yaml += "    grpc-opts:\n";
      yaml += '      grpc-service-name: "' + (node["grpc-opts"]["grpc-service-name"] || "").replace(/"/g, '\\"') + '"\n';
    }
    if (node["xhttp-opts"]) {
      yaml += "    xhttp-opts:\n";
      yaml += "      mode: " + (node["xhttp-opts"].mode || "auto") + "\n";
      yaml += '      path: "' + (node["xhttp-opts"].path || "/").replace(/"/g, '\\"') + '"\n';
      if (node["xhttp-opts"].headers) {
        yaml += "      headers:\n";
        for (const [k, v] of Object.entries(node["xhttp-opts"].headers)) {
          yaml += "        " + k + ": " + v + "\n";
        }
      }
    }
    if (node.plugin) {
      yaml += "    plugin: " + node.plugin + "\n";
    }
    if (node["plugin-opts"]) {
      yaml += "    plugin-opts:\n";
      for (const [k, v] of Object.entries(node["plugin-opts"])) {
        if (typeof v === "string") {
          yaml += "      " + k + ': "' + v.replace(/"/g, '\\"') + '"\n';
        } else {
          yaml += "      " + k + ": " + v + "\n";
        }
      }
    }
    if (node.flow) {
      yaml += "    flow: " + node.flow + "\n";
    }
    if (node.auth_str) {
      yaml += '    auth_str: "' + String(node.auth_str).replace(/"/g, '\\"') + '"\n';
    }
    if (node.obfs) {
      yaml += '    obfs: "' + String(node.obfs).replace(/"/g, '\\"') + '"\n';
    }
    if (node["obfs-password"]) {
      yaml += '    obfs-password: "' + String(node["obfs-password"]).replace(/"/g, '\\"') + '"\n';
    }
    if (node.protocol) {
      yaml += "    protocol: " + node.protocol + "\n";
    }
    if (node.up) {
      yaml += "    up: " + node.up + "\n";
    }
    if (node.down) {
      yaml += "    down: " + node.down + "\n";
    }
    yaml += "    client-fingerprint: chrome\n";
    yaml += "    udp: " + (node.udp !== false ? "true" : "false") + "\n";
  }
  const nodeNames = nodes.length > 0 ? nodes.map((n) => '"' + (n.name || "Node").replace(/"/g, '\\"') + '"') : ['"DIRECT"'];
  yaml += "\nproxy-groups:\n";
  yaml += '  - name: "\u9009\u62E9\u8282\u70B9"\n';
  yaml += "    type: select\n";
  yaml += "    proxies:\n";
  yaml += '      - "\u81EA\u52A8\u9009\u62E9"\n';
  yaml += '      - "DIRECT"\n';
  for (const name of nodeNames) {
    yaml += "      - " + name + "\n";
  }
  yaml += '  - name: "\u81EA\u52A8\u9009\u62E9"\n';
  yaml += "    type: url-test\n";
  yaml += '    url: "http://www.gstatic.com/generate_204"\n';
  yaml += "    interval: 300\n";
  yaml += "    tolerance: 50\n";
  yaml += "    proxies:\n";
  for (const name of nodeNames) {
    yaml += "      - " + name + "\n";
  }
  const RULE_SETS = [
    { url: "https://fastly.jsdelivr.net/gh/ACL4SSR/ACL4SSR@master/Clash/Ruleset/GoogleCNProxyIP.list", proxy: "\u9009\u62E9\u8282\u70B9" },
    { url: "https://fastly.jsdelivr.net/gh/ACL4SSR/ACL4SSR@master/Clash/LocalAreaNetwork.list", proxy: "DIRECT" },
    { url: "https://fastly.jsdelivr.net/gh/ACL4SSR/ACL4SSR@master/Clash/UnBan.list", proxy: "DIRECT" },
    { url: "https://fastly.jsdelivr.net/gh/ACL4SSR/ACL4SSR@master/Clash/ChinaDomain.list", proxy: "DIRECT" },
    { url: "https://fastly.jsdelivr.net/gh/ACL4SSR/ACL4SSR@master/Clash/ChinaMedia.list", proxy: "DIRECT" },
    { url: "https://fastly.jsdelivr.net/gh/ACL4SSR/ACL4SSR@master/Clash/BanAD.list", proxy: "REJECT" },
    { url: "https://fastly.jsdelivr.net/gh/ACL4SSR/ACL4SSR@master/Clash/BanProgramAD.list", proxy: "REJECT" },
    { url: "https://fastly.jsdelivr.net/gh/ACL4SSR/ACL4SSR@master/Clash/ChinaCompanyIp.list", proxy: "DIRECT" },
    { url: "https://fastly.jsdelivr.net/gh/ACL4SSR/ACL4SSR@master/Clash/ChinaIp.list", proxy: "DIRECT" }
  ];
  const ruleLines = [
    "  - DOMAIN-SUFFIX,xn--ngstr-lra8j.com,\u9009\u62E9\u8282\u70B9",
    "  - DOMAIN-SUFFIX,services.googleapis.cn,\u9009\u62E9\u8282\u70B9"
  ];
  const ruleResults = await Promise.all(RULE_SETS.map(async (rs) => {
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 8e3);
      const resp = await fetch(rs.url, {
        headers: { "User-Agent": "ClashForWindows/0.20.39" },
        signal: controller.signal
      });
      clearTimeout(timer);
      if (resp.ok) {
        const text = await resp.text();
        return text.split("\n").map((l) => l.trim()).filter((l) => l && !l.startsWith("#") && !l.startsWith("//")).map((l) => "  - " + l + "," + rs.proxy);
      }
    } catch (e) {
    }
    return [];
  }));
  for (const lines of ruleResults) {
    ruleLines.push(...lines);
  }
  ruleLines.push("  - GEOIP,CN,DIRECT,no-resolve");
  ruleLines.push("  - MATCH,\u9009\u62E9\u8282\u70B9");
  yaml += "\nrules:\n";
  yaml += ruleLines.join("\n") + "\n";
  return yaml;
}
__name(generateYAML, "generateYAML");
__name2(generateYAML, "generateYAML");
function corsHeaders() {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Access-Control-Max-Age": "86400"
  };
}
__name(corsHeaders, "corsHeaders");
__name2(corsHeaders, "corsHeaders");
async function onRequest(context) {
  const { request } = context;
  const url = new URL(request.url);
  if (request.method === "OPTIONS") {
    return new Response(null, {
      status: 204,
      headers: corsHeaders()
    });
  }
  const path = url.pathname;
  if (path === "/health") {
    return new Response(JSON.stringify({ status: "ok" }), {
      headers: { ...corsHeaders(), "Content-Type": "application/json" }
    });
  }
  if (path === "/convert") {
    let body = {};
    try {
      if (request.method === "POST") {
        body = await request.json();
      } else {
        const subUrl2 = url.searchParams.get("url");
        if (subUrl2) body.url = subUrl2;
        const content2 = url.searchParams.get("content");
        if (content2) body.content = content2;
      }
    } catch {
      body = {};
    }
    const { url: subUrl, content: rawContent } = body;
    let content = rawContent || "";
    if (subUrl && !content) {
      try {
        const resp = await fetch(subUrl, {
          headers: {
            "User-Agent": "ClashForWindows/0.20.39"
          }
        });
        if (!resp.ok) {
          return new Response(JSON.stringify({ error: "Failed to fetch subscription: " + resp.status }), {
            status: 502,
            headers: { ...corsHeaders(), "Content-Type": "application/json" }
          });
        }
        content = await resp.text();
      } catch (err) {
        return new Response(JSON.stringify({ error: "Failed to fetch subscription: " + err.message }), {
          status: 502,
          headers: { ...corsHeaders(), "Content-Type": "application/json" }
        });
      }
    }
    if (!content || !content.trim()) {
      return new Response(JSON.stringify({ error: "No content provided" }), {
        status: 400,
        headers: { ...corsHeaders(), "Content-Type": "application/json" }
      });
    }
    const nodes = parseSubscription(content);
    const yaml = await generateYAML(nodes);
    return new Response(yaml, {
      headers: {
        ...corsHeaders(),
        "Content-Type": "text/yaml; charset=utf-8",
        "Content-Disposition": 'attachment; filename="sub2meta.yaml"'
      }
    });
  }
  if (path === "/parse") {
    let body = {};
    try {
      if (request.method === "POST") {
        body = await request.json();
      } else {
        const subUrl2 = url.searchParams.get("url");
        if (subUrl2) body.url = subUrl2;
        const content2 = url.searchParams.get("content");
        if (content2) body.content = content2;
      }
    } catch {
      body = {};
    }
    const { url: subUrl, content: rawContent } = body;
    let content = rawContent || "";
    if (subUrl && !content) {
      try {
        const resp = await fetch(subUrl, {
          headers: { "User-Agent": "ClashForWindows/0.20.39" }
        });
        if (!resp.ok) {
          return new Response(JSON.stringify({ error: "Failed to fetch" }), {
            status: 502,
            headers: { ...corsHeaders(), "Content-Type": "application/json" }
          });
        }
        content = await resp.text();
      } catch (err) {
        return new Response(JSON.stringify({ error: err.message }), {
          status: 502,
          headers: { ...corsHeaders(), "Content-Type": "application/json" }
        });
      }
    }
    if (!content || !content.trim()) {
      return new Response(JSON.stringify({ error: "No content" }), {
        status: 400,
        headers: { ...corsHeaders(), "Content-Type": "application/json" }
      });
    }
    const nodes = parseSubscription(content);
    return new Response(JSON.stringify({ count: nodes.length, nodes }, null, 2), {
      headers: { ...corsHeaders(), "Content-Type": "application/json" }
    });
  }
  return new Response("Not Found", { status: 404 });
}
__name(onRequest, "onRequest");
__name2(onRequest, "onRequest");
var routes = [
  {
    routePath: "/convert",
    mountPath: "/",
    method: "",
    middlewares: [],
    modules: [onRequest]
  }
];
function lexer(str) {
  var tokens = [];
  var i = 0;
  while (i < str.length) {
    var char = str[i];
    if (char === "*" || char === "+" || char === "?") {
      tokens.push({ type: "MODIFIER", index: i, value: str[i++] });
      continue;
    }
    if (char === "\\") {
      tokens.push({ type: "ESCAPED_CHAR", index: i++, value: str[i++] });
      continue;
    }
    if (char === "{") {
      tokens.push({ type: "OPEN", index: i, value: str[i++] });
      continue;
    }
    if (char === "}") {
      tokens.push({ type: "CLOSE", index: i, value: str[i++] });
      continue;
    }
    if (char === ":") {
      var name = "";
      var j = i + 1;
      while (j < str.length) {
        var code = str.charCodeAt(j);
        if (
          // `0-9`
          code >= 48 && code <= 57 || // `A-Z`
          code >= 65 && code <= 90 || // `a-z`
          code >= 97 && code <= 122 || // `_`
          code === 95
        ) {
          name += str[j++];
          continue;
        }
        break;
      }
      if (!name)
        throw new TypeError("Missing parameter name at ".concat(i));
      tokens.push({ type: "NAME", index: i, value: name });
      i = j;
      continue;
    }
    if (char === "(") {
      var count = 1;
      var pattern = "";
      var j = i + 1;
      if (str[j] === "?") {
        throw new TypeError('Pattern cannot start with "?" at '.concat(j));
      }
      while (j < str.length) {
        if (str[j] === "\\") {
          pattern += str[j++] + str[j++];
          continue;
        }
        if (str[j] === ")") {
          count--;
          if (count === 0) {
            j++;
            break;
          }
        } else if (str[j] === "(") {
          count++;
          if (str[j + 1] !== "?") {
            throw new TypeError("Capturing groups are not allowed at ".concat(j));
          }
        }
        pattern += str[j++];
      }
      if (count)
        throw new TypeError("Unbalanced pattern at ".concat(i));
      if (!pattern)
        throw new TypeError("Missing pattern at ".concat(i));
      tokens.push({ type: "PATTERN", index: i, value: pattern });
      i = j;
      continue;
    }
    tokens.push({ type: "CHAR", index: i, value: str[i++] });
  }
  tokens.push({ type: "END", index: i, value: "" });
  return tokens;
}
__name(lexer, "lexer");
__name2(lexer, "lexer");
function parse(str, options) {
  if (options === void 0) {
    options = {};
  }
  var tokens = lexer(str);
  var _a = options.prefixes, prefixes = _a === void 0 ? "./" : _a, _b = options.delimiter, delimiter = _b === void 0 ? "/#?" : _b;
  var result = [];
  var key = 0;
  var i = 0;
  var path = "";
  var tryConsume = /* @__PURE__ */ __name2(function(type) {
    if (i < tokens.length && tokens[i].type === type)
      return tokens[i++].value;
  }, "tryConsume");
  var mustConsume = /* @__PURE__ */ __name2(function(type) {
    var value2 = tryConsume(type);
    if (value2 !== void 0)
      return value2;
    var _a2 = tokens[i], nextType = _a2.type, index = _a2.index;
    throw new TypeError("Unexpected ".concat(nextType, " at ").concat(index, ", expected ").concat(type));
  }, "mustConsume");
  var consumeText = /* @__PURE__ */ __name2(function() {
    var result2 = "";
    var value2;
    while (value2 = tryConsume("CHAR") || tryConsume("ESCAPED_CHAR")) {
      result2 += value2;
    }
    return result2;
  }, "consumeText");
  var isSafe = /* @__PURE__ */ __name2(function(value2) {
    for (var _i = 0, delimiter_1 = delimiter; _i < delimiter_1.length; _i++) {
      var char2 = delimiter_1[_i];
      if (value2.indexOf(char2) > -1)
        return true;
    }
    return false;
  }, "isSafe");
  var safePattern = /* @__PURE__ */ __name2(function(prefix2) {
    var prev = result[result.length - 1];
    var prevText = prefix2 || (prev && typeof prev === "string" ? prev : "");
    if (prev && !prevText) {
      throw new TypeError('Must have text between two parameters, missing text after "'.concat(prev.name, '"'));
    }
    if (!prevText || isSafe(prevText))
      return "[^".concat(escapeString(delimiter), "]+?");
    return "(?:(?!".concat(escapeString(prevText), ")[^").concat(escapeString(delimiter), "])+?");
  }, "safePattern");
  while (i < tokens.length) {
    var char = tryConsume("CHAR");
    var name = tryConsume("NAME");
    var pattern = tryConsume("PATTERN");
    if (name || pattern) {
      var prefix = char || "";
      if (prefixes.indexOf(prefix) === -1) {
        path += prefix;
        prefix = "";
      }
      if (path) {
        result.push(path);
        path = "";
      }
      result.push({
        name: name || key++,
        prefix,
        suffix: "",
        pattern: pattern || safePattern(prefix),
        modifier: tryConsume("MODIFIER") || ""
      });
      continue;
    }
    var value = char || tryConsume("ESCAPED_CHAR");
    if (value) {
      path += value;
      continue;
    }
    if (path) {
      result.push(path);
      path = "";
    }
    var open = tryConsume("OPEN");
    if (open) {
      var prefix = consumeText();
      var name_1 = tryConsume("NAME") || "";
      var pattern_1 = tryConsume("PATTERN") || "";
      var suffix = consumeText();
      mustConsume("CLOSE");
      result.push({
        name: name_1 || (pattern_1 ? key++ : ""),
        pattern: name_1 && !pattern_1 ? safePattern(prefix) : pattern_1,
        prefix,
        suffix,
        modifier: tryConsume("MODIFIER") || ""
      });
      continue;
    }
    mustConsume("END");
  }
  return result;
}
__name(parse, "parse");
__name2(parse, "parse");
function match(str, options) {
  var keys = [];
  var re = pathToRegexp(str, keys, options);
  return regexpToFunction(re, keys, options);
}
__name(match, "match");
__name2(match, "match");
function regexpToFunction(re, keys, options) {
  if (options === void 0) {
    options = {};
  }
  var _a = options.decode, decode = _a === void 0 ? function(x) {
    return x;
  } : _a;
  return function(pathname) {
    var m = re.exec(pathname);
    if (!m)
      return false;
    var path = m[0], index = m.index;
    var params = /* @__PURE__ */ Object.create(null);
    var _loop_1 = /* @__PURE__ */ __name2(function(i2) {
      if (m[i2] === void 0)
        return "continue";
      var key = keys[i2 - 1];
      if (key.modifier === "*" || key.modifier === "+") {
        params[key.name] = m[i2].split(key.prefix + key.suffix).map(function(value) {
          return decode(value, key);
        });
      } else {
        params[key.name] = decode(m[i2], key);
      }
    }, "_loop_1");
    for (var i = 1; i < m.length; i++) {
      _loop_1(i);
    }
    return { path, index, params };
  };
}
__name(regexpToFunction, "regexpToFunction");
__name2(regexpToFunction, "regexpToFunction");
function escapeString(str) {
  return str.replace(/([.+*?=^!:${}()[\]|/\\])/g, "\\$1");
}
__name(escapeString, "escapeString");
__name2(escapeString, "escapeString");
function flags(options) {
  return options && options.sensitive ? "" : "i";
}
__name(flags, "flags");
__name2(flags, "flags");
function regexpToRegexp(path, keys) {
  if (!keys)
    return path;
  var groupsRegex = /\((?:\?<(.*?)>)?(?!\?)/g;
  var index = 0;
  var execResult = groupsRegex.exec(path.source);
  while (execResult) {
    keys.push({
      // Use parenthesized substring match if available, index otherwise
      name: execResult[1] || index++,
      prefix: "",
      suffix: "",
      modifier: "",
      pattern: ""
    });
    execResult = groupsRegex.exec(path.source);
  }
  return path;
}
__name(regexpToRegexp, "regexpToRegexp");
__name2(regexpToRegexp, "regexpToRegexp");
function arrayToRegexp(paths, keys, options) {
  var parts = paths.map(function(path) {
    return pathToRegexp(path, keys, options).source;
  });
  return new RegExp("(?:".concat(parts.join("|"), ")"), flags(options));
}
__name(arrayToRegexp, "arrayToRegexp");
__name2(arrayToRegexp, "arrayToRegexp");
function stringToRegexp(path, keys, options) {
  return tokensToRegexp(parse(path, options), keys, options);
}
__name(stringToRegexp, "stringToRegexp");
__name2(stringToRegexp, "stringToRegexp");
function tokensToRegexp(tokens, keys, options) {
  if (options === void 0) {
    options = {};
  }
  var _a = options.strict, strict = _a === void 0 ? false : _a, _b = options.start, start = _b === void 0 ? true : _b, _c = options.end, end = _c === void 0 ? true : _c, _d = options.encode, encode = _d === void 0 ? function(x) {
    return x;
  } : _d, _e = options.delimiter, delimiter = _e === void 0 ? "/#?" : _e, _f = options.endsWith, endsWith = _f === void 0 ? "" : _f;
  var endsWithRe = "[".concat(escapeString(endsWith), "]|$");
  var delimiterRe = "[".concat(escapeString(delimiter), "]");
  var route = start ? "^" : "";
  for (var _i = 0, tokens_1 = tokens; _i < tokens_1.length; _i++) {
    var token = tokens_1[_i];
    if (typeof token === "string") {
      route += escapeString(encode(token));
    } else {
      var prefix = escapeString(encode(token.prefix));
      var suffix = escapeString(encode(token.suffix));
      if (token.pattern) {
        if (keys)
          keys.push(token);
        if (prefix || suffix) {
          if (token.modifier === "+" || token.modifier === "*") {
            var mod = token.modifier === "*" ? "?" : "";
            route += "(?:".concat(prefix, "((?:").concat(token.pattern, ")(?:").concat(suffix).concat(prefix, "(?:").concat(token.pattern, "))*)").concat(suffix, ")").concat(mod);
          } else {
            route += "(?:".concat(prefix, "(").concat(token.pattern, ")").concat(suffix, ")").concat(token.modifier);
          }
        } else {
          if (token.modifier === "+" || token.modifier === "*") {
            throw new TypeError('Can not repeat "'.concat(token.name, '" without a prefix and suffix'));
          }
          route += "(".concat(token.pattern, ")").concat(token.modifier);
        }
      } else {
        route += "(?:".concat(prefix).concat(suffix, ")").concat(token.modifier);
      }
    }
  }
  if (end) {
    if (!strict)
      route += "".concat(delimiterRe, "?");
    route += !options.endsWith ? "$" : "(?=".concat(endsWithRe, ")");
  } else {
    var endToken = tokens[tokens.length - 1];
    var isEndDelimited = typeof endToken === "string" ? delimiterRe.indexOf(endToken[endToken.length - 1]) > -1 : endToken === void 0;
    if (!strict) {
      route += "(?:".concat(delimiterRe, "(?=").concat(endsWithRe, "))?");
    }
    if (!isEndDelimited) {
      route += "(?=".concat(delimiterRe, "|").concat(endsWithRe, ")");
    }
  }
  return new RegExp(route, flags(options));
}
__name(tokensToRegexp, "tokensToRegexp");
__name2(tokensToRegexp, "tokensToRegexp");
function pathToRegexp(path, keys, options) {
  if (path instanceof RegExp)
    return regexpToRegexp(path, keys);
  if (Array.isArray(path))
    return arrayToRegexp(path, keys, options);
  return stringToRegexp(path, keys, options);
}
__name(pathToRegexp, "pathToRegexp");
__name2(pathToRegexp, "pathToRegexp");
var escapeRegex = /[.+?^${}()|[\]\\]/g;
function* executeRequest(request) {
  const requestPath = new URL(request.url).pathname;
  for (const route of [...routes].reverse()) {
    if (route.method && route.method !== request.method) {
      continue;
    }
    const routeMatcher = match(route.routePath.replace(escapeRegex, "\\$&"), {
      end: false
    });
    const mountMatcher = match(route.mountPath.replace(escapeRegex, "\\$&"), {
      end: false
    });
    const matchResult = routeMatcher(requestPath);
    const mountMatchResult = mountMatcher(requestPath);
    if (matchResult && mountMatchResult) {
      for (const handler of route.middlewares.flat()) {
        yield {
          handler,
          params: matchResult.params,
          path: mountMatchResult.path
        };
      }
    }
  }
  for (const route of routes) {
    if (route.method && route.method !== request.method) {
      continue;
    }
    const routeMatcher = match(route.routePath.replace(escapeRegex, "\\$&"), {
      end: true
    });
    const mountMatcher = match(route.mountPath.replace(escapeRegex, "\\$&"), {
      end: false
    });
    const matchResult = routeMatcher(requestPath);
    const mountMatchResult = mountMatcher(requestPath);
    if (matchResult && mountMatchResult && route.modules.length) {
      for (const handler of route.modules.flat()) {
        yield {
          handler,
          params: matchResult.params,
          path: matchResult.path
        };
      }
      break;
    }
  }
}
__name(executeRequest, "executeRequest");
__name2(executeRequest, "executeRequest");
var pages_template_worker_default = {
  async fetch(originalRequest, env, workerContext) {
    let request = originalRequest;
    const handlerIterator = executeRequest(request);
    let data = {};
    let isFailOpen = false;
    const next = /* @__PURE__ */ __name2(async (input, init) => {
      if (input !== void 0) {
        let url = input;
        if (typeof input === "string") {
          url = new URL(input, request.url).toString();
        }
        request = new Request(url, init);
      }
      const result = handlerIterator.next();
      if (result.done === false) {
        const { handler, params, path } = result.value;
        const context = {
          request: new Request(request.clone()),
          functionPath: path,
          next,
          params,
          get data() {
            return data;
          },
          set data(value) {
            if (typeof value !== "object" || value === null) {
              throw new Error("context.data must be an object");
            }
            data = value;
          },
          env,
          waitUntil: workerContext.waitUntil.bind(workerContext),
          passThroughOnException: /* @__PURE__ */ __name2(() => {
            isFailOpen = true;
          }, "passThroughOnException")
        };
        const response = await handler(context);
        if (!(response instanceof Response)) {
          throw new Error("Your Pages function should return a Response");
        }
        return cloneResponse(response);
      } else if ("ASSETS") {
        const response = await env["ASSETS"].fetch(request);
        return cloneResponse(response);
      } else {
        const response = await fetch(request);
        return cloneResponse(response);
      }
    }, "next");
    try {
      return await next();
    } catch (error) {
      if (isFailOpen) {
        const response = await env["ASSETS"].fetch(request);
        return cloneResponse(response);
      }
      throw error;
    }
  }
};
var cloneResponse = /* @__PURE__ */ __name2((response) => (
  // https://fetch.spec.whatwg.org/#null-body-status
  new Response(
    [101, 204, 205, 304].includes(response.status) ? null : response.body,
    response
  )
), "cloneResponse");
var drainBody = /* @__PURE__ */ __name2(async (request, env, _ctx, middlewareCtx) => {
  try {
    return await middlewareCtx.next(request, env);
  } finally {
    try {
      if (request.body !== null && !request.bodyUsed) {
        const reader = request.body.getReader();
        while (!(await reader.read()).done) {
        }
      }
    } catch (e) {
      console.error("Failed to drain the unused request body.", e);
    }
  }
}, "drainBody");
var middleware_ensure_req_body_drained_default = drainBody;
function reduceError(e) {
  return {
    name: e?.name,
    message: e?.message ?? String(e),
    stack: e?.stack,
    cause: e?.cause === void 0 ? void 0 : reduceError(e.cause)
  };
}
__name(reduceError, "reduceError");
__name2(reduceError, "reduceError");
var jsonError = /* @__PURE__ */ __name2(async (request, env, _ctx, middlewareCtx) => {
  try {
    return await middlewareCtx.next(request, env);
  } catch (e) {
    const error = reduceError(e);
    return Response.json(error, {
      status: 500,
      headers: { "MF-Experimental-Error-Stack": "true" }
    });
  }
}, "jsonError");
var middleware_miniflare3_json_error_default = jsonError;
var __INTERNAL_WRANGLER_MIDDLEWARE__ = [
  middleware_ensure_req_body_drained_default,
  middleware_miniflare3_json_error_default
];
var middleware_insertion_facade_default = pages_template_worker_default;
var __facade_middleware__ = [];
function __facade_register__(...args) {
  __facade_middleware__.push(...args.flat());
}
__name(__facade_register__, "__facade_register__");
__name2(__facade_register__, "__facade_register__");
function __facade_invokeChain__(request, env, ctx, dispatch, middlewareChain) {
  const [head, ...tail] = middlewareChain;
  const middlewareCtx = {
    dispatch,
    next(newRequest, newEnv) {
      return __facade_invokeChain__(newRequest, newEnv, ctx, dispatch, tail);
    }
  };
  return head(request, env, ctx, middlewareCtx);
}
__name(__facade_invokeChain__, "__facade_invokeChain__");
__name2(__facade_invokeChain__, "__facade_invokeChain__");
function __facade_invoke__(request, env, ctx, dispatch, finalMiddleware) {
  return __facade_invokeChain__(request, env, ctx, dispatch, [
    ...__facade_middleware__,
    finalMiddleware
  ]);
}
__name(__facade_invoke__, "__facade_invoke__");
__name2(__facade_invoke__, "__facade_invoke__");
var __Facade_ScheduledController__ = class ___Facade_ScheduledController__ {
  static {
    __name(this, "___Facade_ScheduledController__");
  }
  constructor(scheduledTime, cron, noRetry) {
    this.scheduledTime = scheduledTime;
    this.cron = cron;
    this.#noRetry = noRetry;
  }
  static {
    __name2(this, "__Facade_ScheduledController__");
  }
  #noRetry;
  noRetry() {
    if (!(this instanceof ___Facade_ScheduledController__)) {
      throw new TypeError("Illegal invocation");
    }
    this.#noRetry();
  }
};
function wrapExportedHandler(worker) {
  if (__INTERNAL_WRANGLER_MIDDLEWARE__ === void 0 || __INTERNAL_WRANGLER_MIDDLEWARE__.length === 0) {
    return worker;
  }
  for (const middleware of __INTERNAL_WRANGLER_MIDDLEWARE__) {
    __facade_register__(middleware);
  }
  const fetchDispatcher = /* @__PURE__ */ __name2(function(request, env, ctx) {
    if (worker.fetch === void 0) {
      throw new Error("Handler does not export a fetch() function.");
    }
    return worker.fetch(request, env, ctx);
  }, "fetchDispatcher");
  return {
    ...worker,
    fetch(request, env, ctx) {
      const dispatcher = /* @__PURE__ */ __name2(function(type, init) {
        if (type === "scheduled" && worker.scheduled !== void 0) {
          const controller = new __Facade_ScheduledController__(
            Date.now(),
            init.cron ?? "",
            () => {
            }
          );
          return worker.scheduled(controller, env, ctx);
        }
      }, "dispatcher");
      return __facade_invoke__(request, env, ctx, dispatcher, fetchDispatcher);
    }
  };
}
__name(wrapExportedHandler, "wrapExportedHandler");
__name2(wrapExportedHandler, "wrapExportedHandler");
function wrapWorkerEntrypoint(klass) {
  if (__INTERNAL_WRANGLER_MIDDLEWARE__ === void 0 || __INTERNAL_WRANGLER_MIDDLEWARE__.length === 0) {
    return klass;
  }
  for (const middleware of __INTERNAL_WRANGLER_MIDDLEWARE__) {
    __facade_register__(middleware);
  }
  return class extends klass {
    #fetchDispatcher = /* @__PURE__ */ __name2((request, env, ctx) => {
      this.env = env;
      this.ctx = ctx;
      if (super.fetch === void 0) {
        throw new Error("Entrypoint class does not define a fetch() function.");
      }
      return super.fetch(request);
    }, "#fetchDispatcher");
    #dispatcher = /* @__PURE__ */ __name2((type, init) => {
      if (type === "scheduled" && super.scheduled !== void 0) {
        const controller = new __Facade_ScheduledController__(
          Date.now(),
          init.cron ?? "",
          () => {
          }
        );
        return super.scheduled(controller);
      }
    }, "#dispatcher");
    fetch(request) {
      return __facade_invoke__(
        request,
        this.env,
        this.ctx,
        this.#dispatcher,
        this.#fetchDispatcher
      );
    }
  };
}
__name(wrapWorkerEntrypoint, "wrapWorkerEntrypoint");
__name2(wrapWorkerEntrypoint, "wrapWorkerEntrypoint");
var WRAPPED_ENTRY;
if (typeof middleware_insertion_facade_default === "object") {
  WRAPPED_ENTRY = wrapExportedHandler(middleware_insertion_facade_default);
} else if (typeof middleware_insertion_facade_default === "function") {
  WRAPPED_ENTRY = wrapWorkerEntrypoint(middleware_insertion_facade_default);
}
var middleware_loader_entry_default = WRAPPED_ENTRY;

// C:/Users/shsan/AppData/Roaming/npm/node_modules/wrangler/templates/pages-dev-util.ts
function isRoutingRuleMatch(pathname, routingRule) {
  if (!pathname) {
    throw new Error("Pathname is undefined.");
  }
  if (!routingRule) {
    throw new Error("Routing rule is undefined.");
  }
  const ruleRegExp = transformRoutingRuleToRegExp(routingRule);
  return pathname.match(ruleRegExp) !== null;
}
__name(isRoutingRuleMatch, "isRoutingRuleMatch");
function transformRoutingRuleToRegExp(rule) {
  let transformedRule;
  if (rule === "/" || rule === "/*") {
    transformedRule = rule;
  } else if (rule.endsWith("/*")) {
    transformedRule = `${rule.substring(0, rule.length - 2)}(/*)?`;
  } else if (rule.endsWith("/")) {
    transformedRule = `${rule.substring(0, rule.length - 1)}(/)?`;
  } else if (rule.endsWith("*")) {
    transformedRule = rule;
  } else {
    transformedRule = `${rule}(/)?`;
  }
  transformedRule = `^${transformedRule.replaceAll(/\./g, "\\.").replaceAll(/\*/g, ".*")}$`;
  return new RegExp(transformedRule);
}
__name(transformRoutingRuleToRegExp, "transformRoutingRuleToRegExp");

// .wrangler/tmp/pages-DroOk9/q0fp2x6nvuf.js
var define_ROUTES_default = {
  version: 1,
  include: ["/convert", "/parse", "/health"],
  exclude: []
};
var routes2 = define_ROUTES_default;
var pages_dev_pipeline_default = {
  fetch(request, env, context) {
    const { pathname } = new URL(request.url);
    for (const exclude of routes2.exclude) {
      if (isRoutingRuleMatch(pathname, exclude)) {
        return env.ASSETS.fetch(request);
      }
    }
    for (const include of routes2.include) {
      if (isRoutingRuleMatch(pathname, include)) {
        const workerAsHandler = middleware_loader_entry_default;
        if (workerAsHandler.fetch === void 0) {
          throw new TypeError("Entry point missing `fetch` handler");
        }
        return workerAsHandler.fetch(request, env, context);
      }
    }
    return env.ASSETS.fetch(request);
  }
};

// C:/Users/shsan/AppData/Roaming/npm/node_modules/wrangler/templates/middleware/middleware-ensure-req-body-drained.ts
var drainBody2 = /* @__PURE__ */ __name(async (request, env, _ctx, middlewareCtx) => {
  try {
    return await middlewareCtx.next(request, env);
  } finally {
    try {
      if (request.body !== null && !request.bodyUsed) {
        const reader = request.body.getReader();
        while (!(await reader.read()).done) {
        }
      }
    } catch (e) {
      console.error("Failed to drain the unused request body.", e);
    }
  }
}, "drainBody");
var middleware_ensure_req_body_drained_default2 = drainBody2;

// C:/Users/shsan/AppData/Roaming/npm/node_modules/wrangler/templates/middleware/middleware-miniflare3-json-error.ts
function reduceError2(e) {
  return {
    name: e?.name,
    message: e?.message ?? String(e),
    stack: e?.stack,
    cause: e?.cause === void 0 ? void 0 : reduceError2(e.cause)
  };
}
__name(reduceError2, "reduceError");
var jsonError2 = /* @__PURE__ */ __name(async (request, env, _ctx, middlewareCtx) => {
  try {
    return await middlewareCtx.next(request, env);
  } catch (e) {
    const error = reduceError2(e);
    return Response.json(error, {
      status: 500,
      headers: { "MF-Experimental-Error-Stack": "true" }
    });
  }
}, "jsonError");
var middleware_miniflare3_json_error_default2 = jsonError2;

// .wrangler/tmp/bundle-EjJe1m/middleware-insertion-facade.js
var __INTERNAL_WRANGLER_MIDDLEWARE__2 = [
  middleware_ensure_req_body_drained_default2,
  middleware_miniflare3_json_error_default2
];
var middleware_insertion_facade_default2 = pages_dev_pipeline_default;

// C:/Users/shsan/AppData/Roaming/npm/node_modules/wrangler/templates/middleware/common.ts
var __facade_middleware__2 = [];
function __facade_register__2(...args) {
  __facade_middleware__2.push(...args.flat());
}
__name(__facade_register__2, "__facade_register__");
function __facade_invokeChain__2(request, env, ctx, dispatch, middlewareChain) {
  const [head, ...tail] = middlewareChain;
  const middlewareCtx = {
    dispatch,
    next(newRequest, newEnv) {
      return __facade_invokeChain__2(newRequest, newEnv, ctx, dispatch, tail);
    }
  };
  return head(request, env, ctx, middlewareCtx);
}
__name(__facade_invokeChain__2, "__facade_invokeChain__");
function __facade_invoke__2(request, env, ctx, dispatch, finalMiddleware) {
  return __facade_invokeChain__2(request, env, ctx, dispatch, [
    ...__facade_middleware__2,
    finalMiddleware
  ]);
}
__name(__facade_invoke__2, "__facade_invoke__");

// .wrangler/tmp/bundle-EjJe1m/middleware-loader.entry.ts
var __Facade_ScheduledController__2 = class ___Facade_ScheduledController__2 {
  constructor(scheduledTime, cron, noRetry) {
    this.scheduledTime = scheduledTime;
    this.cron = cron;
    this.#noRetry = noRetry;
  }
  static {
    __name(this, "__Facade_ScheduledController__");
  }
  #noRetry;
  noRetry() {
    if (!(this instanceof ___Facade_ScheduledController__2)) {
      throw new TypeError("Illegal invocation");
    }
    this.#noRetry();
  }
};
function wrapExportedHandler2(worker) {
  if (__INTERNAL_WRANGLER_MIDDLEWARE__2 === void 0 || __INTERNAL_WRANGLER_MIDDLEWARE__2.length === 0) {
    return worker;
  }
  for (const middleware of __INTERNAL_WRANGLER_MIDDLEWARE__2) {
    __facade_register__2(middleware);
  }
  const fetchDispatcher = /* @__PURE__ */ __name(function(request, env, ctx) {
    if (worker.fetch === void 0) {
      throw new Error("Handler does not export a fetch() function.");
    }
    return worker.fetch(request, env, ctx);
  }, "fetchDispatcher");
  return {
    ...worker,
    fetch(request, env, ctx) {
      const dispatcher = /* @__PURE__ */ __name(function(type, init) {
        if (type === "scheduled" && worker.scheduled !== void 0) {
          const controller = new __Facade_ScheduledController__2(
            Date.now(),
            init.cron ?? "",
            () => {
            }
          );
          return worker.scheduled(controller, env, ctx);
        }
      }, "dispatcher");
      return __facade_invoke__2(request, env, ctx, dispatcher, fetchDispatcher);
    }
  };
}
__name(wrapExportedHandler2, "wrapExportedHandler");
function wrapWorkerEntrypoint2(klass) {
  if (__INTERNAL_WRANGLER_MIDDLEWARE__2 === void 0 || __INTERNAL_WRANGLER_MIDDLEWARE__2.length === 0) {
    return klass;
  }
  for (const middleware of __INTERNAL_WRANGLER_MIDDLEWARE__2) {
    __facade_register__2(middleware);
  }
  return class extends klass {
    #fetchDispatcher = /* @__PURE__ */ __name((request, env, ctx) => {
      this.env = env;
      this.ctx = ctx;
      if (super.fetch === void 0) {
        throw new Error("Entrypoint class does not define a fetch() function.");
      }
      return super.fetch(request);
    }, "#fetchDispatcher");
    #dispatcher = /* @__PURE__ */ __name((type, init) => {
      if (type === "scheduled" && super.scheduled !== void 0) {
        const controller = new __Facade_ScheduledController__2(
          Date.now(),
          init.cron ?? "",
          () => {
          }
        );
        return super.scheduled(controller);
      }
    }, "#dispatcher");
    fetch(request) {
      return __facade_invoke__2(
        request,
        this.env,
        this.ctx,
        this.#dispatcher,
        this.#fetchDispatcher
      );
    }
  };
}
__name(wrapWorkerEntrypoint2, "wrapWorkerEntrypoint");
var WRAPPED_ENTRY2;
if (typeof middleware_insertion_facade_default2 === "object") {
  WRAPPED_ENTRY2 = wrapExportedHandler2(middleware_insertion_facade_default2);
} else if (typeof middleware_insertion_facade_default2 === "function") {
  WRAPPED_ENTRY2 = wrapWorkerEntrypoint2(middleware_insertion_facade_default2);
}
var middleware_loader_entry_default2 = WRAPPED_ENTRY2;
export {
  __INTERNAL_WRANGLER_MIDDLEWARE__2 as __INTERNAL_WRANGLER_MIDDLEWARE__,
  middleware_loader_entry_default2 as default
};
//# sourceMappingURL=q0fp2x6nvuf.js.map
