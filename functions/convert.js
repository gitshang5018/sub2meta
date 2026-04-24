// Clash 订阅转换器 - Cloudflare Pages Function
// 支持 ss/ssr/vmess/trojan/vless/hysteria/hysteria2

// ====== 工具函数 ======

function b64Decode(str) {
  try {
    // 处理 base64url 和 padding
    const padding = '='.repeat((4 - (str.length % 4)) % 4);
    const base64 = str.replace(/-/g, '+').replace(/_/g, '/') + padding;
    return decodeURIComponent(
      atob(base64)
        .split('')
        .map(c => '%' + ('00' + c.charCodeAt(0).toString(16)).slice(-2))
        .join('')
    );
  } catch (e) {
    try {
      return atob(str + padding);
    } catch {
      return str;
    }
  }
}

function b64Encode(str) {
  try {
    return btoa(
      encodeURIComponent(str)
        .split('')
        .map(c => {
          if (c === '%') return '';
          return c;
        })
        .join('')
    );
  } catch {
    return btoa(str);
  }
}

function parseUrlParams(url) {
  const params = {};
  const idx = url.indexOf('?');
  if (idx === -1) return params;
  let search = url.slice(idx + 1);
  const hashIdx = search.indexOf('#');
  if (hashIdx !== -1) search = search.slice(0, hashIdx);
  for (const part of search.split('&')) {
    const [k, v] = part.split('=');
    if (k) params[decodeURIComponent(k)] = v ? decodeURIComponent(v) : '';
  }
  return params;
}

function isBase64(str) {
  if (!str || str.length < 4) return false;
  const base64Regex = /^[A-Za-z0-9+/\-_]*={0,2}$/;
  return base64Regex.test(str) && str.length % 4 === 0;
}

function safeDecode(uri) {
  try {
    return decodeURIComponent(uri);
  } catch {
    return uri;
  }
}

// ====== 节点解析器 ======

function parseSS(link) {
  // ss://method:password@server:port#name
  // ss://BASE64(method:password)@server:port#name
  try {
    const url = new URL(link);
    const params = parseUrlParams(link);
    let name = safeDecode(url.hash.slice(1)) || 'SS Node';
    let server = url.hostname;
    let port = parseInt(url.port, 10);
    let method, password;

    const userInfo = url.username;
    if (userInfo.includes(':')) {
      // 明文
      method = userInfo;
      password = url.password;
    } else {
      // base64
      const decoded = b64Decode(userInfo);
      const idx = decoded.indexOf(':');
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
      type: 'ss',
      server,
      port,
      cipher: method,
      password,
      udp: true,
      plugin: params.plugin || undefined,
      'plugin-opts': params.plugin === 'obfs'
        ? { mode: params['plugin-opts']?.mode || 'tls', host: params['plugin-opts']?.host || '' }
        : undefined
    };
  } catch {
    return null;
  }
}

function parseSSR(link) {
  // ssr://BASE64(server:port:protocol:method:obfs:password_base64/?params_base64)
  try {
    const body = link.slice(6); // 去掉 ssr://
    const decoded = b64Decode(body);
    // server:port:protocol:method:obfs:password_base64/?...
    const qIdx = decoded.indexOf('/?');
    const mainPart = qIdx > -1 ? decoded.slice(0, qIdx) : decoded;
    const params = qIdx > -1 ? parseUrlParams(decoded.slice(qIdx)) : {};

    const parts = mainPart.split(':');
    if (parts.length < 6) return null;

    const server = parts[0];
    const port = parseInt(parts[1], 10);
    const protocol = parts[2];
    const method = parts[3];
    const obfs = parts[4];
    const password = b64Decode(parts[5]);
    const name = b64Decode(params.remarks || '') || 'SSR Node';
    const obfsparam = b64Decode(params.obfsparam || '');
    const protoparam = b64Decode(params.protoparam || '');

    if (!server || !port || !method || !password) return null;

    // SSR 需要转换为 Clash 的 ss + obfs
    const node = {
      name,
      type: 'ss',
      server,
      port,
      cipher: method,
      password,
      udp: true
    };

    if (obfs && obfs !== 'plain') {
      node.plugin = 'obfs';
      node['plugin-opts'] = {
        mode: obfs === 'tls1.2_ticket_auth' ? 'tls' : 'http',
        host: obfsparam || ''
      };
    }

    return node;
  } catch {
    return null;
  }
}

function parseVmess(link) {
  // vmess://BASE64(json)
  try {
    const body = link.slice(8); // 去掉 vmess://
    const jsonStr = b64Decode(body);
    const obj = JSON.parse(jsonStr);

    const node = {
      name: obj.ps || obj.remark || 'VMess Node',
      type: 'vmess',
      server: obj.add || obj.host || '',
      port: parseInt(obj.port, 10),
      uuid: obj.id || obj.uuid || '',
      alterId: parseInt(obj.aid || obj.alterId || 0, 10),
      cipher: obj.scy || obj.cipher || 'auto',
      tls: obj.tls === 'tls' || obj.tls === true || obj.sni ? true : false,
      'skip-cert-verify': obj.verify_cert === false || obj.allowInsecure === true ? true : false,
      servername: obj.sni || obj.host || undefined,
      udp: true
    };

    const net = obj.net || obj.network || 'tcp';
    if (net === 'ws' || net === 'websocket') {
      node.network = 'ws';
      node['ws-opts'] = {
        path: obj.path || '/',
        headers: { Host: obj.host || obj.add || '' }
      };
    } else if (net === 'h2') {
      node.network = 'h2';
      node['h2-opts'] = {
        path: obj.path || '/',
        host: obj.host ? [obj.host] : [obj.add]
      };
    } else if (net === 'grpc') {
      node.network = 'grpc';
      node['grpc-opts'] = {
        'grpc-service-name': obj.path || obj.serviceName || ''
      };
    } else if (net === 'xhttp') {
      node.network = 'xhttp';
      node['xhttp-opts'] = {
        mode: obj.mode || 'auto',
        path: obj.path || '/',
        headers: { Host: obj.host || obj.add || '' }
      };
    }

    if (obj.v && obj.v === '2') {
      // v2rayN 格式
    }

    if (!node.server || !node.port || !node.uuid) return null;
    return node;
  } catch {
    return null;
  }
}

function parseTrojan(link) {
  // trojan://password@server:port?sni=xxx#name
  try {
    const url = new URL(link);
    const params = parseUrlParams(link);
    const name = safeDecode(url.hash.slice(1)) || 'Trojan Node';

    const node = {
      name,
      type: 'trojan',
      server: url.hostname,
      port: parseInt(url.port, 10) || 443,
      password: decodeURIComponent(url.username || url.password || ''),
      sni: params.sni || params.peer || undefined,
      'skip-cert-verify': params.allowInsecure === '1' || params.allowInsecure === 'true' ? true : false,
      udp: true
    };

    if (params.type === 'ws' || params.type === 'websocket') {
      node.network = 'ws';
      node['ws-opts'] = {
        path: params.path || '/',
        headers: { Host: params.host || params.sni || node.server }
      };
    } else if (params.type === 'grpc') {
      node.network = 'grpc';
      node['grpc-opts'] = {
        'grpc-service-name': params.serviceName || params.path || ''
      };
    } else if (params.type === 'xhttp') {
      node.network = 'xhttp';
      node['xhttp-opts'] = {
        mode: params.mode || 'auto',
        path: params.path || '/',
        headers: { Host: params.host || params.sni || node.server }
      };
    }

    if (!node.server || !node.port || !node.password) return null;
    return node;
  } catch {
    return null;
  }
}

function parseVless(link) {
  // vless://uuid@server:port?type=ws&security=tls&sni=xxx#name
  try {
    const url = new URL(link);
    const params = parseUrlParams(link);
    const name = safeDecode(url.hash.slice(1)) || 'VLESS Node';

    // VLESS 在 Clash.Meta / Mihomo 中支持
    const node = {
      name,
      type: 'vless',
      server: url.hostname,
      port: parseInt(url.port, 10) || 443,
      uuid: decodeURIComponent(url.username || ''),
      tls: params.security === 'tls' || params.security === 'xtls' || params.tls === 'true' ? true : false,
      'skip-cert-verify': params.allowInsecure === '1' || params.allowInsecure === 'true' ? true : false,
      servername: params.sni || params.peer || undefined,
      udp: true
    };

    const netType = params.type || 'tcp';
    if (netType === 'ws' || netType === 'websocket') {
      node.network = 'ws';
      node['ws-opts'] = {
        path: params.path || '/',
        headers: { Host: params.host || params.sni || node.server }
      };
    } else if (netType === 'grpc') {
      node.network = 'grpc';
      node['grpc-opts'] = {
        'grpc-service-name': params.serviceName || params.path || ''
      };
    } else if (netType === 'h2') {
      node.network = 'h2';
      node['h2-opts'] = {
        path: params.path || '/',
        host: params.host ? [params.host] : [node.server]
      };
    } else if (netType === 'xhttp') {
      node.network = 'xhttp';
      node['xhttp-opts'] = {
        mode: params.mode || 'auto',
        path: params.path || '/',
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

function parseHysteria(link) {
  // hysteria://server:port?protocol=udp&auth=xxx&peer=sni&upmbps=50&downmbps=100#name
  try {
    const url = new URL(link);
    const params = parseUrlParams(link);
    const name = safeDecode(url.hash.slice(1)) || 'Hysteria Node';

    const node = {
      name,
      type: 'hysteria',
      server: url.hostname,
      port: parseInt(url.port, 10) || 443,
      auth_str: params.auth || params.password || undefined,
      obfs: params.obfsParam || undefined,
      protocol: params.protocol || 'udp',
      up: params.upmbps || params.up || '50',
      down: params.downmbps || params.down || '100',
      'skip-cert-verify': params.allowInsecure === '1' || params.allowInsecure === 'true' ? true : false,
      sni: params.peer || params.sni || undefined,
      udp: true
    };

    if (!node.server || !node.port) return null;
    return node;
  } catch {
    return null;
  }
}

function parseHysteria2(link) {
  // hysteria2://password@server:port?sni=xxx#name
  // hy2://...
  try {
    const clean = link.replace(/^hy2:\/\//, 'hysteria2://');
    const url = new URL(clean);
    const params = parseUrlParams(clean);
    const name = safeDecode(url.hash.slice(1)) || 'Hysteria2 Node';

    const node = {
      name,
      type: 'hysteria2',
      server: url.hostname,
      port: parseInt(url.port, 10) || 443,
      password: decodeURIComponent(url.username || url.password || ''),
      'skip-cert-verify': params.allowInsecure === '1' || params.allowInsecure === 'true' ? true : false,
      sni: params.sni || params.peer || undefined,
      udp: true
    };

    if (params.obfs && params.obfs !== 'none') {
      node.obfs = params.obfs;
      if (params['obfs-password']) {
        node['obfs-password'] = params['obfs-password'];
      }
    }

    if (!node.server || !node.port || !node.password) return null;
    return node;
  } catch {
    return null;
  }
}

// ====== 主解析逻辑 ======

function parseLink(link) {
  link = link.trim();
  if (!link) return null;

  if (link.startsWith('ss://')) return parseSS(link);
  if (link.startsWith('ssr://')) return parseSSR(link);
  if (link.startsWith('vmess://')) return parseVmess(link);
  if (link.startsWith('trojan://')) return parseTrojan(link);
  if (link.startsWith('vless://')) return parseVless(link);
  if (link.startsWith('hysteria://')) return parseHysteria(link);
  if (link.startsWith('hysteria2://') || link.startsWith('hy2://')) return parseHysteria2(link);

  return null;
}

function parseSubscription(content) {
  const nodes = [];
  let text = content.trim();

  // 先尝试 base64 解码
  if (isBase64(text)) {
    try {
      text = b64Decode(text);
    } catch {
      // 不是有效的 base64，保持原样
    }
  }

  // 按行分割
  const lines = text.split(/\r?\n/).filter(l => l.trim());

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;

    // 如果行是 base64，解码后再解析
    let link = trimmed;
    if (isBase64(trimmed) && !trimmed.includes('://')) {
      try {
        link = b64Decode(trimmed);
      } catch {
        // 解码失败，保持原样
      }
    }

    // 可能是多链接拼接在一个 base64 里
    if (isBase64(trimmed) && !trimmed.includes('://')) {
      try {
        const decoded = b64Decode(trimmed);
        if (decoded.includes('://')) {
          const innerLines = decoded.split(/\r?\n/).filter(l => l.trim());
          for (const inner of innerLines) {
            const node = parseLink(inner.trim());
            if (node) nodes.push(node);
          }
          continue;
        }
      } catch {
        // 忽略
      }
    }

    const node = parseLink(link);
    if (node) nodes.push(node);
  }

  return nodes;
}

// ====== YAML 生成 ======

async function generateYAML(nodes, options = {}) {
  const indent = '  ';
  let yaml = '# Clash 配置文件\n';
  yaml += '# Generated by Sub2Meta\n';
  yaml += '# https://github.com/yourname/sub2meta\n\n';

  // Mixed port 和 allow-lan
  yaml += 'mixed-port: 7890\n';
  yaml += 'allow-lan: true\n';
  yaml += 'bind-address: "*"\n';
  yaml += 'mode: rule\n';
  yaml += 'log-level: info\n';
  yaml += 'external-controller: 127.0.0.1:9090\n';
  yaml += 'tcp-concurrent: true\n';
  yaml += 'enable-process: true\n';
  yaml += 'find-process-mode: strict\n';

  // DNS
  yaml += 'dns:\n';
  yaml += '  enable: true\n';
  yaml += '  listen: 0.0.0.0:1053\n';
  yaml += '  ipv6: true\n';
  yaml += '  default-nameserver:\n';
  yaml += '    - 223.5.5.5\n';
  yaml += '    - 119.29.29.29\n';
  yaml += '  enhanced-mode: fake-ip\n';
  yaml += '  fake-ip-range: 198.18.0.1/16\n';
  yaml += '  use-hosts: true\n';
  yaml += '  nameserver:\n';
  yaml += '    - https://doh.pub/dns-query\n';
  yaml += '    - https://dns.alidns.com/dns-query\n';
  yaml += '  fallback:\n';
  yaml += '    - https://1.1.1.1/dns-query\n';
  yaml += '    - tls://8.8.8.8:853\n';
  yaml += '  fallback-filter:\n';
  yaml += '    geoip: true\n';
  yaml += '    geoip-code: CN\n';
  yaml += '    geosite:\n';
  yaml += '      - gfw\n';
  yaml += '    ipcidr:\n';
  yaml += '      - 240.0.0.0/4\n\n';

  // TUN (Meta 专用)
  yaml += 'tun:\n';
  yaml += '  enable: true\n';
  yaml += '  stack: system\n';
  yaml += '  dns-hijack:\n';
  yaml += '    - "any:53"\n';
  yaml += '  auto-route: true\n';
  yaml += '  auto-detect-interface: true\n\n';

  // 节点列表
  yaml += 'proxies:\n';
  if (nodes.length === 0) {
    yaml += '  - name: "DIRECT"\n';
    yaml += '    type: direct\n';
    yaml += '    udp: true\n';
  }
  for (const node of nodes) {
    yaml += '  - name: "' + (node.name || 'Node').replace(/"/g, '\\"') + '"\n';
    yaml += '    type: ' + node.type + '\n';
    yaml += '    server: ' + node.server + '\n';
    yaml += '    port: ' + node.port + '\n';

    if (node.uuid) {
      yaml += '    uuid: ' + node.uuid + '\n';
    }
    if (node.password !== undefined) {
      yaml += '    password: "' + String(node.password).replace(/"/g, '\\"') + '"\n';
    }
    if (node.cipher) {
      yaml += '    cipher: ' + node.cipher + '\n';
    }
    if (node.alterId !== undefined) {
      yaml += '    alterId: ' + node.alterId + '\n';
    }
    if (node.tls !== undefined) {
      yaml += '    tls: ' + node.tls + '\n';
    }
    if (node.sni !== undefined) {
      yaml += '    sni: ' + node.sni + '\n';
    }
    if (node.servername !== undefined) {
      yaml += '    servername: ' + node.servername + '\n';
    }
    if (node['skip-cert-verify'] !== undefined) {
      yaml += '    skip-cert-verify: ' + node['skip-cert-verify'] + '\n';
    }
    if (node.network) {
      yaml += '    network: ' + node.network + '\n';
    }
    if (node['ws-opts']) {
      yaml += '    ws-opts:\n';
      yaml += '      path: "' + (node['ws-opts'].path || '/').replace(/"/g, '\\"') + '"\n';
      if (node['ws-opts'].headers) {
        yaml += '      headers:\n';
        for (const [k, v] of Object.entries(node['ws-opts'].headers)) {
          yaml += '        ' + k + ': ' + v + '\n';
        }
      }
    }
    if (node['h2-opts']) {
      yaml += '    h2-opts:\n';
      yaml += '      host:\n';
      for (const h of node['h2-opts'].host || []) {
        yaml += '        - ' + h + '\n';
      }
      yaml += '      path: "' + (node['h2-opts'].path || '/').replace(/"/g, '\\"') + '"\n';
    }
    if (node['grpc-opts']) {
      yaml += '    grpc-opts:\n';
      yaml += '      grpc-service-name: "' + (node['grpc-opts']['grpc-service-name'] || '').replace(/"/g, '\\"') + '"\n';
    }
    if (node['xhttp-opts']) {
      yaml += '    xhttp-opts:\n';
      yaml += '      mode: ' + (node['xhttp-opts'].mode || 'auto') + '\n';
      yaml += '      path: "' + (node['xhttp-opts'].path || '/').replace(/"/g, '\\"') + '"\n';
      if (node['xhttp-opts'].headers) {
        yaml += '      headers:\n';
        for (const [k, v] of Object.entries(node['xhttp-opts'].headers)) {
          yaml += '        ' + k + ': ' + v + '\n';
        }
      }
    }
    if (node.plugin) {
      yaml += '    plugin: ' + node.plugin + '\n';
    }
    if (node['plugin-opts']) {
      yaml += '    plugin-opts:\n';
      for (const [k, v] of Object.entries(node['plugin-opts'])) {
        if (typeof v === 'string') {
          yaml += '      ' + k + ': "' + v.replace(/"/g, '\\"') + '"\n';
        } else {
          yaml += '      ' + k + ': ' + v + '\n';
        }
      }
    }
    if (node.flow) {
      yaml += '    flow: ' + node.flow + '\n';
    }
    if (node.auth_str) {
      yaml += '    auth_str: "' + String(node.auth_str).replace(/"/g, '\\"') + '"\n';
    }
    if (node.obfs) {
      yaml += '    obfs: "' + String(node.obfs).replace(/"/g, '\\"') + '"\n';
    }
    if (node['obfs-password']) {
      yaml += '    obfs-password: "' + String(node['obfs-password']).replace(/"/g, '\\"') + '"\n';
    }
    if (node.protocol) {
      yaml += '    protocol: ' + node.protocol + '\n';
    }
    if (node.up) {
      yaml += '    up: ' + node.up + '\n';
    }
    if (node.down) {
      yaml += '    down: ' + node.down + '\n';
    }
    yaml += '    client-fingerprint: chrome\n';
    yaml += '    udp: ' + (node.udp !== false ? 'true' : 'false') + '\n';
  }

  // 代理组
  const nodeNames = nodes.length > 0 ? nodes.map(n => '"' + (n.name || 'Node').replace(/"/g, '\\"') + '"') : ['"DIRECT"'];

  yaml += '\nproxy-groups:\n';
  yaml += '  - name: "\u9009\u62e9\u8282\u70b9"\n';
  yaml += '    type: select\n';
  yaml += '    proxies:\n';
  yaml += '      - "\u81ea\u52a8\u9009\u62e9"\n';
  yaml += '      - "DIRECT"\n';
  for (const name of nodeNames) {
    yaml += '      - ' + name + '\n';
  }

  yaml += '  - name: "\u81ea\u52a8\u9009\u62e9"\n';
  yaml += '    type: url-test\n';
  yaml += '    url: "http://www.gstatic.com/generate_204"\n';
  yaml += '    interval: 300\n';
  yaml += '    tolerance: 50\n';
  yaml += '    proxies:\n';
  for (const name of nodeNames) {
    yaml += '      - ' + name + '\n';
  }

  const RULE_SETS = [
    { url: 'https://fastly.jsdelivr.net/gh/ACL4SSR/ACL4SSR@master/Clash/Ruleset/GoogleCNProxyIP.list', proxy: '\u9009\u62e9\u8282\u70b9' },
    { url: 'https://fastly.jsdelivr.net/gh/ACL4SSR/ACL4SSR@master/Clash/LocalAreaNetwork.list', proxy: 'DIRECT' },
    { url: 'https://fastly.jsdelivr.net/gh/ACL4SSR/ACL4SSR@master/Clash/UnBan.list', proxy: 'DIRECT' },
    { url: 'https://fastly.jsdelivr.net/gh/ACL4SSR/ACL4SSR@master/Clash/ChinaDomain.list', proxy: 'DIRECT' },
    { url: 'https://fastly.jsdelivr.net/gh/ACL4SSR/ACL4SSR@master/Clash/ChinaMedia.list', proxy: 'DIRECT' },
    { url: 'https://fastly.jsdelivr.net/gh/ACL4SSR/ACL4SSR@master/Clash/BanAD.list', proxy: 'REJECT' },
    { url: 'https://fastly.jsdelivr.net/gh/ACL4SSR/ACL4SSR@master/Clash/BanProgramAD.list', proxy: 'REJECT' },
    { url: 'https://fastly.jsdelivr.net/gh/ACL4SSR/ACL4SSR@master/Clash/ChinaCompanyIp.list', proxy: 'DIRECT' },
    { url: 'https://fastly.jsdelivr.net/gh/ACL4SSR/ACL4SSR@master/Clash/ChinaIp.list', proxy: 'DIRECT' },
  ];

  const ruleLines = [
    '  - DOMAIN-SUFFIX,xn--ngstr-lra8j.com,\u9009\u62e9\u8282\u70b9',
    '  - DOMAIN-SUFFIX,services.googleapis.cn,\u9009\u62e9\u8282\u70b9',
  ];

  for (const rs of RULE_SETS) {
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 15000);
      const resp = await fetch(rs.url, {
        headers: { 'User-Agent': 'ClashForWindows/0.20.39' },
        signal: controller.signal
      });
      clearTimeout(timer);
      if (resp.ok) {
        const text = await resp.text();
        const lines = text.split('\n')
          .map(l => l.trim())
          .filter(l => l && !l.startsWith('#') && !l.startsWith('//') && !l.startsWith('URL-REGEX'))
          .map(l => {
            if (l.endsWith(',no-resolve')) {
              return '  - ' + l.slice(0, -',no-resolve'.length) + ',' + rs.proxy + ',no-resolve';
            }
            return '  - ' + l + ',' + rs.proxy;
          });
        ruleLines.push(...lines);
      }
    } catch (e) {}
  }

  ruleLines.push('  - GEOIP,CN,DIRECT,no-resolve');
  ruleLines.push('  - MATCH,\u9009\u62e9\u8282\u70b9');

  yaml += '\nrules:\n';
  yaml += ruleLines.join('\n') + '\n';

  return yaml;
}

// ====== CORS 处理 ======

function corsHeaders() {
  return {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Access-Control-Max-Age': '86400'
  };
}

// ====== 请求处理 ======

export async function onRequestPost(context) {
  return handleRequest(context);
}

export async function onRequest(context) {
  return handleRequest(context);
}

async function handleRequest(context) {
  const { request } = context;
  const url = new URL(request.url);

  // OPTIONS 预检
  if (request.method === 'OPTIONS') {
    return new Response(null, {
      status: 204,
      headers: corsHeaders()
    });
  }

  const path = url.pathname;

  // 健康检查
  if (path === '/health') {
    return new Response(JSON.stringify({ status: 'ok' }), {
      headers: { ...corsHeaders(), 'Content-Type': 'application/json' }
    });
  }

  // 订阅转换 API
  if (path === '/convert') {
    let body = {};
    try {
      if (request.method === 'POST') {
        body = await request.json();
      } else {
        // GET 参数
        const subUrl = url.searchParams.get('url');
        if (subUrl) body.url = subUrl;
        const content = url.searchParams.get('content');
        if (content) body.content = content;
      }
    } catch {
      body = {};
    }

    const { url: subUrl, content: rawContent } = body;
    let content = rawContent || '';

    // 从 URL 获取订阅内容
    if (subUrl && !content) {
      try {
        const resp = await fetch(subUrl, {
          headers: {
            'User-Agent': 'ClashForWindows/0.20.39'
          }
        });
        if (!resp.ok) {
          return new Response(JSON.stringify({ error: 'Failed to fetch subscription: ' + resp.status }), {
            status: 502,
            headers: { ...corsHeaders(), 'Content-Type': 'application/json' }
          });
        }
        content = await resp.text();
      } catch (err) {
        return new Response(JSON.stringify({ error: 'Failed to fetch subscription: ' + err.message }), {
          status: 502,
          headers: { ...corsHeaders(), 'Content-Type': 'application/json' }
        });
      }
    }

    if (!content || !content.trim()) {
      return new Response(JSON.stringify({ error: 'No content provided' }), {
        status: 400,
        headers: { ...corsHeaders(), 'Content-Type': 'application/json' }
      });
    }

  const nodes = parseSubscription(content);
    const yaml = await generateYAML(nodes);

    return new Response(yaml, {
      headers: {
        ...corsHeaders(),
        'Content-Type': 'text/yaml; charset=utf-8',
        'Content-Disposition': 'attachment; filename="sub2meta.yaml"'
      }
    });
  }

  // 解析 API（仅解析，不生成YAML）
  if (path === '/parse') {
    let body = {};
    try {
      if (request.method === 'POST') {
        body = await request.json();
      } else {
        const subUrl = url.searchParams.get('url');
        if (subUrl) body.url = subUrl;
        const content = url.searchParams.get('content');
        if (content) body.content = content;
      }
    } catch {
      body = {};
    }

    const { url: subUrl, content: rawContent } = body;
    let content = rawContent || '';

    if (subUrl && !content) {
      try {
        const resp = await fetch(subUrl, {
          headers: { 'User-Agent': 'ClashForWindows/0.20.39' }
        });
        if (!resp.ok) {
          return new Response(JSON.stringify({ error: 'Failed to fetch' }), {
            status: 502,
            headers: { ...corsHeaders(), 'Content-Type': 'application/json' }
          });
        }
        content = await resp.text();
      } catch (err) {
        return new Response(JSON.stringify({ error: err.message }), {
          status: 502,
          headers: { ...corsHeaders(), 'Content-Type': 'application/json' }
        });
      }
    }

    if (!content || !content.trim()) {
      return new Response(JSON.stringify({ error: 'No content' }), {
        status: 400,
        headers: { ...corsHeaders(), 'Content-Type': 'application/json' }
      });
    }

    const nodes = parseSubscription(content);
    return new Response(JSON.stringify({ count: nodes.length, nodes }, null, 2), {
      headers: { ...corsHeaders(), 'Content-Type': 'application/json' }
    });
  }

  return new Response('Not Found', { status: 404 });
}
