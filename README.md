# Sub2Meta

一个前后端合一的 Clash / Clash.Meta (Mihomo) 订阅转换器，纯 JavaScript 实现，零外部依赖，可部署于 Cloudflare Pages。

## 功能特性

- **支持协议**：Shadowsocks (SS)、ShadowsocksR (SSR)、VMess、Trojan、VLESS、Hysteria、Hysteria2、XHTTP
- **订阅解析**：支持 Base64 编码的订阅内容、单个/多个节点分享链接
- **防 DNS 泄露**：集成 ACL4SSR 规则集（9 个远程规则集内联）
- **前后端合一**：前端可直接在浏览器中解析（保护隐私），后端 API 支持远程订阅获取与完整规则内联
- **零外部依赖**：不依赖任何第三方库
- **部署平台**：Cloudflare Pages（免费、全球 CDN）

## 项目结构

```
sub2meta/
├── wrangler.toml          # Cloudflare Pages 部署配置
├── index.html             # 前端页面（暗色主题，响应式设计）
├── README.md              # 本文件
└── functions/
    └── convert.js         # Cloudflare Pages Function（后端 API）
```

## 快速开始

### 1. 克隆仓库

```bash
git clone https://github.com/yourname/sub2meta.git
cd sub2meta
```

### 2. 本地测试（可选）

直接双击打开 `index.html` 即可在浏览器中测试前端解析功能（基础规则，无远程规则集内联）。

如需测试完整后端功能：

```bash
npm install -g wrangler
wrangler pages dev .
```

访问 `http://localhost:8788`

### 3. 部署到 Cloudflare Pages

#### 方式一：Wrangler CLI 直接部署

```bash
# 安装 Wrangler（如未安装）
npm install -g wrangler

# 登录 Cloudflare
wrangler login

# 部署
wrangler pages deploy .
```

#### 方式二：Git 集成自动部署

1. Fork 本仓库到您的 GitHub 账户
2. 登录 [Cloudflare Dashboard](https://dash.cloudflare.com)
3. 进入 **Pages** → **Create a project**
4. 选择 **Connect to Git**
5. 授权并选择 `sub2meta` 仓库
6. 框架预设选择 **None**，构建命令留空，输出目录留空（或填 `.`）
7. 点击 **Save and Deploy**

每次 `git push` 到 `main` 分支时，Cloudflare Pages 会自动重新构建并部署。

## API 端点

| 端点 | 方法 | 说明 |
|------|------|------|
| `/convert` | GET/POST | 转换订阅为 YAML 配置 |
| `/parse` | GET/POST | 仅解析节点信息（返回 JSON） |
| `/health` | GET | 健康检查 |

### POST /convert 示例

```bash
curl -X POST https://your-project.pages.dev/convert \
  -H "Content-Type: application/json" \
  -d '{"content": "vmess://...\ntrojan://..."}'
```

### GET /convert 示例

```bash
curl "https://your-project.pages.dev/convert?url=https://example.com/subscribe?token=xxx"
```

## 支持的节点格式

### 直接解析（粘贴到输入框）

```
vmess://eyJhZGQiOiIxLjIuMy40IiwicG9ydCI6IjQ0MyIsImlkIjoidXVpZCIsIm5ldCI6IndzIiwicGF0aCI6Ii8iLCJwcyI6Ik5vZGUxIn0=
trojan://password@server:port?sni=example.com#Node2
vless://uuid@server:port?type=ws&security=tls#Node3
ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@server:port#Node4
ssr://c2VydmVyOnBvcnQ6YXV0aF9jaGFpbjphZXMtMjU2LWNmYjp0bHMxLjJfdGlja2V0X2F1dGg6cGFzc3dvcmQ=
hysteria://server:port?protocol=udp&auth=xxx&peer=sni#Node5
hysteria2://password@server:port?sni=example.com#Node6
```

### Base64 订阅

支持标准的 Base64 编码订阅内容，例如：

```
dm1lc3M6Ly9leUpoWkdRaU9pSXhNakF1TWpNMExqRXdNaTR4TUNJc0ltRnBaQ0k2SWpBaUxDSm9iM04wSWpvaUlpd2lhV1FpT2lKaE1tTmtNMlJpTldZME1XWXpZVFpsTURnellXSTNZV1F6WlRnaUxDSnVaWFFpT2lKMFkzQWlMQ0p3WVhSb0lqb2lMeUlzSW5CdmNuUWlPaUl4TWpNMU5DSXNJblJzY3lJNklpSXNJblI1Y0dVaU9pSnViMjVsSWl3aWRpSTZJaklpZlE9PQ==
```

## 生成的 Clash 配置包含

- **DNS**：DoH/DoT，fake-ip 模式，防泄露
- **TUN**：系统级透明代理（Meta 内核）
- **代理组**：选择节点、自动选择（url-test）
- **规则**：ACL4SSR 规则集内联（GoogleCNProxyIP、LocalAreaNetwork、UnBan、ChinaDomain、ChinaMedia、BanAD、BanProgramAD、ChinaCompanyIp、ChinaIp）
- **节点指纹**：每个 proxy 节点自动设置 `client-fingerprint: chrome`

## 常见问题

### Q: 部署后提示"后端不可用"？
A: 请检查：
1. Cloudflare Pages Function 是否正确部署（查看 Functions 标签）
2. 如本地打开文件，前端会自动回退到本地生成（基础规则）

### Q: 规则解析报错？
A: 本项目已针对 Mihomo 最新版本适配，自动过滤不支持的规则类型（如 URL-REGEX），并正确处理 `no-resolve` 参数位置。

### Q: 如何更新规则集？
A: 规则集在每次请求 `/convert` 时实时从 jsdelivr CDN 获取，无需手动更新。

## 技术细节

### 前端
- 纯原生 JavaScript，无框架依赖
- 浏览器内直接解析 Base64 和节点链接
- 支持复制到剪贴板和下载 YAML 文件

### 后端
- Cloudflare Pages Functions（基于 Cloudflare Workers）
- 运行时：V8 Isolate
- 串行获取 ACL4SSR 规则文件并内联到 YAML
- 请求超时：15 秒

## 许可证

MIT License

## 致谢

- [ACL4SSR](https://github.com/ACL4SSR/ACL4SSR) - 提供防 DNS 泄露规则集
- [Mihomo](https://github.com/MetaCubeX/mihomo) - Clash.Meta 内核
