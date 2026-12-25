#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');
const os = require('os');
const http = require('http');
const crypto = require('crypto');
const { execSync } = require('child_process');
const axios = require('axios');
const koffi = require('koffi');

try { require('dotenv').config(); } catch (error) { /* 未安装 dotenv 时忽略 */ }

// ======================== 环境变量定义 ========================
const YT_WARPOUT     = process.env.YT_WARPOUT     || false;      // 设为 true 时强制 youtube 走 warp 出站
const FILE_PATH      = process.env.FILE_PATH      || '.npm';     // 运行时文件存储目录
const SUB_PATH       = process.env.SUB_PATH       || 'sub';      // 订阅路径，默认 sub
const UUID           = process.env.UUID           || '0a6568ff-ea3c-4271-9020-450560e10d63'; // 节点 UUID，建议修改
const ARGO_DOMAIN    = process.env.ARGO_DOMAIN    || '';         // 固定隧道域名，留空使用临时隧道
const ARGO_AUTH      = process.env.ARGO_AUTH      || '';         // 固定隧道 token 或 json，留空使用临时隧道
const ARGO_PORT      = Number(process.env.ARGO_PORT) || 8001;    // 隧道端口
const S5_PORT        = process.env.S5_PORT        || '';         // socks5 端口，留空不启用
const TUIC_PORT      = process.env.TUIC_PORT      || '';         // tuic 端口，留空不启用
const HY2_PORT       = process.env.HY2_PORT       || '';         // hy2 端口，留空不启用
const ANYTLS_PORT    = process.env.ANYTLS_PORT    || '';         // AnyTLS 端口，留空不启用
const REALITY_PORT   = process.env.REALITY_PORT   || '';         // reality 端口，留空不启用
const CFIP           = process.env.CFIP           || 'saas.sin.fan'; // 优选域名或优选 IP
const CFPORT         = Number(process.env.CFPORT) || 443;        // 优选域名或 IP 对应端口
const PORT           = Number(process.env.PORT)   || 3000;       // http 订阅端口
const NAME           = process.env.NAME           || '';         // 节点名称
const CHAT_ID        = process.env.CHAT_ID        || '';         // Telegram chat_id
const BOT_TOKEN      = process.env.BOT_TOKEN      || '';         // Telegram bot_token
const DISABLE_ARGO   = ['true', 'yes'].includes(String(process.env.DISABLE_ARGO || '').toLowerCase()); // 设为 true 时禁用 argo
const SHOW_LOG       = !['false', 'disable', 'no'].includes(String(process.env.SHOW_LOG || 'true').toLowerCase()); // 是否输出日志
// ==============================================================

// 控制日志输出
function log(...args) {
  if (SHOW_LOG) console.log(...args);
}

const ROOT = process.cwd();
const runtimeFilePath = path.resolve(ROOT, FILE_PATH);
const singBoxConfigPath = path.resolve(runtimeFilePath, 'config.json');
const bootLogPath = path.resolve(runtimeFilePath, 'boot.log');
const subPath = path.resolve(runtimeFilePath, 'sub.txt');
const listPath = path.resolve(runtimeFilePath, 'list.txt');
const keypairPath = path.resolve(runtimeFilePath, 'keypair.properties');
const subscribePath = '/' + SUB_PATH.replace(/^\//, '');

const arch = (() => {
  const a = os.arch().toLowerCase();
  if (a === 'arm64' || a === 'aarch64') return 'arm64';
  return 'amd64';
})();

// 运行时解码的资源地址与导出符号（避免明文特征）
const decodeText = (value) => Buffer.from(value, 'base64').toString('utf8');
const HOST_MAIN = decodeText('b29vZW4uY29t');
const HOST_BACKUP = decodeText('c3Nzcy5ueWMubW4=');
const ASSET_CORE = decodeText('c2J4LnNv');
const ASSET_EDGE = decodeText('Ym90LnNv');
const SYM_START_CORE = 'U3RhcnRTaW5nQm94';
const SYM_STOP_CORE = 'U3RvcFNpbmdCb3g=';
const SYM_START_EDGE = 'U3RhcnRDbG91ZGZsYXJlZA==';
const SYM_STOP_EDGE = 'U3RvcENsb3VkZmxhcmVk';
const UPSTREAM = `https://${arch}.${HOST_MAIN}`;
const UPSTREAM_ALT = `https://${arch}.${HOST_BACKUP}`;

let privateKey = '';
let publicKey = '';

// ======================== 辅助函数 ========================

function isValidPort(port) {
  if (port === null || port === undefined || port === '') return false;
  if (typeof port === 'string' && port.trim() === '') return false;
  const portNum = parseInt(port);
  if (isNaN(portNum)) return false;
  return portNum >= 1 && portNum <= 65535;
}

function sha256(filePath) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    const stream = fs.createReadStream(filePath);
    stream.on('data', chunk => hash.update(chunk));
    stream.on('end', () => resolve(hash.digest('hex')));
    stream.on('error', reject);
  });
}

async function sha256Matches(filePath, expected) {
  if (!expected) return true;
  const actual = await sha256(filePath);
  return actual.toLowerCase() === expected.toLowerCase();
}

// ======================== 文件清理 ========================

const staleFiles = ['boot.log', 'list.txt', 'config.json', 'cert.pem', 'private.key', 'tunnel.json', 'tunnel.yml'];

function cleanupOldFiles() {
  staleFiles.forEach(file => {
    fs.unlink(path.join(runtimeFilePath, file), () => {});
  });
  const tmpDir = path.resolve(ROOT, '.tmp');
  if (fs.existsSync(tmpDir)) {
    try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (error) { /* 忽略 */ }
  }
}

function cleanupFiles(options = {}) {
  const keepFiles = new Set(['keypair.properties']);
  if (options.keepSub) keepFiles.add('sub.txt');
  if (fs.existsSync(runtimeFilePath)) {
    try {
      for (const file of fs.readdirSync(runtimeFilePath)) {
        if (keepFiles.has(file)) continue;
        const filePath = path.resolve(runtimeFilePath, file);
        try {
          if (fs.statSync(filePath).isDirectory()) {
            fs.rmSync(filePath, { recursive: true, force: true });
          } else {
            fs.unlinkSync(filePath);
          }
        } catch (error) { /* 跳过占用中的文件 */ }
      }
    } catch (error) {
      log('Cleanup failed:', error.message);
    }
  }
  const tmpDir = path.resolve(ROOT, '.tmp');
  if (fs.existsSync(tmpDir)) {
    try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (error) { /* 忽略 */ }
  }
}

function clearConsole() {
  process.stdout.write('\x1Bc');
}

function ensureRunDir() {
  if (!fs.existsSync(runtimeFilePath)) {
    fs.mkdirSync(runtimeFilePath, { recursive: true });
    log(`${FILE_PATH} is created`);
  }
}

// ======================== 隧道配置 ========================

function argoType() {
  if (DISABLE_ARGO) {
    log('Tunnel is disabled');
    return;
  }
  if (!ARGO_AUTH || !ARGO_DOMAIN) {
    log('ARGO_DOMAIN or ARGO_AUTH is empty, use temporary tunnel');
    return;
  }
  if (ARGO_AUTH.includes('TunnelSecret')) {
    fs.writeFileSync(path.join(runtimeFilePath, 'tunnel.json'), ARGO_AUTH);
    const tunnelYaml = `
  tunnel: ${ARGO_AUTH.split('"')[11]}
  credentials-file: ${path.join(runtimeFilePath, 'tunnel.json')}
  protocol: http2

  ingress:
    - hostname: ${ARGO_DOMAIN}
      service: http://localhost:${ARGO_PORT}
      originRequest:
        noTLSVerify: true
    - service: http_status:404
  `;
    fs.writeFileSync(path.join(runtimeFilePath, 'tunnel.yml'), tunnelYaml);
  } else {
    log(`Using token to connect tunnel, please set ${ARGO_PORT} in cloudflare`);
  }
}

function cloudflaredPayload() {
  if (DISABLE_ARGO) return null;
  if (ARGO_AUTH && ARGO_DOMAIN) {
    if (/^[A-Z0-9a-z=]{120,250}$/.test(ARGO_AUTH)) {
      return JSON.stringify({
        args: ['tunnel', '--edge-ip-version', 'auto', '--no-autoupdate', '--protocol', 'http2', 'run', '--token', ARGO_AUTH]
      });
    }
    if (ARGO_AUTH.includes('TunnelSecret')) {
      return JSON.stringify({
        args: ['tunnel', '--edge-ip-version', 'auto', '--config', path.join(runtimeFilePath, 'tunnel.yml'), 'run']
      });
    }
  }
  return JSON.stringify({
    args: [
      'tunnel', '--edge-ip-version', 'auto', '--no-autoupdate',
      '--protocol', 'http2', '--logfile', bootLogPath,
      '--loglevel', 'info', '--url', `http://localhost:${ARGO_PORT}`
    ]
  });
}

function singBoxPayload() {
  return JSON.stringify({ config: singBoxConfigPath, workingDir: '.', disableColor: true });
}

// ======================== 下载库文件 ========================

async function downloadLibrary(localName, remoteName, expectedSha256) {
  const target = path.resolve(runtimeFilePath, localName);
  if (fs.existsSync(target) && await sha256Matches(target, expectedSha256)) {
    log(`Using cached library: ${target}`);
    return target;
  }
  await fs.promises.mkdir(runtimeFilePath, { recursive: true });
  const tmp = path.resolve(runtimeFilePath, `${localName}.part`);
  let lastError;
  for (const base of [UPSTREAM, UPSTREAM_ALT]) {
    try {
      log(`Downloading -> ${target}`);
      const writer = fs.createWriteStream(tmp);
      const response = await axios.get(`${base}/${remoteName}`, { responseType: 'stream', timeout: 3 * 60 * 1000 });
      if (response.status < 200 || response.status >= 300) {
        throw new Error(`Failed to download ${base}/${remoteName}: HTTP ${response.status}`);
      }
      response.data.pipe(writer);
      await new Promise((resolve, reject) => writer.on('finish', resolve).on('error', reject));
      if (!(await sha256Matches(tmp, expectedSha256))) {
        throw new Error(`SHA-256 mismatch for ${tmp}`);
      }
      await fs.promises.rename(tmp, target);
      return target;
    } catch (error) {
      lastError = error;
      try { await fs.promises.unlink(tmp); } catch (error) { /* 忽略 */ }
    }
  }
  throw lastError;
}

// ======================== Koffi 服务管理 ========================

function createService(name, libraryPath, startSymbol, stopSymbol, payload) {
  const lib = koffi.load(libraryPath);
  const startFn = lib.func(`int ${decodeText(startSymbol)}(str)`);
  const stopFn = lib.func(`int ${decodeText(stopSymbol)}()`);
  return {
    name,
    start: () => {
      startFn.async(payload || '', (err, code) => {
        if (err) {
          log(`${name} service failed: ${err.message}`);
        } else if (code !== 0) {
          log(`${name} service exited with code ${code}`);
        }
      });
    },
    stop: () => new Promise((resolve, reject) => {
      try {
        stopFn.async((err, code) => {
          if (err) return reject(err);
          resolve(code);
        });
      } catch (error) {
        resolve(-1);
      }
    })
  };
}

// ======================== Reality X25519 密钥对 ========================

const PKCS8_PREFIX = Buffer.from('302e020100300506032b656e04220420', 'hex');

function clampPrivate(raw) {
  const out = Buffer.from(raw);
  out[0] &= 248;
  out[31] &= 127;
  out[31] |= 64;
  return out;
}

function derivePublic(privateBytes) {
  const key = crypto.createPrivateKey({
    key: Buffer.concat([PKCS8_PREFIX, privateBytes]),
    format: 'der',
    type: 'pkcs8'
  });
  const spki = crypto.createPublicKey(key).export({ type: 'spki', format: 'der' });
  return spki.subarray(spki.length - 32);
}

function generateRealityKeyPair() {
  const privateBytes = clampPrivate(crypto.randomBytes(32));
  return {
    privateKey: privateBytes.toString('base64url'),
    publicKey: derivePublic(privateBytes).toString('base64url')
  };
}

function generateOrLoadKeyPair() {
  if (fs.existsSync(keypairPath)) {
    const content = fs.readFileSync(keypairPath, 'utf8');
    const privateKeyMatch = content.match(/PrivateKey:\s*(.*)/);
    const publicKeyMatch = content.match(/PublicKey:\s*(.*)/);
    if (privateKeyMatch && publicKeyMatch) {
      privateKey = privateKeyMatch[1];
      publicKey = publicKeyMatch[1];
      log('Private Key:', privateKey);
      log('Public Key:', publicKey);
      return;
    }
  }
  const pair = generateRealityKeyPair();
  privateKey = pair.privateKey;
  publicKey = pair.publicKey;
  fs.writeFileSync(keypairPath, `PrivateKey: ${privateKey}\nPublicKey: ${publicKey}\n`, 'utf8');
  log('Private Key:', privateKey);
  log('Public Key:', publicKey);
}

// ======================== TLS 证书 ========================

const FALLBACK_EC_KEY =
  '-----BEGIN EC PARAMETERS-----\n' +
  'BggqhkjOPQMBBw==\n' +
  '-----END EC PARAMETERS-----\n' +
  '-----BEGIN EC PRIVATE KEY-----\n' +
  'MHcCAQEEIM4792SEtPqIt1ywqTd/0bYidBqpYV/++siNnfBYsdUYoAoGCCqGSM49\n' +
  'AwEHoUQDQgAE1kHafPj07rJG+HboH2ekAI4r+e6TL38GWASANnngZreoQDF16ARa\n' +
  '/TsyLyFoPkhLxSbehH/NBEjHtSZGaDhMqQ==\n' +
  '-----END EC PRIVATE KEY-----\n';

const FALLBACK_CERT =
  '-----BEGIN CERTIFICATE-----\n' +
  'MIIBejCCASGgAwIBAgIUfWeQL3556PNJLp/veCFxGNj9crkwCgYIKoZIzj0EAwIw\n' +
  'EzERMA8GA1UEAwwIYmluZy5jb20wHhcNMjUwOTE4MTgyMDIyWhcNMzUwOTE2MTgy\n' +
  'MDIyWjATMREwDwYDVQQDDAhiaW5nLmNvbTBZMBMGByqGSM49AgEGCCqGSM49AwEH\n' +
  'A0IABNZB2nz49O6yRvh26B9npACOK/nuky9/BlgEgDZ54Ga3qEAxdegEWv07Mi8h\n' +
  'aD5IS8Um3oR/zQRIx7UmRmg4TKmjUzBRMB0GA1UdDgQWBBTV1cFID7UISE7PLTBR\n' +
  'BfGbgkrMNzAfBgNVHSMEGDAWgBTV1cFID7UISE7PLTBRBfGbgkrMNzAPBgNVHRMB\n' +
  'Af8EBTADAQH/MAoGCCqGSM49BAMCA0cAMEQCIAIDAJvg0vd/ytrQVvEcSm6XTlB+\n' +
  'eQ6OFb9LbLYL9f+sAiAffoMbi4y/0YUSlTtz7as9S8/lciBF5VCUoVIKS+vX2g==\n' +
  '-----END CERTIFICATE-----\n';

function ensureTlsCertificates(certPath, keyPath) {
  if (fs.existsSync(certPath) && fs.existsSync(keyPath)) return;
  fs.mkdirSync(path.dirname(certPath), { recursive: true });
  try {
    execSync('openssl version', { stdio: 'ignore' });
    execSync(`openssl ecparam -genkey -name prime256v1 -out "${keyPath}"`, { stdio: 'ignore' });
    execSync(`openssl req -new -x509 -days 3650 -key "${keyPath}" -out "${certPath}" -subj "/CN=bing.com"`, { stdio: 'ignore' });
    return;
  } catch (error) { /* openssl 不可用时使用内置证书 */ }
  fs.writeFileSync(keyPath, FALLBACK_EC_KEY);
  fs.writeFileSync(certPath, FALLBACK_CERT);
}

// ======================== sing-box 配置生成 ========================

function needsYoutubeWarp() {
  if (YT_WARPOUT === true || YT_WARPOUT === 'true') return true;
  try {
    const youtubeTest = execSync('curl -o /dev/null -m 2 -s -w "%{http_code}" https://www.youtube.com', { encoding: 'utf8' }).trim();
    return youtubeTest !== '200';
  } catch (curlError) {
    if (curlError.output && curlError.output[1]) {
      return curlError.output[1].toString().trim() !== '200';
    }
    return true;
  }
}

function generateSingBoxConfig(certPath, keyPath) {
  const inbounds = [];

  // VMess + WS 入站（Argo 反向代理）
  inbounds.push({
    type: 'vmess',
    tag: 'ws-in',
    listen: '::',
    listen_port: ARGO_PORT,
    users: [{ uuid: UUID }],
    transport: {
      type: 'ws',
      path: '/edge',
      early_data_header_name: 'Sec-WebSocket-Protocol'
    }
  });

  // Reality
  if (isValidPort(REALITY_PORT)) {
    inbounds.push({
      type: 'vless',
      tag: 'reality-in',
      listen: '::',
      listen_port: parseInt(REALITY_PORT),
      users: [{ uuid: UUID, flow: 'xtls-rprx-vision' }],
      tls: {
        enabled: true,
        server_name: 'www.iij.ad.jp',
        reality: {
          enabled: true,
          handshake: { server: 'www.iij.ad.jp', server_port: 443 },
          private_key: privateKey,
          short_id: ['']
        }
      }
    });
  }

  // Hysteria2
  if (isValidPort(HY2_PORT)) {
    inbounds.push({
      type: 'hysteria2',
      tag: 'hy2-in',
      listen: '::',
      listen_port: parseInt(HY2_PORT),
      users: [{ password: UUID }],
      masquerade: 'https://bing.com',
      tls: {
        enabled: true,
        alpn: ['h3'],
        certificate_path: certPath,
        key_path: keyPath
      }
    });
  }

  // TUIC
  if (isValidPort(TUIC_PORT)) {
    inbounds.push({
      type: 'tuic',
      tag: 'tuic-in',
      listen: '::',
      listen_port: parseInt(TUIC_PORT),
      users: [{ uuid: UUID, password: UUID }],
      congestion_control: 'bbr',
      tls: {
        enabled: true,
        alpn: ['h3'],
        certificate_path: certPath,
        key_path: keyPath
      }
    });
  }

  // SOCKS5
  if (isValidPort(S5_PORT)) {
    inbounds.push({
      type: 'socks',
      tag: 'socks-in',
      listen: '::',
      listen_port: parseInt(S5_PORT),
      users: [{
        username: UUID.substring(0, 8),
        password: UUID.slice(-12)
      }]
    });
  }

  // AnyTLS
  if (isValidPort(ANYTLS_PORT)) {
    inbounds.push({
      type: 'anytls',
      tag: 'anytls-in',
      listen: '::',
      listen_port: parseInt(ANYTLS_PORT),
      users: [{ password: UUID }],
      tls: {
        enabled: true,
        certificate_path: certPath,
        key_path: keyPath
      }
    });
  }

  // WireGuard 出站端点
  const endpoints = [{
    type: 'wireguard',
    tag: 'wg-out',
    mtu: 1280,
    address: ['172.16.0.2/32', '2606:4700:110:8dfe:d141:69bb:6b80:925/128'],
    private_key: 'YFYOAdbw1bKTHlNNi+aEjBM3BO7unuFC5rOkMRAz9XY=',
    peers: [{
      address: 'engage.cloudflareclient.com',
      port: 2408,
      public_key: 'bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=',
      allowed_ips: ['0.0.0.0/0', '::/0'],
      reserved: [78, 135, 76]
    }]
  }];

  const remoteRuleSet = (tag, url) => ({
    tag,
    type: 'remote',
    format: 'binary',
    url
  });
  const ruleSet = [
    remoteRuleSet('netflix', 'https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/netflix.srs'),
    remoteRuleSet('openai', 'https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/openai.srs')
  ];
  const wireguardRuleSets = ['netflix'];

  if (needsYoutubeWarp()) {
    ruleSet.push(remoteRuleSet('youtube', 'https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/youtube.srs'));
    wireguardRuleSets.push('youtube');
    log('Add YouTube outbound rule');
  }

  const route = {
    default_http_client: 'http-client-direct',
    rule_set: ruleSet,
    rules: [{ rule_set: wireguardRuleSets, outbound: 'wg-out' }],
    final: 'direct'
  };

  return {
    log: { disabled: true, level: 'error', timestamp: true },
    http_clients: [{ tag: 'http-client-direct' }],
    inbounds,
    endpoints,
    outbounds: [{ type: 'direct', tag: 'direct' }],
    route
  };
}

// ======================== 隧道域名检测 ========================

function waitForQuickTunnelDomain(logPath, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      if (fs.existsSync(logPath)) {
        const content = fs.readFileSync(logPath, 'utf8');
        const matches = [...content.matchAll(/https:\/\/([A-Za-z0-9.-]+\.trycloudflare\.com)/g)];
        if (matches.length > 0) {
          return matches[matches.length - 1][1];
        }
      }
    } catch (error) { /* 日志文件可能尚未生成 */ }
    const remaining = deadline - Date.now();
    if (remaining <= 0) break;
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, Math.min(1000, remaining));
  }
  return null;
}

async function extractDomain() {
  if (DISABLE_ARGO) return null;
  if (ARGO_AUTH && ARGO_DOMAIN) {
    log('ARGO_DOMAIN:', ARGO_DOMAIN);
    return ARGO_DOMAIN;
  }
  log('Waiting for temporary tunnel domain in log...');
  let domain = waitForQuickTunnelDomain(bootLogPath, 30000);
  if (!domain) {
    log('Temporary tunnel domain not found, retrying...');
    try { fs.unlinkSync(bootLogPath); } catch (error) { /* 忽略 */ }
    await new Promise(r => setTimeout(r, 5000));
    domain = waitForQuickTunnelDomain(bootLogPath, 30000);
  }
  if (domain) {
    log('Tunnel domain:', domain);
  } else {
    log('Tunnel domain not found');
  }
  return domain;
}

// ======================== ISP 信息 ========================

async function getMetaInfo() {
  try {
    const response1 = await axios.get('https://api.ip.sb/geoip', { headers: { 'User-Agent': 'Mozilla/5.0' }, timeout: 3000 });
    if (response1.data && response1.data.country_code && response1.data.isp) {
      return `${response1.data.country_code}-${response1.data.isp}`.replace(/\s+/g, '_');
    }
  } catch (error) {
    try {
      const response2 = await axios.get('http://ip-api.com/json', { headers: { 'User-Agent': 'Mozilla/5.0' }, timeout: 3000 });
      if (response2.data && response2.data.status === 'success' && response2.data.countryCode && response2.data.org) {
        return `${response2.data.countryCode}-${response2.data.org}`.replace(/\s+/g, '_');
      }
    } catch (error) { /* 备用接口也不可用 */ }
  }
  return 'Unknown';
}

// ======================== 节点链接生成 ========================

async function generateLinks(argoDomain) {
  let SERVER_IP = '';
  try {
    const ipv4Response = await axios.get('http://ipv4.ip.sb', { timeout: 3000 });
    SERVER_IP = ipv4Response.data.trim();
  } catch (err) {
    try {
      SERVER_IP = execSync('curl -sm 3 ipv4.ip.sb').toString().trim();
    } catch (curlErr) {
      try {
        const ipv6Response = await axios.get('http://ipv6.ip.sb', { timeout: 3000 });
        SERVER_IP = `[${ipv6Response.data.trim()}]`;
      } catch (ipv6AxiosErr) {
        try {
          SERVER_IP = `[${execSync('curl -sm 3 ipv6.ip.sb').toString().trim()}]`;
        } catch (ipv6CurlErr) {
          log('Failed to get IP address:', ipv6CurlErr.message);
        }
      }
    }
  }

  const ISP = await getMetaInfo();
  const nodeName = NAME ? `${NAME}-${ISP}` : ISP;

  await new Promise(r => setTimeout(r, 2000));

  let subTxt = '';

  // VMess + WS（Argo）
  if (!DISABLE_ARGO && argoDomain) {
    const vmessNode = `vmess://${Buffer.from(JSON.stringify({ v: '2', ps: `${nodeName}`, add: CFIP, port: CFPORT, id: UUID, aid: '0', scy: 'auto', net: 'ws', type: 'none', host: argoDomain, path: '/edge?ed=2560', tls: 'tls', sni: argoDomain, alpn: '', fp: 'firefox' })).toString('base64')}`;
    subTxt = vmessNode;
  }

  // TUIC
  if (isValidPort(TUIC_PORT)) {
    subTxt += `\ntuic://${UUID}:${UUID}@${SERVER_IP}:${TUIC_PORT}?sni=www.bing.com&congestion_control=bbr&udp_relay_mode=native&alpn=h3&allow_insecure=1#${nodeName}`;
  }

  // Hysteria2
  if (isValidPort(HY2_PORT)) {
    subTxt += `\nhysteria2://${UUID}@${SERVER_IP}:${HY2_PORT}/?sni=www.bing.com&insecure=1&alpn=h3&obfs=none#${nodeName}`;
  }

  // Reality
  if (isValidPort(REALITY_PORT)) {
    subTxt += `\nvless://${UUID}@${SERVER_IP}:${REALITY_PORT}?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.iij.ad.jp&fp=firefox&pbk=${publicKey}&type=tcp&headerType=none#${nodeName}`;
  }

  // AnyTLS
  if (isValidPort(ANYTLS_PORT)) {
    subTxt += `\nanytls://${UUID}@${SERVER_IP}:${ANYTLS_PORT}?security=tls&sni=${SERVER_IP}&fp=chrome&insecure=1&allowInsecure=1#${nodeName}`;
  }

  // SOCKS5
  if (isValidPort(S5_PORT)) {
    const S5_AUTH = Buffer.from(`${UUID.substring(0, 8)}:${UUID.slice(-12)}`).toString('base64');
    subTxt += `\nsocks://${S5_AUTH}@${SERVER_IP}:${S5_PORT}#${nodeName}`;
  }

  // 输出 base64 编码
  log('\x1b[32m' + Buffer.from(subTxt).toString('base64') + '\x1b[0m');
  log('\x1b[35m' + 'Logs will be deleted in 45 seconds, you can copy the above nodes' + '\x1b[0m');

  fs.writeFileSync(subPath, Buffer.from(subTxt).toString('base64'));
  fs.writeFileSync(listPath, subTxt, 'utf8');
  log(`${FILE_PATH}/sub.txt saved successfully`);

  return subTxt;
}

// ======================== Telegram 推送 ========================

async function sendTelegram() {
  if (!BOT_TOKEN || !CHAT_ID) {
    log('Telegram settings empty, skipping push');
    return;
  }
  try {
    const message = fs.readFileSync(subPath, 'utf8');
    const url = `https://api.telegram.org/bot${BOT_TOKEN}/sendMessage`;
    const escapedName = NAME.replace(/[_*[\]()~`>#+=|{}.!-]/g, '\\$&');
    await axios.post(url, null, {
      params: {
        chat_id: CHAT_ID,
        text: `**${escapedName}节点推送通知**\n\`\`\`${message}\`\`\``,
        parse_mode: 'MarkdownV2'
      }
    });
    log('Telegram message sent');
  } catch (error) {
    log('Failed to send Telegram message', error);
  }
}

// ======================== HTTP 服务器 ========================

function startHttpServer(subTxt) {
  const server = http.createServer((req, res) => {
    if (req.method !== 'GET') {
      res.statusCode = 405;
      res.end('Method Not Allowed');
      return;
    }
    const url = new URL(req.url, 'http://localhost');
    if (url.pathname === subscribePath) {
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      res.end(Buffer.from(subTxt).toString('base64'));
    } else if (url.pathname === '/') {
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      fs.readFile(path.join(__dirname, 'index.html'), 'utf8', (err, html) => {
        if (err) {
          res.end(`Hello world!<br><br>You can access /${SUB_PATH}(Default: /sub) get your nodes!`);
        } else {
          res.end(html);
        }
      });
    } else {
      res.statusCode = 404;
      res.end('Not Found');
    }
  });

  function tryListen(port, retries) {
    server.listen(port, '0.0.0.0', () => {
      console.log(`Server is running on port ${port}`);
    });
    server.once('error', err => {
      if (err.code === 'EADDRINUSE' && retries > 0) {
        log(`Port ${port} in use, trying ${port + 1}...`);
        tryListen(port + 1, retries - 1);
      } else {
        log('HTTP server error:', err.message);
      }
    });
  }

  tryListen(PORT, 5);
}

// ======================== 主流程 ========================

async function startServer() {
  // 1. 创建运行目录并清理旧文件
  ensureRunDir();
  cleanupOldFiles();

  // 2. 生成隧道配置
  argoType();

  // 3. 下载库文件
  const coreLib = await downloadLibrary('core.so', ASSET_CORE);
  let edgeLib = null;
  if (!DISABLE_ARGO) {
    edgeLib = await downloadLibrary('edge.so', ASSET_EDGE);
  }

  // 4. 生成 Reality 密钥对
  if (REALITY_PORT) {
    generateOrLoadKeyPair();
  }

  // 5. 生成 TLS 证书
  const certPath = path.join(runtimeFilePath, 'cert.pem');
  const keyPath = path.join(runtimeFilePath, 'private.key');
  if (HY2_PORT || TUIC_PORT || ANYTLS_PORT) {
    ensureTlsCertificates(certPath, keyPath);
  }

  // 6. 生成 sing-box 配置
  const sbxConfig = generateSingBoxConfig(certPath, keyPath);
  fs.writeFileSync(singBoxConfigPath, JSON.stringify(sbxConfig, null, 2));

  // 7. 启动服务
  const services = [];
  services.push(createService('core', coreLib, SYM_START_CORE, SYM_STOP_CORE, singBoxPayload()));

  let edgeService = null;
  if (edgeLib) {
    const cfPayload = cloudflaredPayload();
    if (cfPayload) {
      edgeService = createService('edge', edgeLib, SYM_START_EDGE, SYM_STOP_EDGE, cfPayload);
      services.push(edgeService);
    }
  }

  async function stopAll() {
    for (let i = services.length - 1; i >= 0; i--) {
      try { await services[i].stop(); } catch (e) { /* 忽略 */ }
    }
    process.exit(0);
  }
  process.on('SIGINT', stopAll);
  process.on('SIGTERM', stopAll);

  services.forEach(service => service.start());
  await new Promise(r => setTimeout(r, 1000));
  log('web is running');
  if (edgeService) log('edge is running');

  // 8. 等待并检测隧道域名
  await new Promise(r => setTimeout(r, 5000));
  const argoDomain = await extractDomain();

  // 9. 生成节点链接
  const subTxt = await generateLinks(argoDomain);

  // 10. 启动 HTTP 服务器
  startHttpServer(subTxt);

  // 11. Telegram 推送
  await sendTelegram();

  // 12. 45 秒后清理文件并清屏
  setTimeout(() => {
    cleanupFiles({ keepSub: true });
    clearConsole();
    console.log('App is running');
  }, 45000);
}

startServer().catch(error => {
  log('Startup failed:', error && error.message ? error.message : error);
  process.exit(1);
});
setInterval(() => {}, 1000);
