#!/usr/bin/env node

const os = require('os');
const fs = require('fs');
const net = require('net');
const dns = require('dns');
const http = require('http');
const path = require('path');
const axios = require('axios');
const { Buffer } = require('buffer');
const { exec, spawn } = require('child_process');

const UUID = process.env.UUID || '';
const NEZHA_SERVER = process.env.NEZHA_SERVER || '';   
const NEZHA_PORT = process.env.NEZHA_PORT || '';           
const NEZHA_KEY = process.env.NEZHA_KEY || '';             
const AUTO_ACCESS = process.env.AUTO_ACCESS || false;      
const XPATH = process.env.XPATH || (UUID ? UUID.slice(0, 8) : 'xhttp');  
const SUB_PATH = process.env.SUB_PATH || 'sub';            
const DOMAIN = process.env.DOMAIN || '';                   
const NAME = process.env.NAME || '';                       
const PORT = process.env.PORT || 3000;                     

const SETTINGS = {
    ['UUID']: UUID,              
    ['LOG_LEVEL']: 'none',       
    ['BUFFER_SIZE']: '8192',     
    ['XPATH']: `%2F${XPATH}`,    
    ['MAX_BUFFERED_POSTS']: 50,  
    ['MAX_POST_SIZE']: 2000000,  
    ['SESSION_TIMEOUT']: 30000,  
    ['CHUNK_SIZE']: 64 * 1024,   
    ['TCP_NODELAY']: true,       
    ['TCP_KEEPALIVE']: true,     
    ['SESSION_CLEANUP_INTERVAL']: 60000, 
    ['MAX_SESSION_AGE']: 300000,         
    ['CONNECTION_POOL_SIZE']: 100,       
    ['WRITE_BUFFER_SIZE']: 64 * 1024,    
    ['READ_BUFFER_SIZE']: 64 * 1024,     
    ['BATCH_PROCESS_SIZE']: 10,          
    ['ENABLE_COMPRESSION']: false,       
}

const customDnsResolver = {
    servers: ['1.1.1.1', '8.8.8.8'],
    currentServerIndex: 0,

    async resolve(hostname) {
        const servers = this.servers;
        let lastError;

        for (let i = 0; i < servers.length; i++) {
            const serverIndex = (this.currentServerIndex + i) % servers.length;
            const server = servers[serverIndex];

            try {
                log('debug', `Resolving ${hostname} using DNS server: ${server}`);

                const result = await this.resolveWithServer(hostname, server);
                this.currentServerIndex = (serverIndex + 1) % servers.length;

                log('debug', `Resolved ${hostname} to ${result} using ${server}`);
                return result;
            } catch (err) {
                lastError = err;
                log('warn', `DNS resolution failed with ${server}: ${err.message}`);
            }
        }

        throw new Error(`All DNS servers failed. Last error: ${lastError?.message}`);
    },

    async resolveWithServer(hostname, server) {
        return new Promise((resolve, reject) => {
            const dns = require('dns');
            const originalServers = dns.getServers();

            dns.setServers([server]);

            dns.resolve4(hostname, (err, addresses) => {
                dns.setServers(originalServers);

                if (err) {
                    reject(err);
                } else if (addresses && addresses.length > 0) {
                    resolve(addresses[0]);
                } else {
                    reject(new Error('No addresses found'));
                }
            });
        });
    }
};

dns.setDefaultResultOrder('ipv4first');
dns.setServers(['1.1.1.1', '8.8.8.8']);

function validate_uuid(left, right) {
    for (let i = 0; i < 16; i++) {
        if (left[i] !== right[i]) return false
    }
    return true
}

function concat_typed_arrays(first, ...args) {
    if (!args || args.length < 1) return first
    let len = first.length
    for (let a of args) len += a.length
    const r = new first.constructor(len)
    r.set(first, 0)
    len = first.length
    for (let a of args) {
        r.set(a, len)
        len += a.length
    }
    return r
}

function log(type, ...args) {
    if (SETTINGS.LOG_LEVEL === 'none') return;

    const levels = {
        'debug': 0,
        'info': 1,
        'warn': 2,
        'error': 3
    };

    const colors = {
        'debug': '\x1b[36m', 
        'info': '\x1b[32m',  
        'warn': '\x1b[33m',  
        'error': '\x1b[31m', 
        'reset': '\x1b[0m'   
    };

    const configLevel = levels[SETTINGS.LOG_LEVEL] || 1;
    const messageLevel = levels[type] || 0;

    if (messageLevel >= configLevel) {
        const time = new Date().toISOString();
        const color = colors[type] || colors.reset;
        console.log(`${color}[${time}] [${type}]`, ...args, colors.reset);
    }
}

const grpc = require('@grpc/grpc-js');
const protoLoader = require('@grpc/proto-loader');

const AGENT_VERSION = 'nodejs-9.9.9';
const REPORT_DELAY = 4;
const RETRY_DELAY = 10000;
const IP_REPORT_PERIOD = 1800;
const NETWORK_TIMEOUT = 8000;

const TLS_PORTS = new Set(['443', '8443', '2096', '2087', '2083', '2053']);
function shouldUseTLS(server) {
    if (!server) return false;
    const parts = server.split(':');
    if (parts.length < 2) return false;
    const port = parts[parts.length - 1];
    return TLS_PORTS.has(port);
}

const PROTO_CONTENT = `
syntax = "proto3";
option go_package = "./proto";
package proto;

service NezhaService {
  rpc ReportSystemState(stream State) returns (stream Receipt) {}
  rpc ReportSystemInfo(Host) returns (Receipt) {}
  rpc RequestTask(stream TaskResult) returns (stream Task) {}
  rpc IOStream(stream IOStreamData) returns (stream IOStreamData) {}
  rpc ReportGeoIP(GeoIP) returns (GeoIP) {}
  rpc ReportSystemInfo2(Host) returns (Uint64Receipt) {}
}

message Host {
  string platform = 1;
  string platform_version = 2;
  repeated string cpu = 3;
  uint64 mem_total = 4;
  uint64 disk_total = 5;
  uint64 swap_total = 6;
  string arch = 7;
  string virtualization = 8;
  uint64 boot_time = 9;
  string version = 10;
  repeated string gpu = 11;
}

message State {
  double cpu = 1;
  uint64 mem_used = 2;
  uint64 swap_used = 3;
  uint64 disk_used = 4;
  uint64 net_in_transfer = 5;
  uint64 net_out_transfer = 6;
  uint64 net_in_speed = 7;
  uint64 net_out_speed = 8;
  uint64 uptime = 9;
  double load1 = 10;
  double load5 = 11;
  double load15 = 12;
  uint64 tcp_conn_count = 13;
  uint64 udp_conn_count = 14;
  uint64 process_count = 15;
  repeated State_SensorTemperature temperatures = 16;
  repeated double gpu = 17;
}

message State_SensorTemperature {
  string name = 1;
  double temperature = 2;
}

message Task {
  uint64 id = 1;
  uint64 type = 2;
  string data = 3;
}

message TaskResult {
  uint64 id = 1;
  uint64 type = 2;
  float delay = 3;
  string data = 4;
  bool successful = 5;
}

message Receipt { bool proced = 1; }
message Uint64Receipt { uint64 data = 1; }
message IOStreamData { bytes data = 1; }

message GeoIP {
  bool use6 = 1;
  IP ip = 2;
  string country_code = 3;
  uint64 dashboard_boot_time = 4;
}

message IP {
  string ipv4 = 1;
  string ipv6 = 2;
}
`;

function loadProto() {
    const tmpFile = path.join(os.tmpdir(), `nezha_${process.pid}.proto`);
    fs.writeFileSync(tmpFile, PROTO_CONTENT);
    try {
        const packageDefinition = protoLoader.loadSync(tmpFile, {
            keepCase: false, longs: Number, enums: Number, defaults: true, oneofs: true,
        });
        const protoDescriptor = grpc.loadPackageDefinition(packageDefinition);
        return protoDescriptor.proto;
    } finally {
        try { fs.unlinkSync(tmpFile); } catch (e) {}
    }
}

function buildMetadata() {
    const meta = new grpc.Metadata();
    meta.add('client-secret', NEZHA_KEY);
    meta.add('client-uuid', UUID);
    meta.add('client_secret', NEZHA_KEY);
    meta.add('client_uuid', UUID);
    return meta;
}

const EXCLUDE_INTERFACES = ['lo', 'tun', 'docker', 'veth', 'br-', 'vmbr', 'vnet', 'kube', 'Meta', 'tailscale', 'fw', 'tap'];
const EXPECT_FS_TYPES = new Set(['apfs', 'ext4', 'ext3', 'ext2', 'f2fs', 'reiserfs', 'jfs', 'bcachefs', 'btrfs', 'fuseblk', 'zfs', 'simfs', 'ntfs', 'fat32', 'exfat', 'xfs', 'fuse.rclone']);

function shouldExcludeInterface(name) { return EXCLUDE_INTERFACES.some(ex => name.includes(ex)); }

function getArch() {
    switch (process.arch) {
        case 'x64': return 'x86_64';
        case 'arm64': return 'aarch64';
        case 'ia32': return 'i386';
        default: return process.arch;
    }
}

async function getHost() {
    const si = require('systeminformation');
    const [osInfo, cpuInfo, memInfo, fsSize] = await Promise.all([
        si.osInfo(), si.cpu(), si.mem(), si.fsSize(),
    ]);
    let platform = osInfo.distro || process.platform;
    let platformVersion = osInfo.release || '';
    const cpuStr = `${cpuInfo.manufacturer} ${cpuInfo.brand} ${cpuInfo.cores} Physical Core`;
    let diskTotal = 0;
    for (const fs of fsSize) {
        if (EXPECT_FS_TYPES.has((fs.type || '').toLowerCase())) diskTotal += fs.size || 0;
    }
    const bootTime = Math.floor(Date.now() / 1000 - os.uptime());
    return {
        platform, platformVersion, cpu: [cpuStr], memTotal: memInfo.total,
        diskTotal, swapTotal: memInfo.swaptotal || 0, arch: getArch(),
        virtualization: '', bootTime, version: AGENT_VERSION, gpu: [],
    };
}

async function trackNetworkSpeed() {
    try {
        const si = require('systeminformation');
        const networkStats = await si.networkStats();
        let innerIn = 0, innerOut = 0;
        for (const iface of networkStats) {
            if (shouldExcludeInterface(iface.iface)) continue;
            innerIn += iface.rx_bytes || 0;
            innerOut += iface.tx_bytes || 0;
        }
        const now = Math.floor(Date.now() / 1000);
        if (lastNetUpdate > 0) {
            const diff = now - lastNetUpdate;
            if (diff > 0) {
                netInSpeed = Math.max(0, (innerIn - netInTransfer) / diff);
                netOutSpeed = Math.max(0, (innerOut - netOutTransfer) / diff);
            }
        }
        netInTransfer = innerIn;
        netOutTransfer = innerOut;
        lastNetUpdate = now;
    } catch (e) {}
}

function getConnCount() {
    if (process.platform === 'linux') {
        try {
            const tcp = fs.readFileSync('/proc/net/tcp', 'utf8');
            const tcp6 = fs.readFileSync('/proc/net/tcp6', 'utf8');
            const udp = fs.readFileSync('/proc/net/udp', 'utf8');
            const udp6 = fs.readFileSync('/proc/net/udp6', 'utf8');
            const tcpCount = Math.max(0, tcp.split('\n').length - 2) + Math.max(0, tcp6.split('\n').length - 2);
            const udpCount = Math.max(0, udp.split('\n').length - 2) + Math.max(0, udp6.split('\n').length - 2);
            return [tcpCount, udpCount];
        } catch (e) { return [0, 0]; }
    }
    return [0, 0];
}

function getProcessCountSync() {
    if (process.platform === 'linux') {
        try {
            const dirs = fs.readdirSync('/proc');
            let count = 0;
            for (let i = 0; i < dirs.length; i++) { if (/^\d+$/.test(dirs[i])) count++; }
            return count;
        } catch (e) { return 0; }
    }
    return -1;
}

async function getState() {
    const si = require('systeminformation');
    const [currentLoad, memInfo, fsSize] = await Promise.all([
        si.currentLoad(), si.mem(), si.fsSize(),
    ]);
    const cpu = currentLoad.currentLoad || 0;
    let memUsed;
    if (process.platform === 'linux' && memInfo.active) {
        memUsed = memInfo.active;
    } else if (process.platform === 'linux') {
        memUsed = Math.max(0, (memInfo.used || 0) - (memInfo.buffcache || 0));
    } else {
        memUsed = memInfo.used || 0;
    }
    const swapUsed = memInfo.swapused || 0;
    let diskUsed = 0;
    for (const fs of fsSize) {
        if (EXPECT_FS_TYPES.has((fs.type || '').toLowerCase())) diskUsed += fs.used || 0;
    }
    const load = os.loadavg();
    let processCount = getProcessCountSync();
    if (processCount < 0) {
        try {
            const processes = await si.processes();
            processCount = processes.all || 0;
        } catch (e) { processCount = 0; }
    }
    const uptime = Math.floor(os.uptime());
    const [tcpConn, udpConn] = getConnCount();
    return {
        cpu, memUsed, swapUsed, diskUsed, netInTransfer, netOutTransfer,
        netInSpeed: Math.floor(netInSpeed), netOutSpeed: Math.floor(netOutSpeed),
        uptime, load1: load[0] || 0, load5: load[1] || 0, load15: load[2] || 0,
        tcpConnCount: tcpConn, udpConnCount: udpConn, processCount, temperatures: [], gpu: [],
    };
}

let netInTransfer = 0, netOutTransfer = 0;
let netInSpeed = 0, netOutSpeed = 0;
let lastNetUpdate = 0;
let activeIOStreams = 0;
let lastReportedIP = null;

function makeLookup(family) {
    return (hostname, opts, callback) => { dns.lookup(hostname, { family }, callback); };
}

function parseIPFromResponse(body, family) {
    const trimmed = body.trim();
    if (family === 4 && net.isIPv4(trimmed)) return trimmed;
    if (family === 6 && net.isIPv6(trimmed)) return trimmed;
    const lines = trimmed.split('\n');
    for (const line of lines) {
        if (line.startsWith('ip=')) {
            const ip = line.substring(3).trim();
            if (family === 4 && net.isIPv4(ip)) return ip;
            if (family === 6 && net.isIPv6(ip)) return ip;
        }
    }
    return '';
}

async function fetchIP() {
    const ipv4Endpoints = ['https://ipv4.ip.sb/ip', 'https://blog.cloudflare.com/cdn-cgi/trace', 'https://developers.cloudflare.com/cdn-cgi/trace'];
    const ipv6Endpoints = ['https://ipv6.ip.sb/ip', 'https://blog.cloudflare.com/cdn-cgi/trace', 'https://developers.cloudflare.com/cdn-cgi/trace'];
    const fetchFromEndpoints = async (endpoints, family) => {
        for (const url of endpoints) {
            const ip = await new Promise((resolve) => {
                const req = require('https').get(url, { timeout: 10000, headers: { 'User-Agent': 'Mozilla/5.0' }, lookup: makeLookup(family) }, (res) => {
                    let data = '';
                    res.on('data', (chunk) => data += chunk);
                    res.on('end', () => { resolve(parseIPFromResponse(data, family)); });
                });
                req.on('error', () => resolve(''));
                req.on('timeout', () => { req.destroy(); resolve(''); });
            });
            if (ip) return ip;
        }
        return '';
    };
    const [ipv4, ipv6] = await Promise.all([fetchFromEndpoints(ipv4Endpoints, 4), fetchFromEndpoints(ipv6Endpoints, 6)]);
    return { ipv4, ipv6 };
}

async function reportGeoIP(client, metadata, forceUpdate = false) {
    try {
        const { ipv4, ipv6 } = await fetchIP();
        const currentIPKey = `${ipv4 || ''}|${ipv6 || ''}`;
        if (!forceUpdate && lastReportedIP !== null && currentIPKey === lastReportedIP) return true;
        if (!ipv4 && !ipv6) { log('info', '[GeoIP] 外部 IP 获取失败，发送空 IP（服务端将使用连接地址）'); }
        else { log('info', '[GeoIP] 获取到 IP:', currentIPKey, '强制更新:', forceUpdate); }
        const geoIPReq = { use6: false, ip: { ipv4: ipv4 || '', ipv6: ipv6 || '' } };
        const success = await new Promise((resolve) => {
            const timer = setTimeout(() => { log('error', '[GeoIP] RPC 超时'); resolve(false); }, 15000);
            client.ReportGeoIP(geoIPReq, metadata, (err, resp) => {
                clearTimeout(timer);
                if (err) { log('error', '[GeoIP] 上报失败:', err.message); resolve(false); }
                else resolve(true);
            });
        });
        if (success) { lastReportedIP = currentIPKey; log('info', '[GeoIP] 上报成功, IP:', currentIPKey || '(空，使用连接地址)'); }
        return success;
    } catch (e) { log('error', '[GeoIP] 异常:', e.message); return false; }
}

const TaskType = { TerminalGRPC: 8, FM: 11 };

function handleTerminalTask(task, client, metadata) {
    let terminal;
    try { terminal = JSON.parse(task.data); } catch (e) { log('error', '[Terminal] 任务解析错误:', e.message); return; }

    const ioStream = client.IOStream(metadata);
    let streamClosed = false;
    let ptyProcess = null;
    let keepAlive = null;
    activeIOStreams++;

    function cleanup() {
        if (streamClosed) return;
        streamClosed = true;
        activeIOStreams--;
        if (keepAlive) clearInterval(keepAlive);
        try { ioStream.end(); } catch (e) {}
        if (ptyProcess) { try { ptyProcess.kill(); } catch (e) {} }
    }

    ioStream.on('error', (err) => { log('error', '[Terminal] IOStream 错误:', err.message); cleanup(); });
    ioStream.on('end', () => { cleanup(); });
    ioStream.on('status', (status) => {
        if (status.code !== 0 && status.code !== grpc.status.OK) { log('error', '[Terminal] IOStream 状态异常:', status.code, status.details); cleanup(); }
    });

    const streamIDData = Buffer.concat([Buffer.from([0xff, 0x05, 0xff, 0x05]), Buffer.from(terminal.StreamID || '')]);
    try { ioStream.write({ data: streamIDData }); }
    catch (e) { log('error', '[Terminal] 发送 StreamID 失败:', e.message); cleanup(); return; }

    const shell = process.env.SHELL || (process.platform === 'win32' ? 'powershell.exe' : 'bash');
    let ptyModule = null;
    try { ptyModule = require('node-pty'); } catch (e) {}

    if (ptyModule) {
        try {
            ptyProcess = ptyModule.spawn(shell, [], {
                name: 'xterm', cols: 80, rows: 40,
                cwd: process.env.HOME || process.cwd(),
                env: { ...process.env, TERM: 'xterm' },
            });
        } catch (e) { log('error', '[Terminal] PTY 启动失败:', e.message); }
    }

    if (!ptyProcess) {
        log('warn', '[Terminal] node-pty 不可用，使用降级模式');
        let child = null;
        const spawnEnv = { ...process.env, TERM: 'xterm' };
        const spawnCwd = process.env.HOME || process.cwd();

        if (process.platform !== 'win32') {
            const tryStart = (cmd, args) => {
                try {
                    const c = spawn(cmd, args, { cwd: spawnCwd, env: spawnEnv, stdio: ['pipe', 'pipe', 'pipe'], detached: true });
                    if (c.pid) return c;
                    return null;
                } catch (e) { return null; }
            };
            child = tryStart('script', ['-qfc', `${shell} -i`, '/dev/null']);
            if (!child) {
                log('info', '[Terminal] script 不可用，尝试 python3 pty');
                child = tryStart('python3', ['-c', 'import pty,os,sys;pty.spawn([os.environ.get("SHELL","/bin/bash"),"-i"])']);
            }
            if (!child) {
                child = tryStart('python', ['-c', 'import pty,os,sys;pty.spawn([os.environ.get("SHELL","/bin/bash"),"-i"])']);
            }
            if (!child) {
                log('error', '[Terminal] 无法创建伪终端（script/python 均不可用）');
                activeIOStreams--;
                try { ioStream.end(); } catch (e) {}
                return;
            }
        } else {
            child = spawn(shell, [], { cwd: spawnCwd, env: spawnEnv, stdio: ['pipe', 'pipe', 'pipe'], shell: true });
        }

        child.on('error', (err) => { log('error', '[Terminal] 子进程启动失败:', err.message); });

        ptyProcess = {
            write: (data) => { try { child.stdin.write(data); } catch (e) {} },
            onData: (cb) => { child.stdout.on('data', cb); child.stderr.on('data', cb); },
            resize: () => {},
            kill: () => {
                try {
                    if (process.platform !== 'win32' && child.pid) { try { process.kill(-child.pid, 'SIGKILL'); } catch (e) {} }
                    child.kill('SIGKILL');
                } catch (e) {}
            },
            onExit: (cb) => {
                child.on('exit', (code) => cb({ exitCode: code || 0 }));
                child.on('error', (err) => { log('error', '[Terminal] 子进程错误:', err.message); cb({ exitCode: -1 }); });
            },
        };
    }

    log('info', '[Terminal] 初始化, StreamID:', terminal.StreamID);

    ptyProcess.onData((data) => {
        if (streamClosed) return;
        try { ioStream.write({ data: Buffer.from(data) }); } catch (e) {}
    });

    ioStream.on('data', (msg) => {
        const data = Buffer.from(msg.data || []);
        if (data.length === 0) return;
        switch (data[0]) {
            case 0: try { ptyProcess.write(data.slice(1)); } catch (e) {} break;
            case 1: try { const resize = JSON.parse(data.slice(1).toString()); if (ptyProcess.resize) ptyProcess.resize(resize.Cols || 80, resize.Rows || 40); } catch (e) {} break;
        }
    });

    keepAlive = setInterval(() => {
        if (streamClosed) return;
        try { ioStream.write({ data: Buffer.alloc(0) }); } catch (e) {}
    }, 30000);

    ptyProcess.onExit((e) => { log('info', '[Terminal] 退出, StreamID:', terminal.StreamID, 'code:', e.exitCode); cleanup(); });
}

const FM_NZFN = Buffer.from([0x4E, 0x5A, 0x46, 0x4E]);
const FM_NZTD = Buffer.from([0x4E, 0x5A, 0x54, 0x44]);
const FM_NERR = Buffer.from([0x4E, 0x53, 0x52, 0x52]);
const FM_NZUP = Buffer.from([0x4E, 0x5A, 0x55, 0x50]);

function handleFMTask(task, client, metadata) {
    let fmTask;
    try { fmTask = JSON.parse(task.data); } catch (e) { log('error', '[FM] 任务解析错误:', e.message); return; }

    const ioStream = client.IOStream(metadata);
    let streamClosed = false;
    let uploadState = null;
    activeIOStreams++;

    const streamIDData = Buffer.concat([Buffer.from([0xff, 0x05, 0xff, 0x05]), Buffer.from(fmTask.StreamID || '')]);
    try { ioStream.write({ data: streamIDData }); }
    catch (e) { log('error', '[FM] 发送 StreamID 失败:', e.message); activeIOStreams--; return; }

    log('info', '[FM] 初始化, StreamID:', fmTask.StreamID);

    const keepAlive = setInterval(() => {
        if (streamClosed) return;
        try { ioStream.write({ data: Buffer.alloc(0) }); } catch (e) {}
    }, 30000);

    function sendError(msg) {
        if (streamClosed) return;
        try { ioStream.write({ data: Buffer.concat([FM_NERR, Buffer.from(msg)]) }); } catch (e) {}
    }

    function listDir(dir) {
        try {
            const entries = fs.readdirSync(dir, { withFileTypes: true });
            const parts = [];
            const pathBuf = Buffer.from(dir);
            const pathLen = Buffer.alloc(4);
            pathLen.writeUInt32BE(pathBuf.length, 0);
            parts.push(FM_NZFN, pathLen, pathBuf);
            for (const entry of entries) {
                const isDir = entry.isDirectory() ? 1 : 0;
                const nameBuf = Buffer.from(entry.name);
                parts.push(Buffer.from([isDir, nameBuf.length & 0xFF]), nameBuf);
            }
            ioStream.write({ data: Buffer.concat(parts) });
        } catch (err) {
            const homeDir = os.homedir() + path.sep;
            if (dir !== homeDir) listDir(homeDir);
            else sendError(err.message);
        }
    }

    function downloadFile(filePath) {
        try {
            const stat = fs.statSync(filePath);
            if (stat.size <= 0) { sendError('requested file is empty'); return; }
            const sizeBuf = Buffer.alloc(8);
            sizeBuf.writeBigUInt64BE(BigInt(stat.size), 0);
            ioStream.write({ data: Buffer.concat([FM_NZTD, sizeBuf]) });
            const stream = fs.createReadStream(filePath, { highWaterMark: 1024 * 1024 });
            stream.on('data', (chunk) => {
                if (streamClosed) { stream.destroy(); return; }
                ioStream.write({ data: chunk });
            });
            stream.on('error', (err) => sendError(err.message));
        } catch (err) { sendError(err.message); }
    }

    function startUpload(data) {
        if (data.length < 8) { sendError('data is invalid'); return; }
        const fileSize = Number(data.readBigUInt64BE(0));
        const filePath = data.slice(8).toString();
        try {
            const dir = path.dirname(filePath);
            if (dir && !fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
            const writeStream = fs.createWriteStream(filePath);
            uploadState = { writeStream, fileSize, received: 0, finished: false };
            writeStream.on('error', (err) => { if (uploadState) { sendError(err.message); uploadState = null; } });
            writeStream.on('finish', () => {
                if (uploadState && !uploadState.finished) {
                    uploadState.finished = true;
                    log('info', '[FM] 文件接收完成');
                    ioStream.write({ data: FM_NZUP });
                    uploadState = null;
                }
            });
            log('info', '[FM] 接收文件:', filePath, '大小:', fileSize);
        } catch (err) { sendError(err.message); }
    }

    ioStream.on('data', (msg) => {
        const data = Buffer.from(msg.data || []);
        if (data.length === 0) return;
        if (uploadState) {
            const ok = uploadState.writeStream.write(data);
            uploadState.received += data.length;
            if (!ok) uploadState.writeStream.once('drain', () => {});
            if (uploadState.received >= uploadState.fileSize) uploadState.writeStream.end();
            return;
        }
        switch (data[0]) {
            case 0: listDir(data.slice(1).toString()); break;
            case 1: downloadFile(data.slice(1).toString()); break;
            case 2: startUpload(data.slice(1)); break;
        }
    });

    const cleanup = () => {
        clearInterval(keepAlive);
        if (!streamClosed) {
            streamClosed = true;
            activeIOStreams--;
            if (uploadState) { try { uploadState.writeStream.destroy(); } catch (e) {} uploadState = null; }
        }
    };
    ioStream.on('error', (err) => { log('error', '[FM] IOStream 错误:', err.message); cleanup(); });
    ioStream.on('end', () => { log('info', '[FM] IOStream 结束, StreamID:', fmTask.StreamID); cleanup(); });
}

function dispatchTask(task, taskStream, client, metadata) {
    switch (task.type) {
        case TaskType.TerminalGRPC: handleTerminalTask(task, client, metadata); break;
        case TaskType.FM: handleFMTask(task, client, metadata); break;
    }
}

function sleep(ms) { return new Promise(resolve => setTimeout(resolve, ms)); }

function callWithTimeout(fn, timeoutMs) {
    return new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('timeout')), timeoutMs);
        fn((err, resp) => { clearTimeout(timer); if (err) reject(err); else resolve(resp); });
    });
}

async function startNezhaAgent() {
    if (!NEZHA_SERVER || !NEZHA_KEY) {
        console.log('[Nezha] NEZHA_SERVER 或 NEZHA_KEY 未配置，跳过哪吒 agent');
        return;
    }

    log('info', '[Nezha] 服务器:', NEZHA_SERVER);
    log('info', '[Nezha] TLS:', shouldUseTLS(NEZHA_SERVER) ? '启用' : '禁用');
    log('info', '[Nezha] UUID:', UUID);
    console.log(`[Nezha] 目标: ${NEZHA_SERVER} | TLS: ${shouldUseTLS(NEZHA_SERVER) ? '启用' : '禁用'} | Key: ${NEZHA_KEY.slice(0, 3)}…${NEZHA_KEY.slice(-2)} (len ${NEZHA_KEY.length})`);

    const proto = loadProto();
    const useTLS = shouldUseTLS(NEZHA_SERVER);
    const credentials = useTLS ? grpc.credentials.createSsl() : grpc.credentials.createInsecure();
    const metadata = buildMetadata();

    let lastReportHostInfo = 0;
    let lastReportIPInfo = 0;
    let geoipReported = false;
    let prevDashboardBootTime = 0;

    while (true) {
        let client = null;
        let taskStream = null;
        let stateStream = null;
        let workerCancelled = false;

        nzState = 'connecting';
        nzError = '';

        try {
            client = new proto.NezhaService(NEZHA_SERVER, credentials, {
                'grpc.keepalive_time_ms': 20000,
                'grpc.keepalive_timeout_ms': 10000,
                'grpc.keepalive_permit_without_calls': 1,
                'grpc.http2.max_pings_without_data': 0,
            });
            console.log('nzbot is running...');
            nzState = 'connected';

            const hostInfo = await getHost();
            let dashboardBootTime = 0;
            try {
                const receipt = await callWithTimeout(
                    (cb) => client.ReportSystemInfo2(hostInfo, metadata, cb), NETWORK_TIMEOUT
                );
                dashboardBootTime = receipt.data || 0;
                log('info', '[Agent] 上报系统信息成功, Dashboard BootTime:', dashboardBootTime);
            } catch (err) {
                log('error', '[Agent] 上报系统信息失败:', err.message);
                throw err;
            }

            geoipReported = false;
            prevDashboardBootTime = dashboardBootTime;

            try {
                const success = await reportGeoIP(client, metadata, true);
                if (success) { lastReportIPInfo = Date.now(); geoipReported = true; }
            } catch (e) { log('error', '[GeoIP] 首次上报异常:', e.message); }

            taskStream = client.RequestTask(metadata);
            log('info', '[Agent] RequestTask stream connect');

            stateStream = client.ReportSystemState(metadata);
            log('info', '[Agent] ReportSystemState stream connect');

            stateStream.on('error', (err) => { log('error', '[Agent] ReportSystemState stream error:', err.message); workerCancelled = true; });
            stateStream.on('end', () => { log('info', '[Agent] ReportSystemState stream finished'); workerCancelled = true; });

            taskStream.on('data', (task) => { dispatchTask(task, taskStream, client, metadata); });
            taskStream.on('error', (err) => { log('error', '[Agent] RequestTask stream error:', err.message); workerCancelled = true; });
            taskStream.on('end', () => { log('info', '[Agent] RequestTask stream finished'); workerCancelled = true; });

            const stateLoop = (async () => {
                while (!workerCancelled) {
                    try {
                        await trackNetworkSpeed();
                        const state = await getState();
                        await new Promise((resolve, reject) => {
                            stateStream.write(state, (err) => { if (err) reject(err); else resolve(); });
                        });
                        await new Promise((resolve, reject) => {
                            const timer = setTimeout(() => {
                                stateStream.removeListener('data', onReceipt);
                                stateStream.removeListener('error', onError);
                                reject(new Error('receipt timeout'));
                            }, NETWORK_TIMEOUT);
                            const onReceipt = (msg) => { clearTimeout(timer); stateStream.removeListener('error', onError); resolve(msg); };
                            const onError = (err) => { clearTimeout(timer); stateStream.removeListener('data', onReceipt); reject(err); };
                            stateStream.once('data', onReceipt);
                            stateStream.once('error', onError);
                        });
                        const now = Date.now();
                        if (now - lastReportHostInfo > 10 * 60 * 1000) {
                            try {
                                const hostRefresh = await getHost();
                                await callWithTimeout((cb) => client.ReportSystemInfo2(hostRefresh, metadata, cb), 10000);
                                lastReportHostInfo = now;
                            } catch (e) {}
                        }
                        if (now - lastReportIPInfo > IP_REPORT_PERIOD * 1000 || !geoipReported) {
                            const forceUpdate = !geoipReported;
                            const success = await reportGeoIP(client, metadata, forceUpdate);
                            if (success) { lastReportIPInfo = now; geoipReported = true; }
                        }
                    } catch (err) {
                        log('error', '[Agent] error:', err.message);
                        workerCancelled = true;
                        break;
                    }
                    await sleep(REPORT_DELAY * 1000);
                }
            })();

            await stateLoop;

        } catch (err) {
            nzState = 'error';
            nzError = err.message;
            console.log('[Agent] 连接失败:', err.message, '— 目标:', NEZHA_SERVER);
        } finally {
            if (activeIOStreams > 0) {
                log(`[Agent] 等待 ${activeIOStreams} 个活跃 IOStream 会话结束...`);
                const waitStart = Date.now();
                while (activeIOStreams > 0 && Date.now() - waitStart < 5000) await sleep(100);
                if (activeIOStreams > 0) log('warn', `[Agent] 仍有 ${activeIOStreams} 个 IOStream 会话未结束，强制关闭`);
            }
            try { if (taskStream) taskStream.end(); } catch (e) {}
            try { if (stateStream) stateStream.end(); } catch (e) {}
            try { if (client) client.close(); } catch (e) {}
        }

        log('info', '[Agent] retry connect...');
        await sleep(RETRY_DELAY);
    }
}

function startAgentChild() {
    if (!NEZHA_SERVER || !NEZHA_KEY) {
        console.log('[Nezha] NEZHA_SERVER/NEZHA_KEY 未配置，跳过 agent 启动（需要两个变量都设置）');
        return;
    }
    const child = spawn(process.execPath, [__filename], {
        env: { ...process.env, NZ_AGENT_CHILD: '1' },
        stdio: ['ignore', 'inherit', 'inherit'],
    });
    child.on('exit', (code, signal) => {
        if (code === 0) { console.log('[Agent] child exited cleanly, no restart'); return; }
        console.error(`[Agent] child exited (code=${code} signal=${signal}), restart in 5s`);
        setTimeout(startAgentChild, 5000);
    });
}

async function addAccessTask() {
    if (AUTO_ACCESS !== true) return;
    try {
        if (!DOMAIN) return;
        const fullURL = `https://${DOMAIN}`;
        const command = `curl -X POST "https://oooo.serv00.net/add-url" -H "Content-Type: application/json" -d '{"url": "${fullURL}"}'`;
        exec(command, (error, stdout, stderr) => {
            if (error) {
                console.error('Error sending request:', error.message);
                return;
            }
            console.log('Automatic Access Task added successfully:', stdout);
        });
    } catch (error) {
        console.error('Error added Task:', error.message);
    }
}

function parse_uuid(uuid) {
    uuid = uuid.replaceAll('-', '')
    const r = []
    for (let index = 0; index < 16; index++) {
        r.push(parseInt(uuid.substr(index * 2, 2), 16))
    }
    return r
}

async function read_vless_header(reader, cfg_uuid_str) {
    let readed_len = 0
    let header = new Uint8Array()
    let read_result = { value: header, done: false }
    async function inner_read_until(offset) {
        if (read_result.done) {
            throw new Error('header length too short')
        }
        const len = offset - readed_len
        if (len < 1) {
            return
        }
        read_result = await read_atleast(reader, len)
        readed_len += read_result.value.length
        header = concat_typed_arrays(header, read_result.value)
    }

    await inner_read_until(1 + 16 + 1)

    const version = header[0]
    const uuid = header.slice(1, 1 + 16)
    const cfg_uuid = parse_uuid(cfg_uuid_str)
    if (!validate_uuid(uuid, cfg_uuid)) {
        throw new Error(`invalid UUID`)
    }
    const pb_len = header[1 + 16]
    const addr_plus1 = 1 + 16 + 1 + pb_len + 1 + 2 + 1
    await inner_read_until(addr_plus1 + 1)

    const cmd = header[1 + 16 + 1 + pb_len]
    const COMMAND_TYPE_TCP = 1
    if (cmd !== COMMAND_TYPE_TCP) {
        throw new Error(`unsupported command: ${cmd}`)
    }

    const port = (header[addr_plus1 - 1 - 2] << 8) + header[addr_plus1 - 1 - 1]
    const atype = header[addr_plus1 - 1]

    const ADDRESS_TYPE_IPV4 = 1
    const ADDRESS_TYPE_STRING = 2
    const ADDRESS_TYPE_IPV6 = 3
    let header_len = -1
    if (atype === ADDRESS_TYPE_IPV4) {
        header_len = addr_plus1 + 4
    } else if (atype === ADDRESS_TYPE_IPV6) {
        header_len = addr_plus1 + 16
    } else if (atype === ADDRESS_TYPE_STRING) {
        header_len = addr_plus1 + 1 + header[addr_plus1]
    }
    if (header_len < 0) {
        throw new Error('read address type failed')
    }
    await inner_read_until(header_len)

    const idx = addr_plus1
    let hostname = ''
    if (atype === ADDRESS_TYPE_IPV4) {
        hostname = header.slice(idx, idx + 4).join('.')
    } else if (atype === ADDRESS_TYPE_STRING) {
        hostname = new TextDecoder().decode(
            header.slice(idx + 1, idx + 1 + header[idx]),
        )
    } else if (atype === ADDRESS_TYPE_IPV6) {
        hostname = header
            .slice(idx, idx + 16)
            .reduce(
                (s, b2, i2, a) =>
                    i2 % 2 ? s.concat(((a[i2 - 1] << 8) + b2).toString(16)) : s,
                [],
            )
            .join(':')
    }

    if (!hostname) {
        log('error', 'Failed to parse hostname');
        throw new Error('parse hostname failed')
    }

    log('info', `VLS connection to ${hostname}:${port}`);
    return {
        hostname,
        port,
        data: header.slice(header_len),
        resp: new Uint8Array([version, 0]),
    }
}

async function read_atleast(reader, n) {
    const buffs = []
    let done = false
    while (n > 0 && !done) {
        const r = await reader.read()
        if (r.value) {
            const b = new Uint8Array(r.value)
            buffs.push(b)
            n -= b.length
        }
        done = r.done
    }
    if (n > 0) {
        throw new Error(`not enough data to read`)
    }
    return {
        value: concat_typed_arrays(...buffs),
        done,
    }
}

async function parse_header(uuid_str, client) {
    log('debug', 'Starting to parse VLESS header');
    const reader = client.readable.getReader()
    try {
        const vless = await read_vless_header(reader, uuid_str)
        log('debug', 'VLESS header parsed successfully');
        return vless
    } catch (err) {
        log('error', `VLESS header parse error: ${err.message}`);
        throw new Error(`read vless header error: ${err.message}`)
    } finally {
        reader.releaseLock()
    }
}

async function connect_remote(hostname, port) {
    const timeout = 10000; 
    try {

        let resolvedHostname = hostname;
        if (!/^\d+\.\d+\.\d+\.\d+$/.test(hostname) && !hostname.startsWith('[')) {
            try {
                resolvedHostname = await customDnsResolver.resolve(hostname);
                log('debug', `DNS resolved ${hostname} to ${resolvedHostname}`);
            } catch (dnsErr) {
                log('warn', `DNS resolution failed for ${hostname}, using original hostname: ${dnsErr.message}`);

            }
        }

        const conn = await timed_connect(resolvedHostname, port, timeout);

        conn.setNoDelay(SETTINGS.TCP_NODELAY);
        conn.setKeepAlive(SETTINGS.TCP_KEEPALIVE, 1000);

        if (conn.setReadBuffer) {
            conn.setReadBuffer(SETTINGS.READ_BUFFER_SIZE);
        }
        if (conn.setWriteBuffer) {
            conn.setWriteBuffer(SETTINGS.WRITE_BUFFER_SIZE);
        }

        if (conn._handle && conn._handle.setNoDelay) {
            conn._handle.setNoDelay(true);
        }

        log('info', `Connected to ${hostname}(${resolvedHostname}):${port} with optimized settings`);
        return conn;
    } catch (err) {
        log('error', `Connection failed: ${err.message}`);
        throw err;
    }
}

function timed_connect(hostname, port, ms) {
    return new Promise((resolve, reject) => {
        const conn = net.createConnection({ host: hostname, port: port })
        const handle = setTimeout(() => {
            reject(new Error(`connect timeout`))
        }, ms)
        conn.on('connect', () => {
            clearTimeout(handle)
            resolve(conn)
        })
        conn.on('error', (err) => {
            clearTimeout(handle)
            reject(err)
        })
    })
}

function pipe_relay() {
    async function pump(src, dest, first_packet) {
        const chunkSize = SETTINGS.CHUNK_SIZE;
        let totalBytes = 0;
        const startTime = Date.now();

        if (first_packet.length > 0) {
            if (dest.write) {

                dest.cork();
                dest.write(first_packet);
                process.nextTick(() => dest.uncork());
                totalBytes += first_packet.length;
            } else {
                const writer = dest.writable.getWriter();
                try {
                    await writer.write(first_packet);
                    totalBytes += first_packet.length;
                } finally {
                    writer.releaseLock();
                }
            }
        }

        try {
            if (src.pipe) {

                src.pause();
                src._readableState.highWaterMark = chunkSize;
                if (dest._writableState) {
                    dest._writableState.highWaterMark = chunkSize;
                }

                const { Transform } = require('stream');
                const optimizer = new Transform({
                    transform(chunk, encoding, callback) {
                        totalBytes += chunk.length;
                        if (chunk.length < 1024) {
                            this.push(chunk);
                        } else {
                            this.push(chunk);
                        }
                        callback();
                    },
                    highWaterMark: chunkSize
                });

                src.pipe(optimizer).pipe(dest, {
                    end: true,
                    highWaterMark: chunkSize
                });
                src.resume();
            } else {

                const reader = src.readable.getReader();
                const writer = dest.writable.getWriter();

                try {
                    while (true) {
                        const { done, value } = await reader.read();
                        if (done) break;

                        totalBytes += value.length;
                        await writer.write(value);
                    }
                } finally {
                    reader.releaseLock();
                    writer.releaseLock();
                }
            }

            const duration = Date.now() - startTime;
            if (totalBytes > 0 && duration > 0) {
                const speed = Math.round((totalBytes / duration) * 1000 / 1024); 
                log('debug', `Transfer completed: ${totalBytes} bytes in ${duration}ms (${speed} KB/s)`);
            }
        } catch (err) {
            if (!err.message.includes('aborted')) {
                log('error', 'Relay error:', err.message);
            }
            throw err;
        }
    }
    return pump;
}

function socketToWebStream(socket, session) {
    let readController;
    let writeController;
    let isClosed = false;

    const errorHandler = (err) => {
        if (isClosed) return;
        log('error', 'Socket error:', err.message);
        readController?.error(err);
        writeController?.error(err);
    };

    const dataHandler = (chunk) => {
        if (isClosed) return;
        try {
            readController?.enqueue(chunk);
                    } catch (err) {
                        log('error', 'Read controller error:', err.message);
                    }
    };

    const endHandler = () => {
        if (isClosed) return;
        try {
            readController?.close();
                    } catch (err) {
                        log('error', 'Read controller close error:', err.message);
                    }
    };

    socket.on('error', errorHandler);
    socket.on('data', dataHandler);
    socket.on('end', endHandler);

    if (session) {
        session.eventListeners.add('error');
        session.eventListeners.add('data');
        session.eventListeners.add('end');
    }

    return {
        readable: new ReadableStream({
            start(controller) {
                readController = controller;
            },
            cancel() {
                isClosed = true;
                socket.removeListener('error', errorHandler);
                socket.removeListener('data', dataHandler);
                socket.removeListener('end', endHandler);
                socket.destroy();
            }
        }),
        writable: new WritableStream({
            start(controller) {
                writeController = controller;
            },
            write(chunk) {
                return new Promise((resolve, reject) => {
                    if (socket.destroyed || isClosed) {
                        reject(new Error('Socket is destroyed'));
                        return;
                    }
                    socket.write(chunk, (err) => {
                        if (err) reject(err);
                        else resolve();
                    });
                });
            },
            close() {
                isClosed = true;
                socket.removeListener('error', errorHandler);
                socket.removeListener('data', dataHandler);
                socket.removeListener('end', endHandler);
                if (!socket.destroyed) {
                    socket.end();
                }
            },
            abort(err) {
                isClosed = true;
                socket.removeListener('error', errorHandler);
                socket.removeListener('data', dataHandler);
                socket.removeListener('end', endHandler);
                socket.destroy(err);
            }
        })
    };
}

function relay(cfg, client, remote, vless, session) {
    const pump = pipe_relay();
    let isClosing = false;

    const remoteStream = socketToWebStream(remote, session);

    function cleanup() {
        if (!isClosing) {
            isClosing = true;
            try {
                remote.destroy();
            } catch (err) {

                if (!err.message.includes('aborted') && 
                    !err.message.includes('socket hang up')) {
                    log('error', `Cleanup error: ${err.message}`);
                }
            }
        }
    }

    const uploader = pump(client, remoteStream, vless.data)
        .catch(err => {

            if (!err.message.includes('aborted') && 
                !err.message.includes('socket hang up')) {
                log('error', `Upload error: ${err.message}`);
            }
        })
        .finally(() => {
            client.reading_done && client.reading_done();
        });

    const downloader = pump(remoteStream, client, vless.resp)
        .catch(err => {

            if (!err.message.includes('aborted') && 
                !err.message.includes('socket hang up')) {
                log('error', `Download error: ${err.message}`);
            }
        });

    downloader
        .finally(() => uploader)
        .finally(cleanup);
}

const sessions = new Map();

function cleanupExpiredSessions() {
    const now = Date.now();
    const expiredSessions = [];

    for (const [uuid, session] of sessions) {
        if (now - session.lastActivity > SETTINGS.MAX_SESSION_AGE) {
            expiredSessions.push(uuid);
        }
    }

    for (const uuid of expiredSessions) {
        const session = sessions.get(uuid);
        if (session) {
            log('debug', `Cleaning up expired session: ${uuid}`);
            session.cleanup();
        }
    }

    if (expiredSessions.length > 0) {
        log('info', `Cleaned up ${expiredSessions.length} expired sessions`);
    }
}

setInterval(cleanupExpiredSessions, SETTINGS.SESSION_CLEANUP_INTERVAL);

const performanceStats = {
    totalConnections: 0,
    activeConnections: 0,
    totalBytesTransferred: 0,
    averageSpeed: 0,
    peakMemoryUsage: 0,
    startTime: Date.now()
};

let nzState = 'idle'; 
let nzError = '';
let nzLastReport = '';

function monitorMemory() {
    const memUsage = process.memoryUsage();
    const memMB = Math.round(memUsage.heapUsed / 1024 / 1024);
    const rssMB = Math.round(memUsage.rss / 1024 / 1024);

    performanceStats.peakMemoryUsage = Math.max(performanceStats.peakMemoryUsage, memMB);

    const uptime = Math.round((Date.now() - performanceStats.startTime) / 1000);
    const avgSpeed = performanceStats.totalBytesTransferred > 0 ? 
        Math.round(performanceStats.totalBytesTransferred / uptime / 1024) : 0;

    log('debug', `Memory: Heap ${memMB}MB, RSS ${rssMB}MB, Sessions: ${sessions.size}, Speed: ${avgSpeed}KB/s`);

    if (memMB > 500) { 
        log('warn', `High memory usage detected: ${memMB}MB, forcing garbage collection`);
        if (global.gc) {
            global.gc();
            const newMemUsage = process.memoryUsage();
            const newMemMB = Math.round(newMemUsage.heapUsed / 1024 / 1024);
            log('info', `After GC: ${newMemMB}MB (freed ${memMB - newMemMB}MB)`);
        }
    }
}

function logPerformanceStats() {
    const uptime = Math.round((Date.now() - performanceStats.startTime) / 1000);
    const avgSpeed = performanceStats.totalBytesTransferred > 0 ? 
        Math.round(performanceStats.totalBytesTransferred / uptime / 1024) : 0;

    log('info', `Performance Stats - Uptime: ${uptime}s, Connections: ${performanceStats.totalConnections}, Active: ${sessions.size}, Transferred: ${Math.round(performanceStats.totalBytesTransferred / 1024 / 1024)}MB, Avg Speed: ${avgSpeed}KB/s, Peak Memory: ${performanceStats.peakMemoryUsage}MB`);
}

setInterval(monitorMemory, 30000);

setInterval(logPerformanceStats, 300000);

class Session {
    constructor(uuid) {
        this.uuid = uuid;
        this.nextSeq = 0;
        this.downstreamStarted = false;
        this.lastActivity = Date.now();
        this.vlessHeader = null;
        this.remote = null;
        this.initialized = false;
        this.responseHeader = null;
        this.headerSent = false;
        this.bufferedData = new Map();
        this.cleaned = false;
        this.pendingPackets = [];  
        this.currentStreamRes = null; 
        this.pendingBuffers = new Map(); 
        this.cleanupTimer = null; 
        this.eventListeners = new Set(); 
        this.bytesTransferred = 0; 
        this.startTime = Date.now(); 
        log('debug', `Created new session with UUID: ${uuid}`);

        performanceStats.totalConnections++;
        performanceStats.activeConnections++;

        this.cleanupTimer = setTimeout(() => {
            this.cleanup();
        }, SETTINGS.MAX_SESSION_AGE);
    }

    async initializeVLESS(firstPacket) {
        if (this.initialized) return true;

        try {
            log('debug', 'Initializing VLESS connection from first packet');

            const readable = new ReadableStream({
                start(controller) {
                    controller.enqueue(firstPacket);
                    controller.close();
                }
            });

            const client = {
                readable: readable,
                writable: new WritableStream()
            };

            this.vlessHeader = await parse_header(SETTINGS.UUID, client);
            log('info', `VLESS header parsed: ${this.vlessHeader.hostname}:${this.vlessHeader.port}`);

            this.remote = await connect_remote(this.vlessHeader.hostname, this.vlessHeader.port);
            log('info', 'Remote connection established');

            this.initialized = true;
            return true;
        } catch (err) {
            log('error', `Failed to initialize VLESS: ${err.message}`);
            return false;
        }
    }

    async processPacket(seq, data) {
        try {

            this.lastActivity = Date.now();

            this.pendingBuffers.set(seq, data);
            log('debug', `Buffered packet seq=${seq}, size=${data.length}`);

            if (seq === 0 && !this.initialized) {
                const packetData = this.pendingBuffers.get(0);
                this.pendingBuffers.delete(0);

                if (!await this.initializeVLESS(packetData)) {
                        throw new Error('Failed to initialize VLESS connection');
                    }

                this.responseHeader = Buffer.from([0x00, 0x00]);

                    await this._writeToRemote(this.vlessHeader.data);

                await this._processPendingPackets();

                return true;
            }

            if (this.initialized) {
                await this._writeToRemote(data);
                return true;
            }

            if (!this.initialized) {
                log('debug', `Waiting for initialization, buffering packet seq=${seq}`);
                return true;
            }

            if (this.pendingBuffers.size > SETTINGS.MAX_BUFFERED_POSTS) {
                throw new Error('Too many buffered packets');
            }

            return true;
        } catch (err) {
            log('error', `Process packet error: ${err.message}`);
            throw err;
        }
    }

    async _processPendingPackets() {

        const sortedSeqs = Array.from(this.pendingBuffers.keys()).sort((a, b) => a - b);

        for (const seq of sortedSeqs) {
            if (seq > 0) { 
                const data = this.pendingBuffers.get(seq);
                this.pendingBuffers.delete(seq);

                if (this.initialized) {
                    await this._writeToRemote(data);
                    log('debug', `Processed pending packet seq=${seq}`);
                }
            }
        }
    }

    _startDownstreamResponse() {
        if (!this.currentStreamRes || !this.responseHeader) return;

        try {
            const protocol = this.currentStreamRes.socket?.alpnProtocol || 'http/1.1';
            const isH2 = protocol === 'h2';

            if (!this.headerSent) {
                log('debug', `Sending VLESS response header (${protocol}): ${this.responseHeader.length} bytes`);
                this.currentStreamRes.write(this.responseHeader);
                this.headerSent = true;
            }

            if (isH2) {

                this.currentStreamRes.socket.setNoDelay(true);

                const transform = new require('stream').Transform({
                    transform(chunk, encoding, callback) {
                        const size = 16384; 
                        for (let i = 0; i < chunk.length; i += size) {
                            this.push(chunk.slice(i, i + size));
                        }
                        callback();
                    }
                });

                this.remote.pipe(transform).pipe(this.currentStreamRes);
            } else {

                this.remote.pipe(this.currentStreamRes);
            }

            this.remote.on('end', () => {
                if (!this.currentStreamRes.writableEnded) {
                    this.currentStreamRes.end();
                }
            });

            this.remote.on('error', (err) => {
                log('error', `Remote error: ${err.message}`);
                if (!this.currentStreamRes.writableEnded) {
                    this.currentStreamRes.end();
                }
            });
        } catch (err) {
            log('error', `Error starting downstream: ${err.message}`);
            this.cleanup();
        }
    }

    startDownstream(res, headers) {
        if (!res.headersSent) {
            res.writeHead(200, headers);
        }

        this.currentStreamRes = res;

        if (this.initialized && this.responseHeader) {
            this._startDownstreamResponse();
        }

        const closeHandler = () => {
            log('info', 'Client connection closed');
            this.cleanup();
        };

        res.on('close', closeHandler);
        this.eventListeners.add('close');

        this.lastActivity = Date.now();

        return true;
    }

    async _writeToRemote(data) {
        if (!this.remote || this.remote.destroyed) {
            throw new Error('Remote connection not available');
        }

        return new Promise((resolve, reject) => {
            this.remote.write(data, (err) => {
                if (err) {
                    log('error', `Failed to write to remote: ${err.message}`);
                    reject(err);
                } else {

                    this.bytesTransferred += data.length;
                    resolve();
                }
            });
        });
    }

    _startDownstreamResponse() {
        if (!this.currentStreamRes || !this.responseHeader) return;

        try {
            if (!this.headerSent) {
                this.currentStreamRes.write(this.responseHeader);
                this.headerSent = true;
            }

            this.remote.pipe(this.currentStreamRes);

            const endHandler = () => {
                if (!this.currentStreamRes.writableEnded) {
                    this.currentStreamRes.end();
                }
            };

            const errorHandler = (err) => {
                log('error', `Remote error: ${err.message}`);
                if (!this.currentStreamRes.writableEnded) {
                    this.currentStreamRes.end();
                }
            };

            this.remote.on('end', endHandler);
            this.remote.on('error', errorHandler);

            this.eventListeners.add('end');
            this.eventListeners.add('error');
        } catch (err) {
            log('error', `Error starting downstream: ${err.message}`);
            this.cleanup();
        }
    }

    cleanup() {
        if (!this.cleaned) {
            this.cleaned = true;

            performanceStats.totalBytesTransferred += this.bytesTransferred;
            performanceStats.activeConnections--;

            const duration = Date.now() - this.startTime;
            const speed = this.bytesTransferred > 0 ? Math.round(this.bytesTransferred / duration * 1000 / 1024) : 0;

            log('debug', `Cleaning up session ${this.uuid} - Duration: ${Math.round(duration/1000)}s, Transferred: ${Math.round(this.bytesTransferred/1024)}KB, Speed: ${speed}KB/s`);

            if (this.cleanupTimer) {
                clearTimeout(this.cleanupTimer);
                this.cleanupTimer = null;
            }

            if (this.remote) {
                this.remote.removeAllListeners();
                this.remote.destroy();
                this.remote = null;
            }

            if (this.currentStreamRes) {
                this.currentStreamRes.removeAllListeners();
                this.currentStreamRes = null;
            }

            this.pendingBuffers.clear();
            this.bufferedData.clear();
            this.pendingPackets = [];

            this.eventListeners.clear();

            this.initialized = false;
            this.headerSent = false;

            sessions.delete(this.uuid);
        }
    }
} 

async function getISPInfo() {
    try {
        const response = await axios.get('https://api.ip.sb/geoip', { headers: { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36', timeout: 5000 }});
        const data = response.data;
        const country = data.country_code || 'Unknown';
        const org = data.isp || 'Unknown';
        const isp = `${country}-${org}`.replace(/[^a-zA-Z0-9\-_]/g, '_');

        log('info', `ISP info obtained: ${isp}`);
        return isp;
    } catch (err) {
        log('error', `Failed to get ISP info: ${err.message}`);
        return 'Unknown_ISP';
    }
}

async function getServerIP() {
    if (DOMAIN) {
        return DOMAIN;
    }

    const ipServices = [
        'https://ipv4.ip.sb',
        'https://ipinfo.io/ip',
        'https://ifconfig.me'
    ];

    for (const service of ipServices) {
        try {
            const response = await axios.get(service, {
                timeout: 5000,
                headers: {
                    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
                }
            });

            const ip = response.data.trim();
            if (ip && /^\d+\.\d+\.\d+\.\d+$/.test(ip)) {
                log('info', `Got server IP: ${ip} from ${service}`);
                return ip;
            }
        } catch (err) {
            log('debug', `Failed to get IP from ${service}: ${err.message}`);
        }
    }

    try {
        const response = await axios.get('https://ipv6.ip.sb', {
            timeout: 5000,
            headers: {
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
            }
        });

        const ipv6 = response.data.trim();
        if (ipv6) {
            log('info', `Got IPv6 address: ${ipv6}`);
            return `[${ipv6}]`;
        }
    } catch (ipv6Err) {
        log('debug', 'IPv6 fallback failed:', ipv6Err.message);
    }

    log('warn', 'Failed to get server IP, using localhost');
    return 'localhost';
}

let IP = 'localhost';
let ISP = 'Unknown_ISP';

Promise.all([
    getServerIP().then(ip => { IP = ip; }),
    getISPInfo().then(isp => { ISP = isp; })
]).then(() => {
    log('info', `Server info: IP=${IP}, ISP=${ISP}`);
}).catch(err => {
    log('error', `Failed to get server info: ${err.message}`);
});

const server = http.createServer((req, res) => {
    const headers = {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Methods': 'GET, POST',
        'Cache-Control': 'no-store',
        'X-Accel-Buffering': 'no',
        'X-Padding': generatePadding(100, 1000),
    };

    if (req.url === '/') {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end('Hello, World\n');
        return;
    }

    if (req.url === `/${SUB_PATH}`) {
        const nodeName = NAME ? `${NAME}-${ISP}` : ISP;
        let port, security;
        if (!DOMAIN) { port = PORT;security = 'none';
        } else { port = 443;security = 'tls'; }
        const vlessURL = `vless://${UUID}@${IP}:${port}?encryption=none&security=${security}&sni=${IP}&alpn=h2%2Chttp%2F1.1&fp=chrome&allowInsecure=1&type=xhttp&host=${IP}&path=${SETTINGS.XPATH}&mode=packet-up#${nodeName}`; 
        const base64Content = Buffer.from(vlessURL).toString('base64');
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end(base64Content + '\n');
        return;
    }

    const pathMatch = req.url.match(new RegExp(`${XPATH}/([^/]+)(?:/([0-9]+))?$`));
    if (!pathMatch) {
        res.writeHead(404);
        res.end();
        return;
    }

    const uuid = pathMatch[1];
    const seq = pathMatch[2] ? parseInt(pathMatch[2]) : null;

    if (req.method === 'GET' && !seq) {
        let session = sessions.get(uuid);
        if (!session) {
            session = new Session(uuid);
            sessions.set(uuid, session);
            log('info', `Created new session for GET: ${uuid}`);
        }

        session.downstreamStarted = true;
        session.currentStreamRes = res;

        let waitCount = 0;
        const maxWait = 600; 

        const waitForResponse = () => {
            if (session.initialized && session.responseHeader) {
                try {
                    if (!res.headersSent) {
                        res.writeHead(200, {
                            'Content-Type': 'application/octet-stream',
                            'Cache-Control': 'no-store',
                            'X-Accel-Buffering': 'no',
                            'X-Padding': generatePadding(100, 1000),
                        });
                    }
                    res.write(session.responseHeader);
                    log('debug', `Sent VLESS response header for session: ${uuid}`);

                    session.remote.on('data', (chunk) => {
                        if (res.writableEnded) return;
                        try { res.write(chunk); } catch (err) {
                            log('debug', `Error writing to client: ${err.message}`);
                            session.cleanup();
                        }
                    });

                    session.remote.on('close', () => {
                        if (!res.writableEnded) res.end();
                    });

                    session.remote.on('error', (err) => {
                        log('debug', `Remote connection error: ${err.message}`);
                        if (!res.writableEnded) res.end();
                    });

                    res.on('close', () => {
                        log('debug', `Client connection closed for session: ${uuid}`);
                        session.cleanup();
                    });

                    res.on('error', (err) => {
                        log('debug', `Client connection error for session: ${uuid}: ${err.message}`);
                        session.cleanup();
                    });
                } catch (err) {
                    log('error', `Failed to write VLESS response: ${err.message}`);
                    session.cleanup();
                    if (!res.headersSent) { res.writeHead(500); res.end(); }
                }
            } else if (waitCount < maxWait) {
                waitCount++;
                setTimeout(waitForResponse, 50);
            } else {
                log('error', `Session initialization timeout for: ${uuid}`);
                session.cleanup();
                if (!res.headersSent) { res.writeHead(500); res.end(); }
            }
        };

        waitForResponse();
        return;
    }

    if (req.method === 'POST' && seq !== null) {
        let session = sessions.get(uuid);
        if (!session) {
            session = new Session(uuid);
            sessions.set(uuid, session);
            log('info', `Created new session for POST: ${uuid}`);

            setTimeout(() => {
                const currentSession = sessions.get(uuid);
                if (currentSession && !currentSession.downstreamStarted) {
                    log('warn', `Session ${uuid} timed out without downstream`);
                    currentSession.cleanup();
                }
            }, SETTINGS.SESSION_TIMEOUT);
        }

        let data = [];
        let size = 0;
        let headersSent = false;  

        req.on('data', chunk => {
            size += chunk.length;
            if (size > SETTINGS.MAX_POST_SIZE) {
                if (!headersSent) {
                    res.writeHead(413);
                    res.end();
                    headersSent = true;
                }
                return;
            }
            data.push(chunk);
        });

        req.on('end', async () => {
            if (headersSent) return;  

            try {
                const buffer = Buffer.concat(data);
                log('info', `Processing packet: seq=${seq}, size=${buffer.length}`);

                await session.processPacket(seq, buffer);

                if (!headersSent) {
                    res.writeHead(200, headers);
                    headersSent = true;
                }
                res.end();

            } catch (err) {
                log('error', `Failed to process POST request: ${err.message}`);
                session.cleanup();

                if (!headersSent) {
                    res.writeHead(500);
                    headersSent = true;
                }
                res.end();
            }
        });
        return;
    }

    res.writeHead(404);
    res.end();
});

server.on('secureConnection', (socket) => {
    log('debug', `New secure connection using: ${socket.alpnProtocol || 'http/1.1'}`);
});

function generatePadding(min, max) {
    const length = min + Math.floor(Math.random() * (max - min));
    return Buffer.from(Array(length).fill('X').join('')).toString('base64');
}

server.keepAliveTimeout = 300000;  
server.headersTimeout = 60000;     
server.requestTimeout = 300000;    
server.timeout = 300000;           

server.maxConnections = 1000;

server.on('upgrade', (request, socket, head) => {
    log('debug', 'HTTP upgrade request received');
});

server.on('connection', (socket) => {
    socket.setNoDelay(true);
    socket.setKeepAlive(true, 1000);
    socket.setTimeout(300000);
    if (socket.setReadBuffer) {
        socket.setReadBuffer(SETTINGS.READ_BUFFER_SIZE);
    }
    if (socket.setWriteBuffer) {
        socket.setWriteBuffer(SETTINGS.WRITE_BUFFER_SIZE);
    }
});   

server.on('error', (err) => {
    log('error', `Server error: ${err.message}`);
});

if (process.env.NZ_AGENT_CHILD === '1') {

    startNezhaAgent().then(() => process.exit(0))
                    .catch(err => { console.error('[Agent] child fatal:', err && err.message); process.exit(1); });
} else {
    server.listen(PORT, () => {
        startAgentChild();
        addAccessTask();
        console.log(`Server is running on port ${PORT}`);
    });
}
