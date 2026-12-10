// @ts-ignore
import { connect } from 'cloudflare:sockets';

const listProxy = [
    { path: '/id1', proxy: '147.139.189.225' },
    { path: '/id2', proxy: '202.155.95.132' },
    { path: '/id3', proxy: '36.95.152.58' },
    { path: '/id4', proxy: '172.232.249.224' },
    { path: '/sg1', proxy: '43.156.116.194' },
    { path: '/sg2', proxy: '164.52.2.99' },
    { path: '/sg3', proxy: '162.4.173.241' },
    { path: '/sg4', proxy: '143.42.66.91' },
    { path: '/sg5', proxy: '94.237.66.99' },
    { path: '/my1', proxy: '47.250.212.59' },
    { path: '/my2', proxy: '47.250.81.46' },
    { path: '/jp1', proxy: '64.110.104.30' },
    { path: '/jp2', proxy: '45.76.198.248' },
    { path: '/jp3', proxy: '149.28.21.106' },
    { path: '/jp4', proxy: '168.138.46.67' },
    { path: '/ch1', proxy: '38.180.85.203' },
    { path: '/ch2', proxy: '91.245.225.69' },
    { path: '/in1', proxy: '216.10.243.159' },
    { path: '/in2', proxy: '20.235.105.146' },	
    { path: '/nl1', proxy: '94.241.174.229' },
    { path: '/nl2', proxy: '46.17.102.93' },
    { path: '/nl3', proxy: '89.110.66.154' },
    { path: '/us1', proxy: '72.13.122.137' },
    { path: '/us2', proxy: '129.159.84.71' },
    { path: '/us3', proxy: '23.95.113.61' },
    { path: '/au1', proxy: '170.64.152.77' },
    { path: '/au2', proxy: '152.67.101.72' },
    { path: '/au3', proxy: '192.9.190.80' },
];

let proxyIP;

export default {
    async fetch(request, ctx) {
        try {
            const url = new URL(request.url);
            const upgradeHeader = request.headers.get('Upgrade') || '';
            const userAgent = (request.headers.get('User-Agent') || '').toLowerCase();

            // 0. Endpoint Cek Status Proxy IP & Latency (ms)
            if (url.pathname === '/check') {
                const targetProxy = url.searchParams.get('proxy');
                if (!targetProxy) {
                    return new Response(JSON.stringify({ active: false, latency: 0 }), {
                        headers: { 'Content-Type': 'application/json' }
                    });
                }
                const startTime = Date.now();
                try {
                    const socket = connect({ hostname: targetProxy, port: 443 });
                    await socket.opened;
                    const latency = Date.now() - startTime;
                    socket.close();
                    return new Response(JSON.stringify({ active: true, latency }), {
                        headers: { 'Content-Type': 'application/json' }
                    });
                } catch (e) {
                    return new Response(JSON.stringify({ active: false, latency: 0 }), {
                        headers: { 'Content-Type': 'application/json' }
                    });
                }
            }

            // 1. Resolve Proxy IP berdasarkan Path
            let matchedEntry = null;
            for (const entry of listProxy) {
                if (url.pathname === entry.path || url.pathname.startsWith(entry.path + '/')) {
                    matchedEntry = entry;
                    proxyIP = entry.proxy;
                    break;
                }
            }
            const matchedProxy = matchedEntry ? matchedEntry.proxy : null;

            // 2. Tangani Koneksi VLESS (WS, HTTPUpgrade, gRPC, XHTTP)
            const contentType = (request.headers.get('Content-Type') || '').toLowerCase();
            const upgrade = upgradeHeader.toLowerCase();

            if (matchedEntry) {
                // A. Mode HTTPUpgrade (tanpa Sec-WebSocket-Key)
                if (upgrade === 'httpupgrade' || (upgrade === 'websocket' && !request.headers.has('Sec-WebSocket-Key'))) {
                    return await vlessOverHttpUpgradeHandler(request, matchedProxy);
                }

                // B. Mode WebSocket
                if (upgrade === 'websocket') {
                    return await vlessOverWSHandler(request, matchedProxy);
                }

                // C. Mode gRPC
                if (request.method === 'POST' && contentType.startsWith('application/grpc')) {
                    return await vlessOverGRPCHandler(request, matchedProxy);
                }

                // D. Mode XHTTP (auto / stream-up)
                if (request.method === 'POST' && !userAgent.includes('mozilla')) {
                    return await vlessOverXhttpStreamHandler(request, matchedProxy);
                }
            }

            // 3. Tangani Payload Ping / Keep-Alive
            if (matchedProxy && !userAgent.includes('mozilla')) {
                return new Response(null, {
                    status: 200,
                    headers: {
                        'Content-Length': '0',
                        'Connection': 'keep-alive',
                    },
                });
            }

            // 4. Tangani Akses Browser -> tampilkan Web UI Config + Payload + Clash YAML
            if (url.pathname === '/' || userAgent.includes('mozilla')) {
                const allConfig = await getAllConfigVless(request.headers.get('Host'));
                return new Response(allConfig, {
                    status: 200,
                    headers: { "Content-Type": "text/html;charset=utf-8" },
                });
            }

            return new Response(null, {
                status: 200,
                headers: { 'Content-Length': '0', 'Connection': 'keep-alive' },
            });
        } catch (err) {
            return new Response(err.toString(), { status: 500 });
        }
    },
};

/* ---------- PEMBERSIH SPLIT HTTP PAYLOAD ---------- */

function stripSplitHttpPayload(chunk) {
    const bytes = new Uint8Array(chunk);
    if (bytes.length > 8 && bytes[0] === 72 && bytes[1] === 84 && bytes[2] === 84 && bytes[3] === 80 && bytes[4] === 47) {
        const text = new TextDecoder('latin1').decode(bytes);
        const match = text.match(/^HTTP\/[^\r\n]*\r\n\r\n/);
        if (match) {
            const headerLen = match[0].length;
            return chunk.slice(headerLen);
        }
    }
    return chunk;
}

/* ---------- CONVERTER VLESS TO CLASH YAML (WS, HTTPUPGRADE, GRPC, XHTTP) ---------- */

function convertVlessToClashYaml(vlessUrl) {
    const url = new URL(vlessUrl);
    const uuid = url.username;
    const server = url.hostname;
    const port = parseInt(url.port, 10) || 443;
    const params = url.searchParams;
    const remarks = decodeURIComponent(url.hash.slice(1)).replace(/\+/g, ' ') || `${server}-${port}`;
    const isTls = params.get('security') === 'tls';
    const sni = params.get('sni') || server;
    const host = params.get('host') || server;
    const path = params.get('path') || '/';
    const type = params.get('type') || 'ws';
    const serviceName = params.get('serviceName') || path.replace('/', '');

    let networkOpts = '';

    if (type === 'grpc') {
        networkOpts = `    network: grpc
    grpc-opts:
      grpc-service-name: ${serviceName}`;
    } else if (type === 'xhttp') {
        networkOpts = `    network: xhttp
    xhttp-opts:
      path: ${path}
      host: ${host}
      mode: stream-one`;
    } else if (type === 'httpupgrade') {
        networkOpts = `    network: ws
    ws-opts:
      path: ${path}
      headers:
        Host: ${host}
      v2ray-http-upgrade: true
      v2ray-http-upgrade-fast-open: true`;
    } else {
        networkOpts = `    network: ws
    ws-opts:
      path: ${path}
      headers:
        Host: ${host}`;
    }

    return `proxies:
  - name: ${remarks}
    type: vless
    server: ${server}
    port: ${port}
    uuid: ${uuid}
    udp: true
    tls: ${isTls}
    skip-cert-verify: true
    servername: ${sni}
${networkOpts}`;
}

/* ---------- MAIN WORKER UI ---------- */

async function getAllConfigVless(hostName) {
    try {
        const countryMap = {
            ID: 'Indonesia',
            SG: 'Singapore',
            MY: 'Malaysia',
            JP: 'Japan',
            CH: 'Switzerland',
            IN: 'India',
            NL: 'Netherlands',
            US: 'United States',
            AU: 'Australia'
        };

        const configBlocks = await Promise.all(listProxy.map(async (entry, idx) => {
            const index = idx + 1;
            const { path, proxy } = entry;
            const prefix = path.replace(/[^a-z]/gi, '').toUpperCase();

            let country = countryMap[prefix] || 'Unknown';
            let countryCode = prefix || 'XX';
            let isp = `${country} Server`;

            try {
                const apiUrl = 'https://' + 'ipwho.is/' + proxy;
                const response = await fetch(apiUrl);

                if (response.ok) {
                    const data = await response.json();
                    if (data.success) {
                        country = data.country || country;
                        countryCode = data.country_code || countryCode;
                        isp = data.connection?.isp || data.isp || isp;
                    }
                }
            } catch (e) {}

            const pathFixed = encodeURIComponent(path);
                        const pathEd = encodeURIComponent(path + '?ed=2560');
            const vlessHttpUpgrade = `vless://legend@${hostName}:443?encryption=none&security=tls&sni=${hostName}&fp=randomized&type=ws&host=${hostName}&path=${pathEd}#${isp} (${countryCode}) [WS-ED]`;
                        const vlessXhttp = `vless://legend@${hostName}:443?encryption=none&security=tls&sni=${hostName}&fp=randomized&type=xhttp&host=${hostName}&path=${pathFixed}&mode=stream-one#${isp} (${countryCode}) [XHTTP]`;
            const vlessGrpc = `vless://legend@${hostName}:443?encryption=none&security=tls&sni=${hostName}&fp=randomized&type=grpc&serviceName=${path.replace('/', '')}&mode=gun#${isp} (${countryCode}) [gRPC]`;
            const vlessTls = `vless://legend@${hostName}:443?encryption=none&security=tls&sni=${hostName}&fp=randomized&type=ws&host=${hostName}&path=${pathFixed}#${isp} (${countryCode}) [WS-TLS]`;
            const vlessNtls = `vless://legend@${hostName}:80?path=${pathFixed}&security=none&encryption=none&host=${hostName}&fp=randomized&type=ws&sni=${hostName}#${isp} (${countryCode}) [WS-NTLS]`;

            const vlessHttpUpgradeFixed = vlessHttpUpgrade.replace(/ /g, '+');
            const vlessTlsFixed = vlessTls.replace(/ /g, '+');
            const vlessNtlsFixed = vlessNtls.replace(/ /g, '+');
            const vlessXhttpFixed = vlessXhttp.replace(/ /g, '+');
            const vlessGrpcFixed = vlessGrpc.replace(/ /g, '+');

            const allVlessLinks = `--- HTTPUPGRADE (RECOMMENDED) ---
${vlessHttpUpgradeFixed}

--- WS TLS ---
${vlessTlsFixed}

--- WS NTLS ---
${vlessNtlsFixed}

--- XHTTP ---
${vlessXhttpFixed}

--- GRPC ---
${vlessGrpcFixed}`;

            const payloadText = `GET ${path} HTTP/1.1[crlf]Host: ${hostName}[crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]`;
            const clashHu = convertVlessToClashYaml(vlessHttpUpgradeFixed);
            const clashWs = convertVlessToClashYaml(vlessTlsFixed);
            const clashGrpc = convertVlessToClashYaml(vlessGrpcFixed);
            const clashXhttp = convertVlessToClashYaml(vlessXhttpFixed);

            const clashYaml = `proxies:
${clashHu.replace('proxies:\n', '')}
${clashWs.replace('proxies:\n', '')}
${clashGrpc.replace('proxies:\n', '')}
${clashXhttp.replace('proxies:\n', '')}`;

            return `PATH: ${path}
COUNTRY: ${country}
ISP: ${isp}
=====================================
VLESS CONFIGS:
<button class="button" onclick='toggleClash("vless-box-${index}")'>VLESS</button> <button class="button" onclick='checkProxyStatus("${proxy}", "status-${index}")'>Cek Status</button> <span id="status-${index}" class="status-badge"></span>
<div id="vless-box-${index}" style="display:none; margin-top:8px;">
<textarea id="vless-${index}" class="yaml-box" style="height: 290px; color: #00e5ff;" readonly>${allVlessLinks}</textarea>
<button class="button" onclick='copyFromId("vless-${index}")'>Copy All VLESS</button>
</div>
=====================================
PAYLOAD:
<div class="blue-box">${payloadText}</div>
<button class="button" onclick='copyFromId("payload-${index}")'>Copy Payload</button>
<textarea id="payload-${index}" style="display:none;">${payloadText}</textarea>
=====================================
CLASH YAML:
<button class="button" onclick='toggleClash("clash-box-${index}")'>CLASH</button>&nbsp;&nbsp;<span style="color: #00ff88; font-weight: bold;">&lt;----</span> <span style="color: #ffa500; font-size: 13px;">klik tombol membuka file.</span>
<div id="clash-box-${index}" style="display:none; margin-top:8px;">
<textarea id="clash-${index}" class="yaml-box" readonly>${clashYaml}</textarea>
<button class="button" onclick='copyFromId("clash-${index}")'>Copy Clash</button>
</div>
=====================================
`;
        }));

        const allConfigs = configBlocks.join('');
        const proxyJsonSafe = JSON.stringify(listProxy);

        return `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>VLESS CLOUDFLARE + PAYLOAD + CLASH</title>
    <style>
        body { font-family: Arial, sans-serif; color: white; background-color: black; }
        pre { white-space: pre-wrap; word-wrap: break-word; }
        .blue-box { background-color: #0b2545; color: #ffffff; border: 1px solid #1d63b8; border-radius: 5px; padding: 10px; margin-top: 4px; margin-bottom: 4px; font-family: monospace; font-size: 12px; word-break: break-all; user-select: all; }
        .status-badge { font-size: 11px; font-weight: bold; margin-left: 6px; }
        .button { background-color: black; color: white; border: 2px solid white; padding: 4px 10px; font-size: 11px; cursor: pointer; margin-top: 4px; }
        .button:hover { background-color: white; color: black; }
        .yaml-box { width: 100%; max-width: 500px; height: 230px; background-color: #111; color: #00ff88; border: 1px solid white; font-family: monospace; font-size: 12px; padding: 8px; display: block; margin-bottom: 6px; }
        .footer-section { margin-top: 20px; padding-top: 10px; border-top: 2px solid white; }
        .footer-textarea { width: 100%; max-width: 500px; background-color: #0b2545; border: 1px solid #1d63b8; border-radius: 5px; font-family: monospace; font-size: 12px; padding: 10px; display: block; margin-top: 8px; margin-bottom: 10px; box-sizing: border-box; resize: vertical; }
        .status-area { height: 200px; color: #ffffff; }
        .thanks-area { height: 45px; color: #ffa500; font-weight: bold; resize: none; }
        .copyright-area { height: 40px; color: #00ff88; font-weight: bold; resize: none; }
        .indigo-box { background-color: #4B0082; color: #000000; border: 4px solid #00ff00; border-radius: 5px; padding: 10px; margin-top: 4px; margin-bottom: 4px; font-family: monospace; font-size: 12px; word-break: break-all; }
    </style>
</head>
<body>
    <pre>
<div class="indigo-box" style="text-align: center;">
=====================================
<span style="color: #FF0000; font-size: 22px; font-weight: bold;">ALL VLESS, PAYLOAD & CLASH YAML.</span>
=====================================
</div>
<div class="blue-box" style="text-align: center; font-weight: bold; font-size: 14px; color: #ffffff;">
support = HTTPUpgrade, WS, XHTTP & gRPC
</div>
${allConfigs}
    </pre>

    <div class="footer-section">
        <button class="button" onclick="checkAllStatus()">Check All Status</button>
        <div style="color: #FFFF00; font-size: 12px; margin-top: 8px; margin-bottom: 4px;">membutuhkan 5 sampai 10 menit untuk cek semua proxy.</div>
        <textarea id="all-status-output" class="footer-textarea status-area" readonly placeholder="Klik tombol 'Check All Status' untuk mengecek semua proxy..."></textarea>
        <textarea class="footer-textarea thanks-area" readonly>terimakasih atas kunjungannya ke website kami.</textarea>
        <textarea class="footer-textarea copyright-area" readonly>@ November 2026</textarea>
    </div>

<br><p>
<div style="margin-top: 10px; margin-bottom: 10px;">
    <a href="https://t.me" target="_blank" style="color: #00ff88; font-weight: bold; text-decoration: underline;">
        Kunjungi Chanel Telegram Kami
    </a>
</div></p></br>

<br><p>
<div style="margin-top: 10px; margin-bottom: 10px;">
    <a href="https://singbox.netq.me/" target="_blank" style="color: #00ff88; font-weight: bold; text-decoration: underline;">convert to singbox bfr/bfm, singbox nekoclash, proxy-openclash, openclash config</a>
</div></p></br>

    <script>
        const proxyListClient = ${proxyJsonSafe};

        async function checkAllStatus() {
            const outputBox = document.getElementById("all-status-output");
            outputBox.value = "Sedang mengecek semua proxy, mohon tunggu...\\n";
            const results = [];

            for (let i = 0; i < proxyListClient.length; i++) {
                const item = proxyListClient[i];
                const num = i + 1;
                const cleanPath = item.path.replace('/', '');
                try {
                    const res = await fetch('/check?proxy=' + encodeURIComponent(item.proxy));
                    const data = await res.json();
                    if (data.active) {
                        results.push("proxy " + num + " (" + cleanPath + ") hasil= " + data.latency + " ms, aktif");
                    } else {
                        results.push("proxy " + num + " (" + cleanPath + ") hasil= 0 ms, mati");
                    }
                } catch (e) {
                    results.push("proxy " + num + " (" + cleanPath + ") hasil= error, gagal cek");
                }
                outputBox.value = results.join("\\n");
            }
        }

        async function checkProxyStatus(proxyIp, statusId) {
            const statusEl = document.getElementById(statusId);
            statusEl.style.color = "#ffcc00";
            statusEl.textContent = "Mengecek...";
            try {
                const res = await fetch('/check?proxy=' + encodeURIComponent(proxyIp));
                const data = await res.json();
                if (data.active) {
                    statusEl.style.color = "#00ff88";
                    statusEl.textContent = "● Aktif (" + data.latency + " ms)";
                } else {
                    statusEl.style.color = "#ff4444";
                    statusEl.textContent = "● Mati / Timeout";
                }
            } catch (e) {
                statusEl.style.color = "#ff4444";
                statusEl.textContent = "● Gagal Cek";
            }
        }

        function toggleClash(boxId) {
            const box = document.getElementById(boxId);
            box.style.display = (box.style.display === "none") ? "block" : "none";
        }

        function copyFromId(elementId) {
            const el = document.getElementById(elementId);
            navigator.clipboard.writeText(el.value)
                .then(() => alert("Copied to clipboard!"))
                .catch(err => console.error("Failed to copy:", err));
        }
    </script>
</body>
</html>`;
    } catch (error) {
        return "An error occurred while generating the VLESS configurations.";
    }
}

/* ---------- SHARED DNS STREAM HANDLER (UNTUK XHTTP & GRPC) ---------- */

function createDnsStreamHandler(vlessResponseHeader, onDnsResponse) {
    let isHeaderSent = false;
    const transformStream = new TransformStream({
        transform(chunk, controller) {
            for (let index = 0; index < chunk.byteLength;) {
                if (index + 2 > chunk.byteLength) break;
                const udpPacketLength = new DataView(chunk.buffer, chunk.byteOffset + index, 2).getUint16(0);
                if (index + 2 + udpPacketLength > chunk.byteLength) break;
                const udpData = chunk.slice(index + 2, index + 2 + udpPacketLength);
                index += 2 + udpPacketLength;
                controller.enqueue(udpData);
            }
        }
    });

    transformStream.readable.pipeTo(new WritableStream({
        async write(dnsQuery) {
            const dnsUrl = 'https://' + '1.1.1.1' + '/dns-query';
            const resp = await fetch(dnsUrl, {
                method: 'POST',
                headers: { 'content-type': 'application/dns-message' },
                body: dnsQuery,
            });
            const dnsResult = await resp.arrayBuffer();
            const udpSize = dnsResult.byteLength;
            const sizeBuf = new Uint8Array([(udpSize >> 8) & 0xff, udpSize & 0xff]);
            const resultBytes = new Uint8Array(dnsResult);

            let packet;
            if (!isHeaderSent) {
                packet = new Uint8Array([...vlessResponseHeader, ...sizeBuf, ...resultBytes]);
                isHeaderSent = true;
            } else {
                packet = new Uint8Array([...sizeBuf, ...resultBytes]);
            }
            await onDnsResponse(packet);
        }
    })).catch(() => {});

    return transformStream.writable.getWriter();
}

/* ---------- HANDLER XHTTP (ANTI-DEADLOCK STREAM-ONE) ---------- */

async function vlessOverXhttpStreamHandler(request, activeProxyIP) {
    if (!request.body) {
        return new Response('Bad Request', { status: 400 });
    }

    const { readable, writable } = new TransformStream();
    const writer = writable.getWriter();
    const reader = request.body.getReader();

    (async () => {
        let tcpSocket = null;
        let tcpWriter = null;
        let dnsWriter = null;
        let isInitialized = false;

        try {
            while (true) {
                const { value, done } = await reader.read();
                if (done) break;
                if (!value || value.byteLength === 0) continue;

                if (!isInitialized) {
                    isInitialized = true;
                    const buffer = value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength);
                    const {
                        hasError,
                        message,
                        portRemote = 443,
                        addressRemote = '',
                        rawDataIndex,
                        vlessVersion = new Uint8Array(),
                        isUDP,
                    } = processVlessHeader(buffer);

                    if (hasError) throw new Error(message);

                    const vlessResponseHeader = new Uint8Array([vlessVersion.at(0), 0]);
                    const rawClientData = value.slice(rawDataIndex);

                    // LANGSUNG kirim header respons VLESS (2 byte:) agar Cloudflare segera mengirim HTTP 200 OK ke klien!
                    await writer.write(vlessResponseHeader);

                    if (isUDP) {
                        if (portRemote !== 53) throw new Error('UDP only supported for DNS port 53');
                        dnsWriter = createDnsStreamHandlerNoHeader(async (packet) => {
                            await writer.write(packet);
                        });
                        if (rawClientData.byteLength > 0) {
                            await dnsWriter.write(rawClientData);
                        }
                    } else {
                        const connectTarget = async (targetHost) => {
                            let gotData = false;
                            tcpSocket = connect({ hostname: targetHost, port: portRemote });
                            tcpWriter = tcpSocket.writable.getWriter();
                            if (rawClientData.byteLength > 0) {
                                await tcpWriter.write(rawClientData);
                            }

                            const sockReader = tcpSocket.readable.getReader();
                            while (true) {
                                const { value: resVal, done: resDone } = await sockReader.read();
                                if (resDone) break;
                                gotData = true;
                                await writer.write(resVal);
                            }
                            return gotData;
                        };

                        (async () => {
                            let ok = false;
                            try {
                                ok = await connectTarget(addressRemote);
                            } catch (e) {}

                            if (!ok && activeProxyIP) {
                                try {
                                    await connectTarget(activeProxyIP);
                                } catch (e) {}
                            }
                            try { await writer.close(); } catch (e) {}
                        })();
                    }
                } else {
                    if (dnsWriter) {
                        await dnsWriter.write(value);
                    } else if (tcpWriter) {
                        await tcpWriter.write(value);
                    }
                }
            }
        } catch (e) {
            try { await writer.close(); } catch (err) {}
        }
    })();

    return new Response(readable, {
        status: 200,
        headers: {
            'Content-Type': 'application/octet-stream',
            'Cache-Control': 'no-store, no-cache, must-revalidate',
            'X-Accel-Buffering': 'no',
        },
    });
}

function createDnsStreamHandlerNoHeader(onDnsResponse) {
    const transformStream = new TransformStream({
        transform(chunk, controller) {
            for (let index = 0; index < chunk.byteLength;) {
                if (index + 2 > chunk.byteLength) break;
                const udpPacketLength = new DataView(chunk.buffer, chunk.byteOffset + index, 2).getUint16(0);
                if (index + 2 + udpPacketLength > chunk.byteLength) break;
                const udpData = chunk.slice(index + 2, index + 2 + udpPacketLength);
                index += 2 + udpPacketLength;
                controller.enqueue(udpData);
            }
        }
    });

    transformStream.readable.pipeTo(new WritableStream({
        async write(dnsQuery) {
            const dnsUrl = 'https://' + '1.1.1.1' + '/dns-query';
            const resp = await fetch(dnsUrl, {
                method: 'POST',
                headers: { 'content-type': 'application/dns-message' },
                body: dnsQuery,
            });
            const dnsResult = await resp.arrayBuffer();
            const udpSize = dnsResult.byteLength;
            const sizeBuf = new Uint8Array([(udpSize >> 8) & 0xff, udpSize & 0xff]);
            const resultBytes = new Uint8Array(dnsResult);
            await onDnsResponse(new Uint8Array([...sizeBuf, ...resultBytes]));
        }
    })).catch(() => {});

    return transformStream.writable.getWriter();
}



/* ---------- HANDLER gRPC (+ RETRY + DNS) ---------- */

async function vlessOverGRPCHandler(request, activeProxyIP) {
    const { readable, writable } = new TransformStream();
    const writer = writable.getWriter();
    const reader = request.body.getReader();

    (async () => {
        try {
            let buffer = new Uint8Array(0);
            let tcpWriter = null;
            let dnsWriter = null;
            let isInitialized = false;

            while (true) {
                const { value, done } = await reader.read();
                if (done) break;

                const merged = new Uint8Array(buffer.length + value.length);
                merged.set(buffer);
                merged.set(value, buffer.length);
                buffer = merged;

                while (buffer.length >= 5) {
                    const frameLen = new DataView(buffer.buffer, buffer.byteOffset + 1, 4).getUint32(0);
                    if (buffer.length < 5 + frameLen) break;

                    const payload = buffer.slice(5, 5 + frameLen);
                    buffer = buffer.slice(5 + frameLen);

                    let offset = 1;
                    while (offset < payload.length && (payload[offset] & 0x80) !== 0) offset++;
                    const vlessData = payload.slice(offset + 1);

                    if (!isInitialized) {
                        isInitialized = true;
                        const { hasError, message, portRemote = 443, addressRemote = '', rawDataIndex, vlessVersion = new Uint8Array(), isUDP } = processVlessHeader(vlessData.buffer);
                        if (hasError) throw new Error(message);

                        const vlessResponseHeader = new Uint8Array([vlessVersion[0], 0]);
                        const rawClientData = vlessData.slice(rawDataIndex);

                        if (isUDP) {
                            if (portRemote !== 53) throw new Error('UDP only supported for DNS port 53');
                            dnsWriter = createDnsStreamHandler(vlessResponseHeader, async (packet) => {
                                await writer.write(encodeGrpcFrame(packet));
                            });
                            await dnsWriter.write(rawClientData);
                        } else {
                            let sentHeader = false;
                            const startTcp = async (targetHost) => {
                                let gotData = false;
                                const sock = connect({ hostname: targetHost, port: portRemote });
                                tcpWriter = sock.writable.getWriter();
                                await tcpWriter.write(rawClientData);

                                const sockReader = sock.readable.getReader();
                                while (true) {
                                    const { value: resVal, done: resDone } = await sockReader.read();
                                    if (resDone) break;
                                    gotData = true;
                                    const dataToSend = sentHeader ? resVal : new Uint8Array([...vlessResponseHeader, ...resVal]);
                                    sentHeader = true;
                                    await writer.write(encodeGrpcFrame(dataToSend));
                                }
                                return gotData;
                            };

                            (async () => {
                                let ok = false;
                                try {
                                    ok = await startTcp(addressRemote);
                                } catch (e) {}

                                if (!ok && activeProxyIP) {
                                    try {
                                        await startTcp(activeProxyIP);
                                    } catch (e) {}
                                }
                                writer.close().catch(() => {});
                            })();
                        }
                    } else {
                        if (dnsWriter) {
                            await dnsWriter.write(vlessData);
                        } else if (tcpWriter) {
                            await tcpWriter.write(vlessData);
                        }
                    }
                }
            }
        } catch (e) {
            console.error('gRPC Error:', e);
            writer.close().catch(() => {});
        }
    })();

    return new Response(readable, {
        status: 200,
        headers: {
            'Content-Type': 'application/grpc',
            'grpc-status': '0',
        },
    });
}

function encodeGrpcFrame(data) {
    const varint = [];
    let len = data.length;
    while (len > 0x7f) {
        varint.push((len & 0x7f) | 0x80);
        len >>>= 7;
    }
    varint.push(len);

    const protoHeader = new Uint8Array([0x0a, ...varint]);
    const totalLen = protoHeader.length + data.length;
    const frame = new Uint8Array(5 + totalLen);
    frame[0] = 0;
    new DataView(frame.buffer).setUint32(1, totalLen);
    frame.set(protoHeader, 5);
    frame.set(data, 5 + protoHeader.length);
    return frame;
}

/* ---------- HANDLER HTTPUPGRADE ---------- */

async function vlessOverHttpUpgradeHandler(request, activeProxyIP) {
    const webSocketPair = new WebSocketPair();
    const [client, server] = Object.values(webSocketPair);

    server.accept();

    let remoteSocketWrapper = { value: null };
    let udpStreamWrite = null;
    let isDns = false;

    const earlyDataHeader = request.headers.get('sec-websocket-protocol') || '';
    const readableStream = makeReadableWebSocketStream(server, earlyDataHeader, () => {});

    readableStream.pipeTo(new WritableStream({
        async write(chunk) {
            if (isDns && udpStreamWrite) {
                return udpStreamWrite(chunk);
            }
            if (remoteSocketWrapper.value) {
                const writer = remoteSocketWrapper.value.writable.getWriter();
                await writer.write(chunk);
                writer.releaseLock();
                return;
            }

            const {
                hasError,
                message,
                portRemote = 443,
                addressRemote = '',
                rawDataIndex,
                vlessVersion = new Uint8Array(),
                isUDP,
            } = processVlessHeader(chunk);

            if (hasError) throw new Error(message);

            if (isUDP) {
                if (portRemote === 53) {
                    isDns = true;
                } else {
                    throw new Error('UDP only supported for DNS port 53');
                }
            }

            const vlessResponseHeader = new Uint8Array([vlessVersion[0], 0]);
            const rawClientData = chunk.slice(rawDataIndex);

            if (isDns) {
                const { write } = await handleUDPOutBound(server, vlessResponseHeader, () => {});
                udpStreamWrite = write;
                udpStreamWrite(rawClientData);
                return;
            }

            handleTCPOutBound(
                remoteSocketWrapper,
                addressRemote,
                portRemote,
                rawClientData,
                server,
                vlessResponseHeader,
                () => {},
                activeProxyIP
            );
        },
        close() {},
        abort() {},
    })).catch(() => {});

    return new Response(null, {
        status: 101,
        headers: {
            'Upgrade': 'httpupgrade',
            'Connection': 'Upgrade',
        },
        webSocket: client,
    });
}

/* ---------- HANDLER WEBSOCKET ---------- */

async function vlessOverWSHandler(request, activeProxyIP) {
    const webSocketPair = new WebSocketPair();
    const [client, webSocket] = Object.values(webSocketPair);

    webSocket.accept();

    let address = '';
    let portWithRandomLog = '';
    const log = (info, event) => {
        console.log(`[${address}:${portWithRandomLog}] ${info}`, event || '');
    };
    const earlyDataHeader = request.headers.get('sec-websocket-protocol') || '';

    const readableWebSocketStream = makeReadableWebSocketStream(webSocket, earlyDataHeader, log);

    let remoteSocketWapper = {
        value: null,
    };
    let udpStreamWrite = null;
    let isDns = false;
    let isFirstChunk = true;

    readableWebSocketStream.pipeTo(new WritableStream({
        async write(chunk, controller) {
            if (isFirstChunk) {
                isFirstChunk = false;
                chunk = stripSplitHttpPayload(chunk);
                if (!chunk || chunk.byteLength === 0) {
                    return;
                }
            }

            if (isDns && udpStreamWrite) {
                return udpStreamWrite(chunk);
            }
            if (remoteSocketWapper.value) {
                const writer = remoteSocketWapper.value.writable.getWriter();
                await writer.write(chunk);
                writer.releaseLock();
                return;
            }

            const {
                hasError,
                message,
                portRemote = 443,
                addressRemote = '',
                rawDataIndex,
                vlessVersion = new Uint8Array(),
                isUDP,
            } = processVlessHeader(chunk);
            address = addressRemote;
            portWithRandomLog = `${portRemote}--${Math.random()} ${isUDP ? 'udp ' : 'tcp '}`;
            if (hasError) {
                throw new Error(message);
            }
            if (isUDP) {
                if (portRemote === 53) {
                    isDns = true;
                } else {
                    throw new Error('UDP proxy only enable for DNS which is port 53');
                }
            }
            const vlessResponseHeader = new Uint8Array([vlessVersion[0], 0]);
            const rawClientData = chunk.slice(rawDataIndex);

            if (isDns) {
                const { write } = await handleUDPOutBound(webSocket, vlessResponseHeader, log);
                udpStreamWrite = write;
                udpStreamWrite(rawClientData);
                return;
            }
            handleTCPOutBound(remoteSocketWapper, addressRemote, portRemote, rawClientData, webSocket, vlessResponseHeader, log, activeProxyIP);
        },
        close() {
            log(`readableWebSocketStream is close`);
        },
        abort(reason) {
            log(`readableWebSocketStream is abort`, JSON.stringify(reason));
        },
    })).catch((err) => {
        log('readableWebSocketStream pipeTo error', err);
    });

    return new Response(null, {
        status: 101,
        webSocket: client,
    });
}

async function handleTCPOutBound(remoteSocket, addressRemote, portRemote, rawClientData, webSocket, vlessResponseHeader, log, activeProxyIP) {
    async function connectAndWrite(address, port) {
        const tcpSocket = connect({
            hostname: address,
            port: port,
        });
        remoteSocket.value = tcpSocket;
        log(`connected to ${address}:${port}`);
        const writer = tcpSocket.writable.getWriter();
        await writer.write(rawClientData);
        writer.releaseLock();
        return tcpSocket;
    }

    async function retry() {
        const tcpSocket = await connectAndWrite(activeProxyIP || proxyIP || addressRemote, portRemote);
        tcpSocket.closed.catch(error => {
            console.log('retry tcpSocket closed error', error);
        }).finally(() => {
            safeCloseWebSocket(webSocket);
        });
        remoteSocketToWS(tcpSocket, webSocket, vlessResponseHeader, null, log);
    }

    const tcpSocket = await connectAndWrite(addressRemote, portRemote);

    remoteSocketToWS(tcpSocket, webSocket, vlessResponseHeader, retry, log);
}

function makeReadableWebSocketStream(webSocketServer, earlyDataHeader, log) {
    let readableStreamCancel = false;
    const stream = new ReadableStream({
        start(controller) {
            webSocketServer.addEventListener('message', (event) => {
                if (readableStreamCancel) {
                    return;
                }
                const message = event.data;
                controller.enqueue(message);
            });
            webSocketServer.addEventListener('close', () => {
                safeCloseWebSocket(webSocketServer);
                if (readableStreamCancel) {
                    return;
                }
                controller.close();
            });
            webSocketServer.addEventListener('error', (err) => {
                log('webSocketServer has error');
                controller.error(err);
            });
            const { earlyData, error } = base64ToArrayBuffer(earlyDataHeader);
            if (error) {
                controller.error(error);
            } else if (earlyData) {
                controller.enqueue(earlyData);
            }
        },
        pull(controller) {},
        cancel(reason) {
            if (readableStreamCancel) {
                return;
            }
            log(`ReadableStream was canceled, due to ${reason}`);
            readableStreamCancel = true;
            safeCloseWebSocket(webSocketServer);
        }
    });

    return stream;
}

function processVlessHeader(vlessBuffer) {
    if (vlessBuffer.byteLength < 24) {
        return {
            hasError: true,
            message: 'invalid data',
        };
    }
    const version = new Uint8Array(vlessBuffer.slice(0, 1));
    let isValidUser = true;
    let isUDP = false;
    if (!isValidUser) {
        return {
            hasError: true,
            message: 'invalid user',
        };
    }

    const optLength = new Uint8Array(vlessBuffer.slice(17, 18))[0];

    const command = new Uint8Array(
        vlessBuffer.slice(18 + optLength, 18 + optLength + 1)
    )[0];
    if (command === 1) {
    } else if (command === 2) {
        isUDP = true;
    } else {
        return {
            hasError: true,
            message: `command ${command} is not support, command 01-tcp,02-udp,03-mux`,
        };
    }
    const portIndex = 18 + optLength + 1;
    const portBuffer = vlessBuffer.slice(portIndex, portIndex + 2);
    const portRemote = new DataView(portBuffer).getUint16(0);

    let addressIndex = portIndex + 2;
    const addressBuffer = new Uint8Array(
        vlessBuffer.slice(addressIndex, addressIndex + 1)
    );

    const addressType = addressBuffer[0];
    let addressLength = 0;
    let addressValueIndex = addressIndex + 1;
    let addressValue = '';
    switch (addressType) {
        case 1:
            addressLength = 4;
            addressValue = new Uint8Array(
                vlessBuffer.slice(addressValueIndex, addressValueIndex + addressLength)
            ).join('.');
            break;
        case 2:
            addressLength = new Uint8Array(
                vlessBuffer.slice(addressValueIndex, addressValueIndex + 1)
            )[0];
            addressValueIndex += 1;
            addressValue = new TextDecoder().decode(
                vlessBuffer.slice(addressValueIndex, addressValueIndex + addressLength)
            );
            break;
        case 3:
            addressLength = 16;
            const dataView = new DataView(
                vlessBuffer.slice(addressValueIndex, addressValueIndex + addressLength)
            );
            const ipv6 = [];
            for (let i = 0; i < 8; i++) {
                ipv6.push(dataView.getUint16(i * 2).toString(16));
            }
            addressValue = ipv6.join(':');
            break;
        default:
            return {
                hasError: true,
                message: `invild addressType is ${addressType}`,
            };
    }
    if (!addressValue) {
        return {
            hasError: true,
            message: `addressValue is empty, addressType is ${addressType}`,
        };
    }

    return {
        hasError: false,
        addressRemote: addressValue,
        addressType,
        portRemote,
        rawDataIndex: addressValueIndex + addressLength,
        vlessVersion: version,
        isUDP,
    };
}

async function remoteSocketToWS(remoteSocket, webSocket, vlessResponseHeader, retry, log) {
    let vlessHeader = vlessResponseHeader;
    let hasIncomingData = false;
    await remoteSocket.readable
        .pipeTo(
            new WritableStream({
                start() {},
                async write(chunk, controller) {
                    hasIncomingData = true;
                    if (webSocket.readyState !== WS_READY_STATE_OPEN) {
                        controller.error('webSocket.readyState is not open, maybe close');
                    }
                    if (vlessHeader) {
                        webSocket.send(await new Blob([vlessHeader, chunk]).arrayBuffer());
                        vlessHeader = null;
                    } else {
                        webSocket.send(chunk);
                    }
                },
                close() {
                    log(`remoteConnection!.readable is close with hasIncomingData is ${hasIncomingData}`);
                },
                abort(reason) {
                    console.error(`remoteConnection!.readable abort`, reason);
                },
            })
        )
        .catch((error) => {
            console.error(`remoteSocketToWS has exception `, error.stack || error);
            safeCloseWebSocket(webSocket);
        });
    if (hasIncomingData === false && retry) {
        log(`retry`);
        retry();
    }
}

function base64ToArrayBuffer(base64Str) {
    if (!base64Str) {
        return { error: null };
    }
    try {
        base64Str = base64Str.replace(/-/g, '+').replace(/_/g, '/');
        const decode = atob(base64Str);
        const arryBuffer = Uint8Array.from(decode, (c) => c.charCodeAt(0));
        return { earlyData: arryBuffer.buffer, error: null };
    } catch (error) {
        return { error };
    }
}

const WS_READY_STATE_OPEN = 1;
const WS_READY_STATE_CLOSING = 2;
function safeCloseWebSocket(socket) {
    try {
        if (socket.readyState === WS_READY_STATE_OPEN || socket.readyState === WS_READY_STATE_CLOSING) {
            socket.close();
        }
    } catch (error) {
        console.error('safeCloseWebSocket error', error);
    }
}

async function handleUDPOutBound(webSocket, vlessResponseHeader, log) {
    let isVlessHeaderSent = false;
    const transformStream = new TransformStream({
        start(controller) {},
        transform(chunk, controller) {
            for (let index = 0; index < chunk.byteLength;) {
                const lengthBuffer = chunk.slice(index, index + 2);
                const udpPakcetLength = new DataView(lengthBuffer).getUint16(0);
                const udpData = new Uint8Array(
                    chunk.slice(index + 2, index + 2 + udpPakcetLength)
                );
                index = index + 2 + udpPakcetLength;
                controller.enqueue(udpData);
            }
        },
        flush(controller) {}
    });
    transformStream.readable.pipeTo(new WritableStream({
        async write(chunk) {
            const dnsUrl = 'https://' + '1.1.1.1' + '/dns-query';
            const resp = await fetch(dnsUrl, {
                method: 'POST',
                headers: {
                    'content-type': 'application/dns-message',
                },
                body: chunk,
            });
            const dnsQueryResult = await resp.arrayBuffer();
            const udpSize = dnsQueryResult.byteLength;
            const udpSizeBuffer = new Uint8Array([(udpSize >> 8) & 0xff, udpSize & 0xff]);
            if (webSocket.readyState === WS_READY_STATE_OPEN) {
                log(`doh success and dns message length is ${udpSize}`);
                if (isVlessHeaderSent) {
                    webSocket.send(await new Blob([udpSizeBuffer, dnsQueryResult]).arrayBuffer());
                } else {
                    webSocket.send(await new Blob([vlessResponseHeader, udpSizeBuffer, dnsQueryResult]).arrayBuffer());
                    isVlessHeaderSent = true;
                }
            }
        }
    })).catch((error) => {
        log('dns udp has error' + error);
    });

    const writer = transformStream.writable.getWriter();

    return {
        write(chunk) {
            writer.write(chunk);
        }
    };
}
