import {
  DECOY_DIAL,
  FF_CIPHERS,
  METHOD_MIN,
  OOB_DIAL,
  TLSHELLO_0_LEN,
} from "./recipes.ts";

export type MethodId = "ff" | "decoy" | "ipv6";

export type TransformOptions = {
  methods: MethodId[];
  ipv4: string;
  ipv6: string;
};

export type ResultItem = {
  remarks: string;
  method: MethodId;
  config: Record<string, unknown>;
  summary: string[];
  links: string[];
};

export type TransformResult = {
  items: ResultItem[];
  warnings: string[];
  json: string;
  sourceCount: number;
};

const PROXY = new Set(["vless", "trojan", "vmess"]);
const PREFIX = /^(?:F&F|Decoy222|IPv6 oob) · /;

const METHOD_LABEL: Record<MethodId, string> = {
  ff: "F&F",
  decoy: "Decoy222",
  ipv6: "IPv6 oob",
};

type Obj = Record<string, unknown>;

function isObj(v: unknown): v is Obj {
  return !!v && typeof v === "object" && !Array.isArray(v);
}

export function isIpv4(value: string): boolean {
  const parts = value.trim().split(".");
  if (parts.length !== 4) return false;
  return parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255);
}

export function isIpv6(value: string): boolean {
  const v = value.trim().replace(/^\[|\]$/g, "");
  if (!v.includes(":") || v.includes(".")) return false;
  if (v.split("::").length > 2) return false;
  return /^[0-9a-fA-F:]+$/.test(v);
}

function cmpVer(a: string, b: string): number {
  const pa = a.split(".").map((n) => Number(n) || 0);
  const pb = b.split(".").map((n) => Number(n) || 0);
  for (let i = 0; i < 3; i++) {
    const d = (pa[i] || 0) - (pb[i] || 0);
    if (d) return d;
  }
  return 0;
}

function raiseMin(config: Obj, min: string) {
  const version = isObj(config.version) ? config.version : {};
  const cur = typeof version.min === "string" ? version.min : "0";
  version.min = cmpVer(cur, min) < 0 ? min : cur;
  config.version = version;
}

function transportOf(stream: Obj): string {
  const raw = String(stream.method || stream.network || "tcp").toLowerCase();
  if (raw === "websocket") return "ws";
  if (raw === "splithttp") return "xhttp";
  return raw;
}

function alpnFor(network: string): string[] | null {
  if (network === "ws" || network === "httpupgrade") return ["http/1.1"];
  if (network === "xhttp") return ["h2", "http/1.1"];
  return null;
}

function cleanRemark(value: string): string {
  let r = value.trim();
  while (PREFIX.test(r)) r = r.replace(PREFIX, "");
  return r;
}

function settingsKey(stream: Obj): string {
  const net = transportOf(stream);
  if (net === "ws") return "wsSettings";
  if (net === "httpupgrade") return "httpupgradeSettings";
  if (net === "xhttp") return isObj(stream.xhttpSettings) || !isObj(stream.splithttpSettings) ? "xhttpSettings" : "splithttpSettings";
  return "";
}

function hostOf(stream: Obj): string {
  const key = settingsKey(stream);
  const block = key && isObj(stream[key]) ? stream[key] : null;
  if (!block) return "";
  return typeof block.host === "string" ? block.host : "";
}

function setHostIfEmpty(stream: Obj, host: string) {
  const key = settingsKey(stream);
  if (!key || !host) return;
  const block = isObj(stream[key]) ? stream[key] : {};
  if (typeof block.host !== "string" || !block.host) block.host = host;
  stream[key] = block;
}

type Endpoint = { address: string; port: number };

function endpoints(outbound: Obj): { list: Endpoint[]; write: (address: string) => void } {
  const settings = isObj(outbound.settings) ? outbound.settings : {};
  outbound.settings = settings;
  const rows = Array.isArray(settings.vnext)
    ? settings.vnext
    : Array.isArray(settings.servers)
      ? settings.servers
      : [];
  const list: Endpoint[] = [];
  for (const row of rows) {
    if (!isObj(row)) continue;
    list.push({
      address: typeof row.address === "string" ? row.address : "",
      port: typeof row.port === "number" ? row.port : 443,
    });
  }
  return {
    list,
    write(address: string) {
      for (const row of rows) {
        if (isObj(row)) row.address = address;
      }
    },
  };
}

function shell(outbound: Obj, remarks: string, min: string): Obj {
  return {
    remarks,
    version: { min },
    log: { loglevel: "warning" },
    dns: {
      servers: [{ address: "https://8.8.8.8/dns-query", tag: "remote-dns" }],
      queryStrategy: "UseIP",
      tag: "dns",
    },
    inbounds: [
      {
        listen: "127.0.0.1",
        port: 10808,
        protocol: "mixed",
        settings: { auth: "noauth", udp: true },
        sniffing: { destOverride: ["http", "tls"], enabled: true, routeOnly: true },
        tag: "mixed-in",
      },
      {
        listen: "127.0.0.1",
        port: 10853,
        protocol: "dokodemo-door",
        settings: { address: "1.1.1.1", network: "tcp,udp", port: 53 },
        tag: "dns-in",
      },
    ],
    outbounds: [
      outbound,
      { protocol: "dns", settings: { rules: [{ action: "hijack" }] }, tag: "dns-out" },
      { protocol: "freedom", settings: { domainStrategy: "UseIP" }, tag: "direct" },
      { protocol: "blackhole", settings: { response: { type: "http" } }, tag: "block" },
    ],
    routing: {
      domainStrategy: "IPIfNonMatch",
      rules: [
        { inboundTag: ["mixed-in"], port: 53, outboundTag: "dns-out", type: "field" },
        { inboundTag: ["dns-in"], outboundTag: "dns-out", type: "field" },
        { inboundTag: ["remote-dns"], outboundTag: "proxy", type: "field" },
        { inboundTag: ["dns"], outboundTag: "direct", type: "field" },
        { domain: ["geosite:private"], outboundTag: "direct", type: "field" },
        { ip: ["geoip:private"], outboundTag: "direct", type: "field" },
        { network: "udp", outboundTag: "block", type: "field" },
        { network: "tcp", outboundTag: "proxy", type: "field" },
      ],
    },
    policy: {
      levels: { "0": { connIdle: 300, handshake: 4, uplinkOnly: 1, downlinkOnly: 1 } },
      system: { statsOutboundUplink: true, statsOutboundDownlink: true },
    },
    stats: {},
  };
}

function asConfig(value: unknown, index: number): Obj | null {
  if (!isObj(value)) return null;
  if (Array.isArray(value.outbounds)) return value;
  if (typeof value.protocol === "string") {
    const tag = typeof value.tag === "string" ? value.tag : "proxy";
    const outbound = { ...value, tag };
    return shell(outbound, `config ${index + 1}`, METHOD_MIN.ff);
  }
  return null;
}

function decode64(b64: string): string {
  const bin = atob(b64.replace(/\s/g, ""));
  const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  return new TextDecoder().decode(bytes);
}

function splitHost(hostport: string): { host: string; port: number } {
  if (hostport.startsWith("[")) {
    const end = hostport.indexOf("]");
    const host = hostport.slice(1, end);
    const port = Number(hostport.slice(end + 2)) || 443;
    return { host, port };
  }
  const colon = hostport.lastIndexOf(":");
  if (colon < 0) return { host: hostport, port: 443 };
  return { host: hostport.slice(0, colon), port: Number(hostport.slice(colon + 1)) || 443 };
}

function shareToOutbound(line: string): { outbound: Obj; remarks: string } | null {
  const hash = line.indexOf("#");
  const remarks = hash >= 0 ? safeDecode(line.slice(hash + 1)) : "";
  const body = hash >= 0 ? line.slice(0, hash) : line;
  const schemeEnd = body.indexOf("://");
  if (schemeEnd < 0) return null;
  const scheme = body.slice(0, schemeEnd).toLowerCase();
  const rest = body.slice(schemeEnd + 3);
  const q = rest.indexOf("?");
  const addr = q >= 0 ? rest.slice(0, q) : rest;
  const params = new URLSearchParams(q >= 0 ? rest.slice(q + 1) : "");

  if (scheme === "vmess") {
    try {
      const json = JSON.parse(decode64(addr)) as Obj;
      const net = String(json.net || "tcp");
      const tls = String(json.tls || "") === "tls" || net === "ws";
      const host = String(json.host || json.add || "");
      const outbound: Obj = {
        protocol: "vmess",
        settings: {
          vnext: [
            {
              address: String(json.add || ""),
              port: Number(json.port) || 443,
              users: [{ id: String(json.id || ""), security: "auto" }],
            },
          ],
        },
        streamSettings: streamFrom(net, host, String(json.path || "/"), String(json.sni || host), tls, params),
        tag: "proxy",
      };
      return { outbound, remarks: remarks || String(json.ps || "vmess") };
    } catch {
      return null;
    }
  }

  const at = addr.lastIndexOf("@");
  if (at < 0) return null;
  const user = safeDecode(addr.slice(0, at));
  const { host, port } = splitHost(addr.slice(at + 1));
  const net = params.get("type") || "tcp";
  const sni = params.get("sni") || params.get("host") || host;
  const path = params.get("path") || "/";
  const headerHost = params.get("host") || (isDomain(host) ? host : sni);
  const security = params.get("security") || "tls";

  if (scheme === "vless") {
    return {
      remarks: remarks || "vless",
      outbound: {
        protocol: "vless",
        settings: {
          vnext: [{ address: host, port, users: [{ id: user, encryption: params.get("encryption") || "none" }] }],
        },
        streamSettings: streamFrom(net, headerHost, path, sni, security !== "none", params),
        tag: "proxy",
      },
    };
  }
  if (scheme === "trojan") {
    return {
      remarks: remarks || "trojan",
      outbound: {
        protocol: "trojan",
        settings: { servers: [{ address: host, port, password: user }] },
        streamSettings: streamFrom(net, headerHost, path, sni, security !== "none", params),
        tag: "proxy",
      },
    };
  }
  return null;
}

function streamFrom(net: string, host: string, path: string, sni: string, tls: boolean, params: URLSearchParams): Obj {
  const network = net === "websocket" ? "ws" : net === "splithttp" ? "xhttp" : net;
  const stream: Obj = { network, security: tls ? "tls" : "none" };
  if (network === "ws") stream.wsSettings = { host, path };
  else if (network === "httpupgrade") stream.httpupgradeSettings = { host, path };
  else if (network === "xhttp") stream.xhttpSettings = { host, path, mode: params.get("mode") || "auto" };
  else if (network === "grpc") stream.grpcSettings = { serviceName: params.get("serviceName") || "" };
  if (tls) {
    const alpn = params.get("alpn");
    stream.tlsSettings = {
      serverName: sni,
      fingerprint: params.get("fp") || "chrome",
      ...(alpn ? { alpn: alpn.split(",") } : {}),
    };
  }
  return stream;
}

function safeDecode(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

function isDomain(host: string): boolean {
  return !!host && !isIpv4(host) && !isIpv6(host);
}

function parseJsonLoose(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return JSON.parse(text.replace(/,\s*([}\]])/g, "$1"));
  }
}

export function parseInput(text: string): Obj[] {
  const trimmed = text.trim();
  if (!trimmed) throw new Error("Paste a config first.");

  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    let parsed: unknown;
    try {
      parsed = parseJsonLoose(trimmed);
    } catch {
      throw new Error("That JSON did not parse. Check for a missing bracket.");
    }
    const list = Array.isArray(parsed) ? parsed : [parsed];
    const configs = list.map((item, i) => asConfig(item, i)).filter((c): c is Obj => !!c);
    if (!configs.length) throw new Error("No VLESS, Trojan, or VMess config in that JSON.");
    return configs;
  }

  const links = extractLinks(trimmed) ?? extractLinks(tryBase64(trimmed) ?? "");
  if (!links?.length) throw new Error("Paste a JSON config, or vless:// and trojan:// lines.");
  return links.map((link, i) => {
    const built = shareToOutbound(link);
    if (!built) return null;
    const remarks = built.remarks || `link ${i + 1}`;
    return shell(built.outbound, remarks, METHOD_MIN.ff);
  }).filter((c): c is Obj => !!c);
}

function extractLinks(text: string): string[] | null {
  const found = text.match(/(?:vmess|vless|trojan):\/\/\S+/gi);
  return found && found.length ? found : null;
}

function tryBase64(text: string): string | null {
  if (text.length < 16 || /[^A-Za-z0-9+/=\s]/.test(text)) return null;
  try {
    return decode64(text);
  } catch {
    return null;
  }
}

function applyOutbound(outbound: Obj, method: MethodId, dial: string, warnings: Set<string>): string[] | null {
  if (!PROXY.has(String(outbound.protocol))) return null;
  const stream = isObj(outbound.streamSettings) ? outbound.streamSettings : null;
  if (!stream) {
    warnings.add(`${outbound.tag || outbound.protocol}: no streamSettings, left alone.`);
    return null;
  }
  const security = String(stream.security || "");
  if (security === "reality") {
    warnings.add("REALITY outbound left alone — this only rewrites Cloudflare TLS.");
    return null;
  }
  const network = transportOf(stream);
  if (security === "none") {
    warnings.add(`${network} without TLS left alone.`);
    return null;
  }
  if (security !== "tls") stream.security = "tls";

  const ep = endpoints(outbound);
  if (!ep.list.length) {
    warnings.add(`${outbound.tag || outbound.protocol}: no server address, left alone.`);
    return null;
  }
  const previous = ep.list[0]?.address || "";
  const port = ep.list[0]?.port || 443;
  ep.write(dial);

  const tls = isObj(stream.tlsSettings) ? stream.tlsSettings : {};
  stream.tlsSettings = tls;
  for (const key of ["echConfigList", "echForceQuery", "echSockopt", "echServerKeys"]) delete tls[key];

  const domain = isDomain(previous) ? previous : hostOf(stream);
  if (typeof tls.serverName !== "string" || !tls.serverName) {
    if (isDomain(domain)) tls.serverName = domain;
  }
  if (isDomain(domain)) setHostIfEmpty(stream, domain);

  const alpn = alpnFor(network);
  if (alpn) tls.alpn = alpn;
  else warnings.add(`ALPN left as-is on ${network}. The guide only sets ws and XHTTP.`);

  const sock = isObj(stream.sockopt) ? stream.sockopt : {};
  stream.sockopt = sock;
  if (isObj(sock.happyEyeballs)) sock.happyEyeballs.prioritizeIPv6 = method === "ipv6";

  const summary = [
    `dial ${dial}:${port}`,
    `sni ${typeof tls.serverName === "string" ? tls.serverName : "—"}`,
    `alpn ${alpn ? alpn.join(", ") : "unchanged"}`,
    "echConfigList removed",
  ];

  if (method === "ff") {
    tls.fingerprint = "unsafe";
    tls.cipherSuites = FF_CIPHERS;
    stream.finalmask = structuredClone(TLSHELLO_0_LEN);
    delete sock.dialMode;
    summary.push("fingerprint unsafe", "cipherSuites semi-python", "finalMask tlshello-0-len", "dialMode cleared");
  } else if (method === "decoy") {
    tls.fingerprint = "chrome";
    delete tls.cipherSuites;
    delete stream.finalmask;
    sock.dialMode = DECOY_DIAL;
    summary.push("fingerprint chrome", "cipherSuites cleared", "finalMask cleared", `dialMode ${DECOY_DIAL}`);
  } else {
    tls.fingerprint = "chrome";
    delete tls.cipherSuites;
    delete stream.finalmask;
    sock.dialMode = OOB_DIAL;
    summary.push("fingerprint chrome", "cipherSuites cleared", "finalMask cleared", `dialMode ${OOB_DIAL}`);
  }
  return summary;
}

function shareLink(outbound: Obj, remarks: string): string | null {
  const protocol = String(outbound.protocol);
  if (protocol !== "vless" && protocol !== "trojan") return null;
  const stream = isObj(outbound.streamSettings) ? outbound.streamSettings : null;
  if (!stream || String(stream.security) !== "tls") return null;
  const ep = endpoints(outbound).list[0];
  if (!ep) return null;
  const settings = isObj(outbound.settings) ? outbound.settings : {};
  let user = "";
  if (protocol === "vless" && Array.isArray(settings.vnext) && isObj(settings.vnext[0])) {
    const users = settings.vnext[0].users;
    if (Array.isArray(users) && isObj(users[0]) && typeof users[0].id === "string") user = users[0].id;
  }
  if (protocol === "trojan" && Array.isArray(settings.servers) && isObj(settings.servers[0])) {
    if (typeof settings.servers[0].password === "string") user = settings.servers[0].password;
  }
  if (!user) return null;
  const tls = isObj(stream.tlsSettings) ? stream.tlsSettings : {};
  const network = transportOf(stream);
  const host = hostOf(stream);
  const pathKey = settingsKey(stream);
  const block = isObj(stream[pathKey]) ? stream[pathKey] : {};
  const path = typeof block.path === "string" ? block.path : "/";
  const params = new URLSearchParams();
  if (protocol === "vless") params.set("encryption", "none");
  params.set("security", "tls");
  params.set("type", network);
  if (host) params.set("host", host);
  if (path) params.set("path", path);
  if (typeof tls.serverName === "string") params.set("sni", tls.serverName);
  if (typeof tls.fingerprint === "string") params.set("fp", tls.fingerprint);
  if (Array.isArray(tls.alpn)) params.set("alpn", tls.alpn.join(","));
  if (typeof tls.cipherSuites === "string") params.set("cs", tls.cipherSuites);
  const sock = isObj(stream.sockopt) ? stream.sockopt : {};
  if (typeof sock.dialMode === "string") params.set("dialMode", sock.dialMode);
  if (isObj(stream.finalmask)) params.set("fm", JSON.stringify(stream.finalmask));
  const hostport = ep.address.includes(":") ? `[${ep.address}]` : ep.address;
  return `${protocol}://${encodeURIComponent(user)}@${hostport}:${ep.port}?${params.toString()}#${encodeURIComponent(remarks)}`;
}

export function transform(text: string, options: TransformOptions): TransformResult {
  if (!options.methods.length) throw new Error("Pick at least one method.");
  const needs4 = options.methods.some((m) => m !== "ipv6");
  const needs6 = options.methods.includes("ipv6");
  if (needs4 && !isIpv4(options.ipv4)) throw new Error("F&F and Decoy222 need a Cloudflare IPv4, like 188.114.99.0.");
  if (needs6 && !isIpv6(options.ipv6)) throw new Error("IPv6 oob needs a Cloudflare IPv6 address.");

  const configs = parseInput(text);
  const warnings = new Set<string>();
  const items: ResultItem[] = [];
  const ipv4 = options.ipv4.trim();
  const ipv6 = options.ipv6.trim().replace(/^\[|\]$/g, "");

  configs.forEach((source, index) => {
    const baseRemark = cleanRemark(typeof source.remarks === "string" ? source.remarks : `config ${index + 1}`);
    for (const method of options.methods) {
      const config = structuredClone(source) as Obj;
      const dial = method === "ipv6" ? ipv6 : ipv4;
      const outbounds = Array.isArray(config.outbounds) ? config.outbounds : [];
      const summaries: string[] = [];
      let touched = 0;
      for (const outbound of outbounds) {
        if (!isObj(outbound)) continue;
        const summary = applyOutbound(outbound, method, dial, warnings);
        if (!summary) continue;
        touched += 1;
        const tag = typeof outbound.tag === "string" ? outbound.tag : outbound.protocol;
        summaries.push(`${tag}: ${summary.join(" · ")}`);
      }
      if (!touched) {
        warnings.add(`“${baseRemark}” had no Cloudflare TLS outbound to rewrite.`);
        continue;
      }
      raiseMin(config, METHOD_MIN[method]);
      const remarks = `${METHOD_LABEL[method]} · ${baseRemark}`;
      config.remarks = remarks;
      const links = outbounds
        .filter(isObj)
        .map((outbound, i) => shareLink(outbound, outbounds.length > 1 ? `${remarks} ${i + 1}` : remarks))
        .filter((link): link is string => !!link);
      items.push({ remarks, method, config, summary: summaries, links });
    }
  });

  if (!items.length) throw new Error("Nothing to rewrite. Need VLESS, Trojan, or VMess over TLS.");

  if (configs.some((c) => JSON.stringify(c).includes("pages.dev"))) {
    warnings.add("pages.dev stays in SNI and the Host header. The dial address is the IP, which is what the firewall sees first.");
  }

  return {
    items,
    warnings: [...warnings],
    json: JSON.stringify(items.map((item) => item.config), null, 2),
    sourceCount: configs.length,
  };
}

export const SAMPLE_INPUT = JSON.stringify(
  [
    {
      remarks: "VLESS - Domain : 443",
      outbounds: [
        {
          protocol: "vless",
          settings: {
            vnext: [
              {
                address: "example.pages.dev",
                port: 443,
                users: [{ id: "00000000-0000-4000-8000-000000000001", encryption: "none" }],
              },
            ],
          },
          streamSettings: {
            network: "ws",
            wsSettings: { host: "example.pages.dev", path: "/vl/demo?ed=2560" },
            security: "tls",
            tlsSettings: {
              serverName: "ExAmPle.pages.dev",
              fingerprint: "chrome",
              alpn: ["h2"],
              echConfigList: "remove-me",
            },
            sockopt: { dialMode: "old", happyEyeballs: { prioritizeIPv6: true } },
          },
          tag: "proxy",
        },
        { protocol: "freedom", tag: "direct" },
      ],
    },
    {
      remarks: "VLESS - XHTTP",
      outbounds: [
        {
          protocol: "vless",
          settings: {
            vnext: [
              {
                address: "worker.example.workers.dev",
                port: 443,
                users: [{ id: "00000000-0000-4000-8000-000000000002", encryption: "none" }],
              },
            ],
          },
          streamSettings: {
            network: "xhttp",
            xhttpSettings: { host: "worker.example.workers.dev", path: "/xh", mode: "auto" },
            security: "tls",
            tlsSettings: { serverName: "worker.example.workers.dev", fingerprint: "chrome" },
          },
          tag: "proxy",
        },
      ],
    },
  ],
  null,
  2,
);
