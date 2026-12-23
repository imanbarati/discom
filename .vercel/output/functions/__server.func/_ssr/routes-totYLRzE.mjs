import { r as __toESM } from "../_runtime.mjs";
import { Wt as require_react, y as require_jsx_runtime } from "../_libs/@tanstack/react-router+[...].mjs";
import { a as Check, i as Copy, n as RotateCcw, r as Download } from "../_libs/lucide-react.mjs";
// node_modules/.nitro/vite/services/ssr/assets/routes-totYLRzE.js
var import_react = /* @__PURE__ */ __toESM(require_react());
var import_jsx_runtime = require_jsx_runtime();
/** PattN F&F values. cipherSuites is the published F&F list (semi-python). */
var FF_CIPHERS = "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256:TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256";
/** finalMask preset tlshello-0-len — empty TLS record, then the PattN split. */
var TLSHELLO_0_LEN = { tcp: [{
	type: "fragment",
	settings: {
		packets: "tlshello",
		lengths: [
			"0",
			"104",
			"1"
		],
		delays: ["0"],
		maxSplit: "0"
	}
}, {
	type: "fragment",
	settings: {
		packets: "1-1",
		lengths: ["114", "1"],
		delays: ["1"],
		maxSplit: "11"
	}
}] };
var DECOY_DIAL = "Decoy222.auto.chatgpt.com";
var OOB_DIAL = "oob.0";
var DEFAULT_IPV4 = "188.114.99.0";
var IPV4_PRESETS = [DEFAULT_IPV4, "188.114.98.0"];
var DEFAULT_IPV6 = "2a06:98c1:3101::6812:202f";
var IPV6_PRESETS = [DEFAULT_IPV6, "2606:4700:4408::ac40:9bd1"];
var METHOD_MIN = {
	ff: "26.10.27",
	decoy: "26.12.14",
	ipv6: "26.12.14"
};
/** MASQUE H3 STUN openers reported for the Hamrah Aval firewall. */
var MCI_H3_OPENERS = [
	{
		address: "162.159.198.1",
		state: "shaky"
	},
	{
		address: "162.159.199.2",
		state: "shaky"
	},
	{
		address: "162.159.198.2",
		state: "works"
	},
	{
		address: "162.159.199.1",
		state: "works"
	},
	{
		address: "2606:4700:103::1",
		state: "works"
	},
	{
		address: "2606:4700:103::2",
		state: "works"
	}
];
var MCI_H3_PORTS = [
	"8095",
	"1701",
	"4500",
	"4443",
	"8443",
	"500",
	"443"
];
var MCI_H2_SNI = "www.chess.com";
var PROXY = /* @__PURE__ */ new Set([
	"vless",
	"trojan",
	"vmess"
]);
var PREFIX = /^(?:F&F|Decoy222|IPv6 oob) · /;
var METHOD_LABEL = {
	ff: "F&F",
	decoy: "Decoy222",
	ipv6: "IPv6 oob"
};
function isObj(v) {
	return !!v && typeof v === "object" && !Array.isArray(v);
}
function isIpv4(value) {
	const parts = value.trim().split(".");
	if (parts.length !== 4) return false;
	return parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255);
}
function isIpv6(value) {
	const v = value.trim().replace(/^\[|\]$/g, "");
	if (!v.includes(":") || v.includes(".")) return false;
	if (v.split("::").length > 2) return false;
	return /^[0-9a-fA-F:]+$/.test(v);
}
function cmpVer(a, b) {
	const pa = a.split(".").map((n) => Number(n) || 0);
	const pb = b.split(".").map((n) => Number(n) || 0);
	for (let i = 0; i < 3; i++) {
		const d = (pa[i] || 0) - (pb[i] || 0);
		if (d) return d;
	}
	return 0;
}
function raiseMin(config, min) {
	const version = isObj(config.version) ? config.version : {};
	const cur = typeof version.min === "string" ? version.min : "0";
	version.min = cmpVer(cur, min) < 0 ? min : cur;
	config.version = version;
}
function transportOf(stream) {
	const raw = String(stream.method || stream.network || "tcp").toLowerCase();
	if (raw === "websocket") return "ws";
	if (raw === "splithttp") return "xhttp";
	return raw;
}
function alpnFor(network) {
	if (network === "ws" || network === "httpupgrade") return ["http/1.1"];
	if (network === "xhttp") return ["h2", "http/1.1"];
	return null;
}
function cleanRemark(value) {
	let r = value.trim();
	while (PREFIX.test(r)) r = r.replace(PREFIX, "");
	return r;
}
function settingsKey(stream) {
	const net = transportOf(stream);
	if (net === "ws") return "wsSettings";
	if (net === "httpupgrade") return "httpupgradeSettings";
	if (net === "xhttp") return isObj(stream.xhttpSettings) || !isObj(stream.splithttpSettings) ? "xhttpSettings" : "splithttpSettings";
	return "";
}
function hostOf(stream) {
	const key = settingsKey(stream);
	const block = key && isObj(stream[key]) ? stream[key] : null;
	if (!block) return "";
	return typeof block.host === "string" ? block.host : "";
}
function setHostIfEmpty(stream, host) {
	const key = settingsKey(stream);
	if (!key || !host) return;
	const block = isObj(stream[key]) ? stream[key] : {};
	if (typeof block.host !== "string" || !block.host) block.host = host;
	stream[key] = block;
}
function endpoints(outbound) {
	const settings = isObj(outbound.settings) ? outbound.settings : {};
	outbound.settings = settings;
	const rows = Array.isArray(settings.vnext) ? settings.vnext : Array.isArray(settings.servers) ? settings.servers : [];
	const list = [];
	for (const row of rows) {
		if (!isObj(row)) continue;
		list.push({
			address: typeof row.address === "string" ? row.address : "",
			port: typeof row.port === "number" ? row.port : 443
		});
	}
	return {
		list,
		write(address) {
			for (const row of rows) if (isObj(row)) row.address = address;
		}
	};
}
function shell(outbound, remarks, min) {
	return {
		remarks,
		version: { min },
		log: { loglevel: "warning" },
		dns: {
			servers: [{
				address: "https://8.8.8.8/dns-query",
				tag: "remote-dns"
			}],
			queryStrategy: "UseIP",
			tag: "dns"
		},
		inbounds: [{
			listen: "127.0.0.1",
			port: 10808,
			protocol: "mixed",
			settings: {
				auth: "noauth",
				udp: true
			},
			sniffing: {
				destOverride: ["http", "tls"],
				enabled: true,
				routeOnly: true
			},
			tag: "mixed-in"
		}, {
			listen: "127.0.0.1",
			port: 10853,
			protocol: "dokodemo-door",
			settings: {
				address: "1.1.1.1",
				network: "tcp,udp",
				port: 53
			},
			tag: "dns-in"
		}],
		outbounds: [
			outbound,
			{
				protocol: "dns",
				settings: { rules: [{ action: "hijack" }] },
				tag: "dns-out"
			},
			{
				protocol: "freedom",
				settings: { domainStrategy: "UseIP" },
				tag: "direct"
			},
			{
				protocol: "blackhole",
				settings: { response: { type: "http" } },
				tag: "block"
			}
		],
		routing: {
			domainStrategy: "IPIfNonMatch",
			rules: [
				{
					inboundTag: ["mixed-in"],
					port: 53,
					outboundTag: "dns-out",
					type: "field"
				},
				{
					inboundTag: ["dns-in"],
					outboundTag: "dns-out",
					type: "field"
				},
				{
					inboundTag: ["remote-dns"],
					outboundTag: "proxy",
					type: "field"
				},
				{
					inboundTag: ["dns"],
					outboundTag: "direct",
					type: "field"
				},
				{
					domain: ["geosite:private"],
					outboundTag: "direct",
					type: "field"
				},
				{
					ip: ["geoip:private"],
					outboundTag: "direct",
					type: "field"
				},
				{
					network: "udp",
					outboundTag: "block",
					type: "field"
				},
				{
					network: "tcp",
					outboundTag: "proxy",
					type: "field"
				}
			]
		},
		policy: {
			levels: { "0": {
				connIdle: 300,
				handshake: 4,
				uplinkOnly: 1,
				downlinkOnly: 1
			} },
			system: {
				statsOutboundUplink: true,
				statsOutboundDownlink: true
			}
		},
		stats: {}
	};
}
function asConfig(value, index) {
	if (!isObj(value)) return null;
	if (Array.isArray(value.outbounds)) return value;
	if (typeof value.protocol === "string") {
		const tag = typeof value.tag === "string" ? value.tag : "proxy";
		return shell({
			...value,
			tag
		}, `config ${index + 1}`, METHOD_MIN.ff);
	}
	return null;
}
function decode64(b64) {
	const bin = atob(b64.replace(/\s/g, ""));
	const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
	return new TextDecoder().decode(bytes);
}
function splitHost(hostport) {
	if (hostport.startsWith("[")) {
		const end = hostport.indexOf("]");
		return {
			host: hostport.slice(1, end),
			port: Number(hostport.slice(end + 2)) || 443
		};
	}
	const colon = hostport.lastIndexOf(":");
	if (colon < 0) return {
		host: hostport,
		port: 443
	};
	return {
		host: hostport.slice(0, colon),
		port: Number(hostport.slice(colon + 1)) || 443
	};
}
function shareToOutbound(line) {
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
	if (scheme === "vmess") try {
		const json = JSON.parse(decode64(addr));
		const net = String(json.net || "tcp");
		const tls = String(json.tls || "") === "tls" || net === "ws";
		const host = String(json.host || json.add || "");
		return {
			outbound: {
				protocol: "vmess",
				settings: { vnext: [{
					address: String(json.add || ""),
					port: Number(json.port) || 443,
					users: [{
						id: String(json.id || ""),
						security: "auto"
					}]
				}] },
				streamSettings: streamFrom(net, host, String(json.path || "/"), String(json.sni || host), tls, params),
				tag: "proxy"
			},
			remarks: remarks || String(json.ps || "vmess")
		};
	} catch {
		return null;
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
	if (scheme === "vless") return {
		remarks: remarks || "vless",
		outbound: {
			protocol: "vless",
			settings: { vnext: [{
				address: host,
				port,
				users: [{
					id: user,
					encryption: params.get("encryption") || "none"
				}]
			}] },
			streamSettings: streamFrom(net, headerHost, path, sni, security !== "none", params),
			tag: "proxy"
		}
	};
	if (scheme === "trojan") return {
		remarks: remarks || "trojan",
		outbound: {
			protocol: "trojan",
			settings: { servers: [{
				address: host,
				port,
				password: user
			}] },
			streamSettings: streamFrom(net, headerHost, path, sni, security !== "none", params),
			tag: "proxy"
		}
	};
	return null;
}
function streamFrom(net, host, path, sni, tls, params) {
	const network = net === "websocket" ? "ws" : net === "splithttp" ? "xhttp" : net;
	const stream = {
		network,
		security: tls ? "tls" : "none"
	};
	if (network === "ws") stream.wsSettings = {
		host,
		path
	};
	else if (network === "httpupgrade") stream.httpupgradeSettings = {
		host,
		path
	};
	else if (network === "xhttp") stream.xhttpSettings = {
		host,
		path,
		mode: params.get("mode") || "auto"
	};
	else if (network === "grpc") stream.grpcSettings = { serviceName: params.get("serviceName") || "" };
	if (tls) {
		const alpn = params.get("alpn");
		stream.tlsSettings = {
			serverName: sni,
			fingerprint: params.get("fp") || "chrome",
			...alpn ? { alpn: alpn.split(",") } : {}
		};
	}
	return stream;
}
function safeDecode(value) {
	try {
		return decodeURIComponent(value);
	} catch {
		return value;
	}
}
function isDomain(host) {
	return !!host && !isIpv4(host) && !isIpv6(host);
}
function parseJsonLoose(text) {
	try {
		return JSON.parse(text);
	} catch {
		return JSON.parse(text.replace(/,\s*([}\]])/g, "$1"));
	}
}
function parseInput(text) {
	const trimmed = text.trim();
	if (!trimmed) throw new Error("Paste a config first.");
	if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
		let parsed;
		try {
			parsed = parseJsonLoose(trimmed);
		} catch {
			throw new Error("That JSON did not parse. Check for a missing bracket.");
		}
		const configs = (Array.isArray(parsed) ? parsed : [parsed]).map((item, i) => asConfig(item, i)).filter((c) => !!c);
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
	}).filter((c) => !!c);
}
function extractLinks(text) {
	const found = text.match(/(?:vmess|vless|trojan):\/\/\S+/gi);
	return found && found.length ? found : null;
}
function tryBase64(text) {
	if (text.length < 16 || /[^A-Za-z0-9+/=\s]/.test(text)) return null;
	try {
		return decode64(text);
	} catch {
		return null;
	}
}
function applyOutbound(outbound, method, dial, warnings) {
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
	for (const key of [
		"echConfigList",
		"echForceQuery",
		"echSockopt",
		"echServerKeys"
	]) delete tls[key];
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
		"echConfigList removed"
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
function shareLink(outbound, remarks) {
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
function transform(text, options) {
	if (!options.methods.length) throw new Error("Pick at least one method.");
	const needs4 = options.methods.some((m) => m !== "ipv6");
	const needs6 = options.methods.includes("ipv6");
	if (needs4 && !isIpv4(options.ipv4)) throw new Error("F&F and Decoy222 need a Cloudflare IPv4, like 188.114.99.0.");
	if (needs6 && !isIpv6(options.ipv6)) throw new Error("IPv6 oob needs a Cloudflare IPv6 address.");
	const configs = parseInput(text);
	const warnings = /* @__PURE__ */ new Set();
	const items = [];
	const ipv4 = options.ipv4.trim();
	const ipv6 = options.ipv6.trim().replace(/^\[|\]$/g, "");
	configs.forEach((source, index) => {
		const baseRemark = cleanRemark(typeof source.remarks === "string" ? source.remarks : `config ${index + 1}`);
		for (const method of options.methods) {
			const config = structuredClone(source);
			const dial = method === "ipv6" ? ipv6 : ipv4;
			const outbounds = Array.isArray(config.outbounds) ? config.outbounds : [];
			const summaries = [];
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
			const links = outbounds.filter(isObj).map((outbound, i) => shareLink(outbound, outbounds.length > 1 ? `${remarks} ${i + 1}` : remarks)).filter((link) => !!link);
			items.push({
				remarks,
				method,
				config,
				summary: summaries,
				links
			});
		}
	});
	if (!items.length) throw new Error("Nothing to rewrite. Need VLESS, Trojan, or VMess over TLS.");
	if (configs.some((c) => JSON.stringify(c).includes("pages.dev"))) warnings.add("pages.dev stays in SNI and the Host header. The dial address is the IP, which is what the firewall sees first.");
	return {
		items,
		warnings: [...warnings],
		json: JSON.stringify(items.map((item) => item.config), null, 2),
		sourceCount: configs.length
	};
}
var SAMPLE_INPUT = JSON.stringify([{
	remarks: "VLESS - Domain : 443",
	outbounds: [{
		protocol: "vless",
		settings: { vnext: [{
			address: "example.pages.dev",
			port: 443,
			users: [{
				id: "00000000-0000-4000-8000-000000000001",
				encryption: "none"
			}]
		}] },
		streamSettings: {
			network: "ws",
			wsSettings: {
				host: "example.pages.dev",
				path: "/vl/demo?ed=2560"
			},
			security: "tls",
			tlsSettings: {
				serverName: "ExAmPle.pages.dev",
				fingerprint: "chrome",
				alpn: ["h2"],
				echConfigList: "remove-me"
			},
			sockopt: {
				dialMode: "old",
				happyEyeballs: { prioritizeIPv6: true }
			}
		},
		tag: "proxy"
	}, {
		protocol: "freedom",
		tag: "direct"
	}]
}, {
	remarks: "VLESS - XHTTP",
	outbounds: [{
		protocol: "vless",
		settings: { vnext: [{
			address: "worker.example.workers.dev",
			port: 443,
			users: [{
				id: "00000000-0000-4000-8000-000000000002",
				encryption: "none"
			}]
		}] },
		streamSettings: {
			network: "xhttp",
			xhttpSettings: {
				host: "worker.example.workers.dev",
				path: "/xh",
				mode: "auto"
			},
			security: "tls",
			tlsSettings: {
				serverName: "worker.example.workers.dev",
				fingerprint: "chrome"
			}
		},
		tag: "proxy"
	}]
}], null, 2);
var METHODS = [
	{
		id: "ff",
		title: "F&F",
		when: "Irancell quality, and when the SIM and the firewall don’t match. Other methods cap upload on Irancell.",
		rows: [
			"echConfigList cleared",
			"address is an IPv4, not the domain",
			"finalMask tlshello-0-len",
			"cipherSuites semi-python",
			"fingerprint unsafe",
			"ALPN http/1.1 on ws, h2 + http/1.1 on XHTTP"
		]
	},
	{
		id: "decoy",
		title: "Decoy222",
		when: "Current CDN/worker path when you have no IPv6. Windows 11 amd64, or Linux/Android kernel 4.19+, no root. Run PattN as administrator on Windows.",
		rows: [
			"address 188.114.99.0, not a domain",
			"dialMode Decoy222.auto.chatgpt.com",
			"finalMask empty",
			"echConfigList empty",
			"fingerprint chrome"
		]
	},
	{
		id: "ipv6",
		title: "IPv6 oob",
		when: "If the line has IPv6 you don’t need the decoy. On Irancell, prefer F&F over oob.",
		rows: [
			"any Cloudflare IPv6",
			"dialMode oob.0",
			"finalMask, cipherSuites, ech cleared",
			"fingerprint chrome"
		]
	}
];
function Home() {
	const [paste, setPaste] = (0, import_react.useState)("");
	const [methods, setMethods] = (0, import_react.useState)([
		"ff",
		"decoy",
		"ipv6"
	]);
	const [ipv4, setIpv4] = (0, import_react.useState)(DEFAULT_IPV4);
	const [ipv6, setIpv6] = (0, import_react.useState)(DEFAULT_IPV6);
	const [result, setResult] = (0, import_react.useState)(null);
	const [error, setError] = (0, import_react.useState)("");
	const [copied, setCopied] = (0, import_react.useState)("");
	const needs4 = methods.some((id) => id !== "ipv6");
	const needs6 = methods.includes("ipv6");
	const linkBlob = (0, import_react.useMemo)(() => result?.items.flatMap((item) => item.links).join("\n") ?? "", [result]);
	function toggle(id) {
		setMethods((cur) => cur.includes(id) ? cur.filter((item) => item !== id) : [...cur, id]);
	}
	function run() {
		setError("");
		setResult(null);
		try {
			setResult(transform(paste, {
				methods: [
					"ff",
					"decoy",
					"ipv6"
				].filter((id) => methods.includes(id)),
				ipv4,
				ipv6
			}));
		} catch (err) {
			setError(err instanceof Error ? err.message : "Could not rewrite that.");
		}
	}
	async function copy(value, key) {
		try {
			await navigator.clipboard.writeText(value);
			setCopied(key);
			window.setTimeout(() => setCopied((cur) => cur === key ? "" : cur), 1600);
		} catch {
			setError("Clipboard was blocked. Use the download instead.");
		}
	}
	function download() {
		if (!result) return;
		const blob = new Blob([result.json], { type: "application/json" });
		const url = URL.createObjectURL(blob);
		const link = document.createElement("a");
		link.href = url;
		link.download = "discombubulator.json";
		link.click();
		URL.revokeObjectURL(url);
	}
	return /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("main", {
		className: "mx-auto flex w-full max-w-3xl flex-col gap-6 px-4 py-6 pb-16",
		children: [
			/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("header", {
				className: "flex flex-col gap-3",
				children: [
					/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
						className: "flex items-center gap-3",
						children: [/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("span", {
							className: "grid w-8 shrink-0 gap-1",
							"aria-hidden": "true",
							children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", { className: "bg-accent h-1.5 w-5 rounded-full" }), /* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", { className: "bg-fg ml-3 h-1.5 w-5 rounded-full" })]
						}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)("h1", {
							className: "font-display text-3xl leading-none font-medium tracking-tight",
							children: "Discombubulator"
						})]
					}),
					/* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", {
						dir: "rtl",
						className: "text-fg text-base leading-relaxed",
						children: "کانفیگ معمولی کلودفلر پیجز یا ورکر را برای فایروال همراه اول و ایرانسل، با هم، بازنویسی می‌کند. همه‌چیز روی همین صفحه می‌ماند."
					}),
					/* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", {
						className: "text-muted text-sm",
						children: "The SIM and the firewall are not the same thing. Other networks usually sit on one of these two."
					})
				]
			}),
			/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("section", {
				className: "border-line bg-surface flex flex-col gap-3 rounded-2xl border p-4",
				children: [/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
					className: "flex items-end justify-between gap-3",
					children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("label", {
						htmlFor: "paste",
						className: "text-sm font-medium",
						children: "Normal config"
					}), /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
						className: "flex gap-2",
						children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("button", {
							type: "button",
							className: "text-muted hover:text-fg min-h-11 px-2 text-sm",
							onClick: () => {
								setPaste(SAMPLE_INPUT);
								setResult(null);
								setError("");
							},
							children: "Sample"
						}), /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("button", {
							type: "button",
							className: "text-muted hover:text-fg inline-flex min-h-11 items-center gap-1 px-2 text-sm",
							onClick: () => {
								setPaste("");
								setResult(null);
								setError("");
							},
							children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)(RotateCcw, {
								className: "size-4",
								"aria-hidden": "true"
							}), "Clear"]
						})]
					})]
				}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)("textarea", {
					id: "paste",
					value: paste,
					onChange: (event) => setPaste(event.target.value),
					spellCheck: false,
					placeholder: "JSON array, one config, or vless:// and trojan:// lines",
					className: "border-line bg-bg text-fg placeholder:text-muted focus:border-accent min-h-64 w-full resize-y rounded-xl border p-3 font-mono text-sm leading-relaxed outline-none"
				})]
			}),
			/* @__PURE__ */ (0, import_jsx_runtime.jsx)("section", {
				className: "flex flex-col gap-3",
				children: METHODS.map((method) => {
					const on = methods.includes(method.id);
					return /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("button", {
						type: "button",
						"aria-pressed": on,
						onClick: () => toggle(method.id),
						className: `rounded-2xl border p-4 text-left ${on ? "border-accent bg-surface" : "border-line bg-bg"}`,
						children: [
							/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("span", {
								className: "flex items-center justify-between gap-3",
								children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", {
									className: "font-display text-xl",
									children: method.title
								}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", {
									className: `inline-flex min-h-8 items-center rounded-full px-3 text-xs font-medium ${on ? "bg-accent text-accent-ink" : "bg-surface-2 text-muted"}`,
									children: on ? "In the file" : "Off"
								})]
							}),
							/* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", {
								className: "text-muted mt-2 block text-sm leading-relaxed",
								children: method.when
							}),
							/* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", {
								className: "mt-3 flex flex-wrap gap-2",
								children: method.rows.map((row) => /* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", {
									className: "bg-surface-2 text-fg rounded-full px-2.5 py-1 font-mono text-xs",
									children: row
								}, row))
							})
						]
					}, method.id);
				})
			}),
			needs4 ? /* @__PURE__ */ (0, import_jsx_runtime.jsx)(IpField, {
				id: "ipv4",
				label: "Cloudflare IPv4",
				hint: "F&F and Decoy222 dial this. Don’t put the domain here.",
				value: ipv4,
				presets: IPV4_PRESETS,
				onChange: setIpv4
			}) : null,
			needs6 ? /* @__PURE__ */ (0, import_jsx_runtime.jsx)(IpField, {
				id: "ipv6",
				label: "Cloudflare IPv6",
				hint: "IPv6 oob dials this. Any Cloudflare v6 is fine.",
				value: ipv6,
				presets: IPV6_PRESETS,
				onChange: setIpv6
			}) : null,
			/* @__PURE__ */ (0, import_jsx_runtime.jsx)("button", {
				type: "button",
				onClick: run,
				className: "bg-accent text-accent-ink min-h-12 rounded-2xl px-4 text-base font-semibold",
				children: "Discombobulate"
			}),
			error ? /* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", {
				role: "alert",
				className: "border-warn text-warn rounded-xl border px-3 py-2 text-sm",
				children: error
			}) : null,
			result ? /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("section", {
				className: "flex flex-col gap-3",
				children: [
					/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
						className: "flex flex-col gap-1",
						children: [/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("h2", {
							className: "font-display text-2xl",
							children: [
								result.sourceCount,
								" in, ",
								result.items.length,
								" out"
							]
						}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", {
							className: "text-muted text-sm",
							children: "Import the JSON in PattN or PattNG. F&F is listed first."
						})]
					}),
					/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
						className: "flex flex-wrap gap-2",
						children: [
							/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("button", {
								type: "button",
								onClick: () => copy(result.json, "json"),
								className: "bg-fg text-bg inline-flex min-h-11 items-center gap-2 rounded-full px-4 text-sm font-medium",
								children: [copied === "json" ? /* @__PURE__ */ (0, import_jsx_runtime.jsx)(Check, { className: "size-4" }) : /* @__PURE__ */ (0, import_jsx_runtime.jsx)(Copy, { className: "size-4" }), "Copy JSON"]
							}),
							/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("button", {
								type: "button",
								onClick: download,
								className: "border-line inline-flex min-h-11 items-center gap-2 rounded-full border px-4 text-sm",
								children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)(Download, { className: "size-4" }), "Download"]
							}),
							linkBlob ? /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("button", {
								type: "button",
								onClick: () => copy(linkBlob, "links"),
								className: "border-line inline-flex min-h-11 items-center gap-2 rounded-full border px-4 text-sm",
								children: [copied === "links" ? /* @__PURE__ */ (0, import_jsx_runtime.jsx)(Check, { className: "size-4" }) : /* @__PURE__ */ (0, import_jsx_runtime.jsx)(Copy, { className: "size-4" }), "Copy links"]
							}) : null
						]
					}),
					result.warnings.map((warning) => /* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", {
						className: "text-warn text-sm",
						children: warning
					}, warning)),
					result.items.map((item) => /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("article", {
						className: "border-line bg-surface rounded-2xl border p-4",
						children: [/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
							className: "flex items-start justify-between gap-3",
							children: [/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", { children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", {
								className: "text-accent font-mono text-xs tracking-wide uppercase",
								children: item.method
							}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)("h3", {
								className: "mt-1 text-base font-medium",
								children: item.remarks
							})] }), /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("button", {
								type: "button",
								className: "border-line inline-flex min-h-11 shrink-0 items-center gap-1 rounded-full border px-3 text-sm",
								onClick: () => copy(JSON.stringify(item.config, null, 2), item.remarks),
								children: [copied === item.remarks ? /* @__PURE__ */ (0, import_jsx_runtime.jsx)(Check, { className: "size-4" }) : /* @__PURE__ */ (0, import_jsx_runtime.jsx)(Copy, { className: "size-4" }), "Copy"]
							})]
						}), /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("details", {
							className: "mt-3",
							open: result.items.length < 4,
							children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("summary", {
								className: "text-muted min-h-11 cursor-pointer text-sm",
								children: "What changed"
							}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)("ul", {
								className: "mt-2 flex flex-col gap-1",
								children: item.summary.map((line) => /* @__PURE__ */ (0, import_jsx_runtime.jsx)("li", {
									className: "text-muted font-mono text-xs leading-relaxed break-all",
									children: line
								}, line))
							})]
						})]
					}, item.remarks))
				]
			}) : null,
			/* @__PURE__ */ (0, import_jsx_runtime.jsx)(StatusBoard, {
				copied,
				onCopy: copy
			}),
			/* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", {
				className: "text-muted text-sm leading-relaxed",
				children: "While WARP still connects, the notes say prefer it. This page does not scan WARP or MASQUE — those are added inside the client. Irancell WireGuard is up. On Hamrah Aval, MASQUE H3 uses the STUN openers above."
			})
		]
	});
}
function StatusBoard({ copied, onCopy }) {
	const working = MCI_H3_OPENERS.filter((item) => item.state === "works").map((item) => item.address).join("\n");
	return /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("section", {
		className: "grid gap-3 sm:grid-cols-2",
		children: [/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("article", {
			className: "border-line bg-surface rounded-2xl border p-4",
			children: [
				/* @__PURE__ */ (0, import_jsx_runtime.jsx)("h2", {
					className: "font-display text-xl",
					children: "Hamrah Aval"
				}),
				/* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", {
					className: "text-muted mt-1 text-sm",
					children: "MASQUE H3, opener STUN. Shaky addresses stay listed so you can avoid them."
				}),
				/* @__PURE__ */ (0, import_jsx_runtime.jsx)("ul", {
					className: "mt-3 flex flex-col gap-2",
					children: MCI_H3_OPENERS.map((item) => /* @__PURE__ */ (0, import_jsx_runtime.jsx)("li", { children: /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("button", {
						type: "button",
						onClick: () => onCopy(item.address, item.address),
						className: "bg-surface-2 flex min-h-11 w-full items-center justify-between gap-3 rounded-xl px-3 text-left",
						children: [/* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", {
							className: "font-mono text-sm break-all",
							children: item.address
						}), /* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", {
							className: item.state === "works" ? "text-sage text-xs" : "text-warn text-xs",
							children: copied === item.address ? "copied" : item.state === "works" ? "works" : "shaky"
						})]
					}) }, item.address))
				}),
				/* @__PURE__ */ (0, import_jsx_runtime.jsx)("button", {
					type: "button",
					onClick: () => onCopy(working, "h3-works"),
					className: "text-accent mt-3 min-h-11 text-sm font-medium",
					children: copied === "h3-works" ? "Copied working openers" : "Copy the four that work"
				}),
				/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("p", {
					className: "text-muted mt-3 font-mono text-xs leading-relaxed",
					children: ["ports ", MCI_H3_PORTS.join(", ")]
				}),
				/* @__PURE__ */ (0, import_jsx_runtime.jsx)("button", {
					type: "button",
					onClick: () => onCopy(MCI_H3_PORTS.join(", "), "ports"),
					className: "text-muted mt-1 min-h-11 text-sm",
					children: copied === "ports" ? "Copied ports" : "Copy ports"
				}),
				/* @__PURE__ */ (0, import_jsx_runtime.jsxs)("p", {
					className: "text-fg mt-3 text-sm leading-relaxed",
					children: [
						"MASQUE H2, SNI ",
						/* @__PURE__ */ (0, import_jsx_runtime.jsx)("span", {
							className: "font-mono",
							children: MCI_H2_SNI
						}),
						": every IPv6 works. The IPv4 method is found and not published yet — it waits until H3 is fully blocked."
					]
				})
			]
		}), /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("article", {
			className: "border-line bg-surface rounded-2xl border p-4",
			children: [
				/* @__PURE__ */ (0, import_jsx_runtime.jsx)("h2", {
					className: "font-display text-xl",
					children: "Irancell"
				}),
				/* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", {
					className: "text-sage mt-2 text-sm font-medium",
					children: "WireGuard is up."
				}),
				/* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", {
					className: "text-muted mt-2 text-sm leading-relaxed",
					children: "CDN/worker still wants F&F if you care about upload. Decoy222 and IPv6 oob are the other two rewrites in the file below. WARP here can use either IP family. MASQUE H2 is the same path as Hamrah Aval."
				}),
				/* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", {
					dir: "rtl",
					className: "text-fg mt-3 text-sm leading-relaxed",
					children: "تا وقتی وارپ وصل می‌شود، همان بهتر است. این صفحه فقط کانفیگ CDN/ورکر را عوض می‌کند."
				})
			]
		})]
	});
}
function IpField({ id, label, hint, value, presets, onChange }) {
	return /* @__PURE__ */ (0, import_jsx_runtime.jsxs)("div", {
		className: "flex flex-col gap-2",
		children: [
			/* @__PURE__ */ (0, import_jsx_runtime.jsx)("label", {
				htmlFor: id,
				className: "text-sm font-medium",
				children: label
			}),
			/* @__PURE__ */ (0, import_jsx_runtime.jsx)("input", {
				id,
				value,
				onChange: (event) => onChange(event.target.value),
				spellCheck: false,
				autoCapitalize: "none",
				className: "border-line bg-surface text-fg focus:border-accent min-h-12 rounded-xl border px-3 font-mono text-sm outline-none"
			}),
			/* @__PURE__ */ (0, import_jsx_runtime.jsx)("p", {
				className: "text-muted text-sm",
				children: hint
			}),
			/* @__PURE__ */ (0, import_jsx_runtime.jsx)("div", {
				className: "flex flex-wrap gap-2",
				children: presets.map((preset) => /* @__PURE__ */ (0, import_jsx_runtime.jsx)("button", {
					type: "button",
					onClick: () => onChange(preset),
					className: `min-h-11 rounded-full px-3 font-mono text-xs ${value.trim() === preset ? "bg-accent text-accent-ink" : "bg-surface-2 text-fg"}`,
					children: preset
				}, preset))
			})
		]
	});
}
export { Home as component };
