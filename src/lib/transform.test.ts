import assert from "node:assert/strict";
import test from "node:test";
import { DEFAULT_IPV4, DEFAULT_IPV6, FF_CIPHERS } from "./recipes.ts";
import { SAMPLE_INPUT, transform } from "./transform.ts";

const opts = {
  methods: ["ff", "decoy", "ipv6"] as const,
  ipv4: DEFAULT_IPV4,
  ipv6: DEFAULT_IPV6,
};

test("F&F rewrites a pages ws config and keeps SNI case", () => {
  const result = transform(SAMPLE_INPUT, { ...opts, methods: ["ff"] });
  assert.equal(result.sourceCount, 2);
  assert.equal(result.items.length, 2);
  const first = result.items[0].config;
  assert.equal(first.remarks, "F&F · VLESS - Domain : 443");
  const outbounds = first.outbounds as Array<Record<string, unknown>>;
  const proxy = outbounds[0];
  const settings = proxy.settings as { vnext: Array<{ address: string }> };
  assert.equal(settings.vnext[0].address, DEFAULT_IPV4);
  assert.equal((outbounds[1] as { protocol: string }).protocol, "freedom");
  const stream = proxy.streamSettings as {
    finalmask: { tcp: Array<{ settings: { packets: string; lengths: string[] } }> };
    tlsSettings: { serverName: string; fingerprint: string; cipherSuites: string; alpn: string[]; echConfigList?: string };
    sockopt: { dialMode?: string; happyEyeballs: { prioritizeIPv6: boolean } };
    wsSettings: { host: string; path: string };
  };
  assert.equal(stream.tlsSettings.serverName, "ExAmPle.pages.dev");
  assert.equal(stream.tlsSettings.fingerprint, "unsafe");
  assert.equal(stream.tlsSettings.cipherSuites, FF_CIPHERS);
  assert.deepEqual(stream.tlsSettings.alpn, ["http/1.1"]);
  assert.equal(stream.tlsSettings.echConfigList, undefined);
  assert.equal(stream.sockopt.dialMode, undefined);
  assert.equal(stream.sockopt.happyEyeballs.prioritizeIPv6, false);
  assert.equal(stream.finalmask.tcp[0].settings.packets, "tlshello");
  assert.deepEqual(stream.finalmask.tcp[0].settings.lengths, ["0", "104", "1"]);
  assert.equal(stream.finalmask.tcp[1].settings.packets, "1-1");
  assert.equal(stream.wsSettings.host, "example.pages.dev");
  assert.equal(stream.wsSettings.path, "/vl/demo?ed=2560");

  const xhttp = result.items[1].config.outbounds as Array<{
    streamSettings: { tlsSettings: { alpn: string[] } };
  }>;
  assert.deepEqual(xhttp[0].streamSettings.tlsSettings.alpn, ["h2", "http/1.1"]);
});

test("Decoy222 clears the mask and sets dialMode", () => {
  const result = transform(SAMPLE_INPUT, { ...opts, methods: ["decoy"] });
  const stream = (result.items[0].config.outbounds as Array<{ streamSettings: Record<string, unknown> }>)[0].streamSettings;
  const tls = stream.tlsSettings as { fingerprint: string; cipherSuites?: string };
  const sock = stream.sockopt as { dialMode: string };
  assert.equal(tls.fingerprint, "chrome");
  assert.equal(tls.cipherSuites, undefined);
  assert.equal(stream.finalmask, undefined);
  assert.equal(sock.dialMode, "Decoy222.auto.chatgpt.com");
  assert.equal((result.items[0].config.version as { min: string }).min, "26.12.14");
});

test("IPv6 oob dials v6 and clears F&F fields", () => {
  const result = transform(SAMPLE_INPUT, { ...opts, methods: ["ipv6"] });
  const proxy = (result.items[0].config.outbounds as Array<Record<string, unknown>>)[0];
  const settings = proxy.settings as { vnext: Array<{ address: string }> };
  assert.equal(settings.vnext[0].address, DEFAULT_IPV6);
  const stream = proxy.streamSettings as { sockopt: { dialMode: string; happyEyeballs: { prioritizeIPv6: boolean } } };
  assert.equal(stream.sockopt.dialMode, "oob.0");
  assert.equal(stream.sockopt.happyEyeballs.prioritizeIPv6, true);
});

test("share links and trojan servers round-trip", () => {
  const link =
    "trojan://p%40ss@www.speedtest.net:443?security=tls&type=ws&host=example.pages.dev&path=%2Ftr%2Fdemo%3Fed%3D2560&sni=Example.pages.dev&fp=chrome#clean";
  const result = transform(link, { ...opts, methods: ["ff"] });
  assert.equal(result.items.length, 1);
  const proxy = (result.items[0].config.outbounds as Array<Record<string, unknown>>)[0];
  assert.equal(proxy.protocol, "trojan");
  const servers = (proxy.settings as { servers: Array<{ address: string; password: string }> }).servers;
  assert.equal(servers[0].address, DEFAULT_IPV4);
  assert.equal(servers[0].password, "p@ss");
  assert.match(result.items[0].links[0], /^trojan:\/\/p%40ss@188\.114\.99\.0:443\?/);
  assert.match(result.items[0].links[0], /fp=unsafe/);
  assert.match(result.items[0].links[0], /cs=/);
  assert.match(result.items[0].links[0], /fm=/);
});
