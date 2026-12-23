import { useState } from "react";
import { Activity, CheckCircle2, CircleAlert, Loader2, Wifi } from "lucide-react";

type Probe = { label: string; state: "idle" | "running" | "ok" | "failed"; detail: string; ms?: number };
const initial: Probe[] = [
  { label: "STUN / UDP candidate", state: "idle", detail: "Checks whether the browser can gather an ICE candidate using a public STUN server." },
  { label: "Chess.com reachability", state: "idle", detail: "A reachability check only; a browser CORS restriction is not counted as a network failure." },
  { label: "Cloudflare reachability", state: "idle", detail: "Checks HTTPS reachability. This does not identify HTTP/2 versus HTTP/3." },
];

function stunProbe(): Promise<string> {
  return new Promise((resolve, reject) => {
    const pc = new RTCPeerConnection({ iceServers: [{ urls: "stun:stun.l.google.com:19302" }] });
    const timeout = window.setTimeout(() => { pc.close(); reject(new Error("Timed out; UDP/STUN may be blocked or hidden by browser privacy settings.")); }, 9000);
    pc.createDataChannel("probe");
    pc.onicecandidate = (event) => {
      if (!event.candidate) return;
      const match = event.candidate.candidate.match(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/);
      if (match) {
        window.clearTimeout(timeout);
        pc.close();
        resolve("ICE candidate gathered; address details are intentionally not displayed.");
      }
    };
    pc.createOffer().then((offer) => pc.setLocalDescription(offer)).catch((error: unknown) => {
      window.clearTimeout(timeout); pc.close(); reject(error instanceof Error ? error : new Error("STUN negotiation failed."));
    });
  });
}

async function reachability(url: string): Promise<{ detail: string; ms: number }> {
  const start = performance.now();
  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), 8000);
  try {
    // no-cors yields an opaque response; it proves only that a request completed, not HTTP status.
    await fetch(url, { method: "HEAD", mode: "no-cors", cache: "no-store", signal: controller.signal });
    return { detail: "Request completed (opaque browser response; HTTP status not exposed).", ms: Math.round(performance.now() - start) };
  } finally { window.clearTimeout(timer); }
}

export function NetworkDiagnostics() {
  const [probes, setProbes] = useState(initial);
  const [running, setRunning] = useState(false);
  async function run() {
    if (running) return;
    setRunning(true);
    setProbes(initial.map((probe) => ({ ...probe, state: "running" as const })));
    const update = (index: number, patch: Partial<Probe>) => setProbes((current) => current.map((item, i) => i === index ? { ...item, ...patch } : item));
    try {
      const detail = await stunProbe();
      update(0, { state: "ok", detail });
    } catch (error) {
      update(0, { state: "failed", detail: error instanceof Error ? error.message : "STUN failed." });
    }
    for (const [index, url] of [[1, "https://www.chess.com/"], [2, "https://www.cloudflare.com/cdn-cgi/trace"]] as const) {
      try {
        const result = await reachability(url);
        update(index, { state: "ok", ...result });
      } catch {
        update(index, { state: "failed", detail: "Request failed or timed out. This can also be caused by browser/network policy." });
      }
    }
    setRunning(false);
  }
  return (
    <section className="border-line bg-surface flex flex-col gap-4 rounded-2xl border p-4" aria-labelledby="network-title">
      <div className="flex items-start justify-between gap-3">
        <div>
          <p className="text-accent text-xs font-semibold tracking-widest uppercase">Live from this browser</p>
          <h2 id="network-title" className="font-display mt-1 text-2xl">Network diagnostics</h2>
          <p className="text-muted mt-1 text-sm leading-relaxed">Run these tests separately on Irancell, MCI, Shatel, and fixed fibre. Results describe this device and connection only.</p>
        </div>
        <Wifi className="text-accent size-6 shrink-0" aria-hidden="true" />
      </div>
      <div className="flex flex-col gap-2">
        {probes.map((probe) => (
          <article key={probe.label} className="border-line bg-bg rounded-xl border p-3">
            <div className="flex items-center gap-2">
              {probe.state === "running" ? <Loader2 className="text-accent size-4 animate-spin" /> : probe.state === "ok" ? <CheckCircle2 className="text-sage size-4" /> : probe.state === "failed" ? <CircleAlert className="text-warn size-4" /> : <Activity className="text-muted size-4" />}
              <h3 className="text-sm font-medium">{probe.label}</h3>
              {probe.ms !== undefined ? <span className="text-muted ml-auto font-mono text-xs">{probe.ms} ms</span> : null}
            </div>
            <p className="text-muted mt-2 text-xs leading-relaxed">{probe.detail}</p>
          </article>
        ))}
      </div>
      <button type="button" onClick={run} disabled={running} className="bg-accent text-accent-ink min-h-12 rounded-xl px-4 text-sm font-semibold disabled:opacity-60">
        {running ? "Testing…" : "Run network tests"}
      </button>
      <div className="border-line border-t pt-3">
        <h3 className="text-sm font-semibold">HTTP/3, WireGuard & Aether — important limits</h3>
        <ul className="text-muted mt-2 list-disc space-y-2 pl-5 text-xs leading-relaxed">
          <li>Browser fetch does not reveal the negotiated HTTP version. A successful HTTPS request is not proof of HTTP/3; QUIC/UDP 443 needs a dedicated protocol-aware probe.</li>
          <li>WireGuard is a native VPN protocol. A web page cannot create a tunnel or verify its handshake; test with the WireGuard client on each target network.</li>
          <li><a className="text-accent underline" href="https://github.com/CluvexStudio/Aether" target="_blank" rel="noreferrer">Aether project</a> runs as a local client and exposes SOCKS5 on 127.0.0.1:1819. Start it on the device, then route the app/client traffic through that proxy. This page cannot start or control it.</li>
          <li>Do not interpret a failed browser probe as proof that an ISP blocks a protocol. Repeat on the actual SIM/fibre connection with VPNs and proxies disabled.</li>
        </ul>
      </div>
    </section>
  );
}
