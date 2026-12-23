import { createFileRoute } from "@tanstack/react-router";
import { useMemo, useState } from "react";
import { Check, Copy, Download, RotateCcw } from "lucide-react";
import { NetworkDiagnostics } from "@/components/network-diagnostics";
import { DEFAULT_IPV4, DEFAULT_IPV6, IPV4_PRESETS, IPV6_PRESETS } from "@/lib/recipes";
import { MCI_H2_SNI, MCI_H3_OPENERS, MCI_H3_PORTS } from "@/lib/status";
import { SAMPLE_INPUT, transform, type MethodId, type TransformResult } from "@/lib/transform";

export const Route = createFileRoute("/")({ component: Home });

const METHODS: Array<{
  id: MethodId;
  title: string;
  when: string;
  rows: string[];
}> = [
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
      "ALPN http/1.1 on ws, h2 + http/1.1 on XHTTP",
    ],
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
      "fingerprint chrome",
    ],
  },
  {
    id: "ipv6",
    title: "IPv6 oob",
    when: "If the line has IPv6 you don’t need the decoy. On Irancell, prefer F&F over oob.",
    rows: ["any Cloudflare IPv6", "dialMode oob.0", "finalMask, cipherSuites, ech cleared", "fingerprint chrome"],
  },
];

function Home() {
  const [paste, setPaste] = useState("");
  const [methods, setMethods] = useState<MethodId[]>(["ff", "decoy", "ipv6"]);
  const [ipv4, setIpv4] = useState(DEFAULT_IPV4);
  const [ipv6, setIpv6] = useState(DEFAULT_IPV6);
  const [result, setResult] = useState<TransformResult | null>(null);
  const [error, setError] = useState("");
  const [copied, setCopied] = useState("");

  const needs4 = methods.some((id) => id !== "ipv6");
  const needs6 = methods.includes("ipv6");

  const linkBlob = useMemo(() => result?.items.flatMap((item) => item.links).join("\n") ?? "", [result]);

  function toggle(id: MethodId) {
    setMethods((cur) => (cur.includes(id) ? cur.filter((item) => item !== id) : [...cur, id]));
  }

  function run() {
    setError("");
    setResult(null);
    try {
      setResult(
        transform(paste, {
          methods: (["ff", "decoy", "ipv6"] as MethodId[]).filter((id) => methods.includes(id)),
          ipv4,
          ipv6,
        }),
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not rewrite that.");
    }
  }

  async function copy(value: string, key: string) {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(key);
      window.setTimeout(() => setCopied((cur) => (cur === key ? "" : cur)), 1600);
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

  return (
    <main className="mx-auto flex w-full max-w-3xl flex-col gap-6 px-4 py-6 pb-16">
      <header className="flex flex-col gap-3">
        <div className="flex items-center gap-3">
          <span className="grid w-8 shrink-0 gap-1" aria-hidden="true">
            <span className="bg-accent h-1.5 w-5 rounded-full" />
            <span className="bg-fg ml-3 h-1.5 w-5 rounded-full" />
          </span>
          <h1 className="font-display text-3xl leading-none font-medium tracking-tight">Discombubulator</h1>
        </div>
        <p dir="rtl" className="text-fg text-base leading-relaxed">
          کانفیگ معمولی کلودفلر پیجز یا ورکر را برای فایروال همراه اول و ایرانسل، با هم، بازنویسی می‌کند. همه‌چیز روی
          همین صفحه می‌ماند.
        </p>
        <p className="text-muted text-sm">
          The SIM and the firewall are not the same thing. Other networks usually sit on one of these two.
        </p>
      </header>

      <section className="border-line bg-surface flex flex-col gap-3 rounded-2xl border p-4">
        <div className="flex items-end justify-between gap-3">
          <label htmlFor="paste" className="text-sm font-medium">
            Normal config
          </label>
          <div className="flex gap-2">
            <button
              type="button"
              className="text-muted hover:text-fg min-h-11 px-2 text-sm"
              onClick={() => {
                setPaste(SAMPLE_INPUT);
                setResult(null);
                setError("");
              }}
            >
              Sample
            </button>
            <button
              type="button"
              className="text-muted hover:text-fg inline-flex min-h-11 items-center gap-1 px-2 text-sm"
              onClick={() => {
                setPaste("");
                setResult(null);
                setError("");
              }}
            >
              <RotateCcw className="size-4" aria-hidden="true" />
              Clear
            </button>
          </div>
        </div>
        <textarea
          id="paste"
          value={paste}
          onChange={(event) => setPaste(event.target.value)}
          spellCheck={false}
          placeholder="JSON array, one config, or vless:// and trojan:// lines"
          className="border-line bg-bg text-fg placeholder:text-muted focus:border-accent min-h-64 w-full resize-y rounded-xl border p-3 font-mono text-sm leading-relaxed outline-none"
        />
      </section>

      <section className="flex flex-col gap-3">
        {METHODS.map((method) => {
          const on = methods.includes(method.id);
          return (
            <button
              key={method.id}
              type="button"
              aria-pressed={on}
              onClick={() => toggle(method.id)}
              className={`rounded-2xl border p-4 text-left ${on ? "border-accent bg-surface" : "border-line bg-bg"}`}
            >
              <span className="flex items-center justify-between gap-3">
                <span className="font-display text-xl">{method.title}</span>
                <span
                  className={`inline-flex min-h-8 items-center rounded-full px-3 text-xs font-medium ${on ? "bg-accent text-accent-ink" : "bg-surface-2 text-muted"}`}
                >
                  {on ? "In the file" : "Off"}
                </span>
              </span>
              <span className="text-muted mt-2 block text-sm leading-relaxed">{method.when}</span>
              <span className="mt-3 flex flex-wrap gap-2">
                {method.rows.map((row) => (
                  <span key={row} className="bg-surface-2 text-fg rounded-full px-2.5 py-1 font-mono text-xs">
                    {row}
                  </span>
                ))}
              </span>
            </button>
          );
        })}
      </section>

      {needs4 ? (
        <IpField
          id="ipv4"
          label="Cloudflare IPv4"
          hint="F&F and Decoy222 dial this. Don’t put the domain here."
          value={ipv4}
          presets={IPV4_PRESETS}
          onChange={setIpv4}
        />
      ) : null}
      {needs6 ? (
        <IpField
          id="ipv6"
          label="Cloudflare IPv6"
          hint="IPv6 oob dials this. Any Cloudflare v6 is fine."
          value={ipv6}
          presets={IPV6_PRESETS}
          onChange={setIpv6}
        />
      ) : null}

      <button
        type="button"
        onClick={run}
        className="bg-accent text-accent-ink min-h-12 rounded-2xl px-4 text-base font-semibold"
      >
        Discombobulate
      </button>
      {error ? (
        <p role="alert" className="border-warn text-warn rounded-xl border px-3 py-2 text-sm">
          {error}
        </p>
      ) : null}

      {result ? (
        <section className="flex flex-col gap-3">
          <div className="flex flex-col gap-1">
            <h2 className="font-display text-2xl">
              {result.sourceCount} in, {result.items.length} out
            </h2>
            <p className="text-muted text-sm">Import the JSON in PattN or PattNG. F&F is listed first.</p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => copy(result.json, "json")}
              className="bg-fg text-bg inline-flex min-h-11 items-center gap-2 rounded-full px-4 text-sm font-medium"
            >
              {copied === "json" ? <Check className="size-4" /> : <Copy className="size-4" />}
              Copy JSON
            </button>
            <button
              type="button"
              onClick={download}
              className="border-line inline-flex min-h-11 items-center gap-2 rounded-full border px-4 text-sm"
            >
              <Download className="size-4" />
              Download
            </button>
            {linkBlob ? (
              <button
                type="button"
                onClick={() => copy(linkBlob, "links")}
                className="border-line inline-flex min-h-11 items-center gap-2 rounded-full border px-4 text-sm"
              >
                {copied === "links" ? <Check className="size-4" /> : <Copy className="size-4" />}
                Copy links
              </button>
            ) : null}
          </div>
          {result.warnings.map((warning) => (
            <p key={warning} className="text-warn text-sm">
              {warning}
            </p>
          ))}
          {result.items.map((item) => (
            <article key={item.remarks} className="border-line bg-surface rounded-2xl border p-4">
              <div className="flex items-start justify-between gap-3">
                <div>
                  <p className="text-accent font-mono text-xs tracking-wide uppercase">{item.method}</p>
                  <h3 className="mt-1 text-base font-medium">{item.remarks}</h3>
                </div>
                <button
                  type="button"
                  className="border-line inline-flex min-h-11 shrink-0 items-center gap-1 rounded-full border px-3 text-sm"
                  onClick={() => copy(JSON.stringify(item.config, null, 2), item.remarks)}
                >
                  {copied === item.remarks ? <Check className="size-4" /> : <Copy className="size-4" />}
                  Copy
                </button>
              </div>
              <details className="mt-3" open={result.items.length < 4}>
                <summary className="text-muted min-h-11 cursor-pointer text-sm">What changed</summary>
                <ul className="mt-2 flex flex-col gap-1">
                  {item.summary.map((line) => (
                    <li key={line} className="text-muted font-mono text-xs leading-relaxed break-all">
                      {line}
                    </li>
                  ))}
                </ul>
              </details>
            </article>
          ))}
        </section>
      ) : null}

      <NetworkDiagnostics />

      <StatusBoard copied={copied} onCopy={copy} />

      <p className="text-muted text-sm leading-relaxed">
        While WARP still connects, the notes say prefer it. This page does not scan WARP or MASQUE — those are added
        inside the client. Irancell WireGuard is up. On Hamrah Aval, MASQUE H3 uses the STUN openers above.
      </p>
    </main>
  );
}

function StatusBoard({ copied, onCopy }: { copied: string; onCopy: (value: string, key: string) => void }) {
  const working = MCI_H3_OPENERS.filter((item) => item.state === "works")
    .map((item) => item.address)
    .join("\n");
  return (
    <section className="grid gap-3 sm:grid-cols-2">
      <article className="border-line bg-surface rounded-2xl border p-4">
        <h2 className="font-display text-xl">Hamrah Aval</h2>
        <p className="text-muted mt-1 text-sm">Previously reported MASQUE H3 opener results; not a live ISP measurement. Re-test on the target SIM or fibre connection.</p>
        <ul className="mt-3 flex flex-col gap-2">
          {MCI_H3_OPENERS.map((item) => (
            <li key={item.address}>
              <button
                type="button"
                onClick={() => onCopy(item.address, item.address)}
                className="bg-surface-2 flex min-h-11 w-full items-center justify-between gap-3 rounded-xl px-3 text-left"
              >
                <span className="font-mono text-sm break-all">{item.address}</span>
                <span className={item.state === "works" ? "text-sage text-xs" : "text-warn text-xs"}>
                  {copied === item.address ? "copied" : item.state === "works" ? "reported works" : "reported shaky"}
                </span>
              </button>
            </li>
          ))}
        </ul>
        <button
          type="button"
          onClick={() => onCopy(working, "h3-works")}
          className="text-accent mt-3 min-h-11 text-sm font-medium"
        >
          {copied === "h3-works" ? "Copied working openers" : "Copy the four previously reported"}
        </button>
        <p className="text-muted mt-3 font-mono text-xs leading-relaxed">ports {MCI_H3_PORTS.join(", ")}</p>
        <button
          type="button"
          onClick={() => onCopy(MCI_H3_PORTS.join(", "), "ports")}
          className="text-muted mt-1 min-h-11 text-sm"
        >
          {copied === "ports" ? "Copied ports" : "Copy ports"}
        </button>
        <p className="text-fg mt-3 text-sm leading-relaxed">
          MASQUE H2, SNI <span className="font-mono">{MCI_H2_SNI}</span>: every IPv6 works. The IPv4 method is found
          and not published yet — it waits until H3 is fully blocked.
        </p>
      </article>
      <article className="border-line bg-surface rounded-2xl border p-4">
        <h2 className="font-display text-xl">Irancell</h2>
        <p className="text-sage mt-2 text-sm font-medium">WireGuard previously reported up (not live-verified here).</p>
        <p className="text-muted mt-2 text-sm leading-relaxed">
          CDN/worker still wants F&F if you care about upload. Decoy222 and IPv6 oob are the other two rewrites in the
          file below. WARP here can use either IP family. MASQUE H2 is the same path as Hamrah Aval.
        </p>
        <p dir="rtl" className="text-fg mt-3 text-sm leading-relaxed">
          تا وقتی وارپ وصل می‌شود، همان بهتر است. این صفحه فقط کانفیگ CDN/ورکر را عوض می‌کند.
        </p>
      </article>
    </section>
  );
}

function IpField({
  id,
  label,
  hint,
  value,
  presets,
  onChange,
}: {
  id: string;
  label: string;
  hint: string;
  value: string;
  presets: readonly string[];
  onChange: (value: string) => void;
}) {
  return (
    <div className="flex flex-col gap-2">
      <label htmlFor={id} className="text-sm font-medium">
        {label}
      </label>
      <input
        id={id}
        value={value}
        onChange={(event) => onChange(event.target.value)}
        spellCheck={false}
        autoCapitalize="none"
        className="border-line bg-surface text-fg focus:border-accent min-h-12 rounded-xl border px-3 font-mono text-sm outline-none"
      />
      <p className="text-muted text-sm">{hint}</p>
      <div className="flex flex-wrap gap-2">
        {presets.map((preset) => (
          <button
            key={preset}
            type="button"
            onClick={() => onChange(preset)}
            className={`min-h-11 rounded-full px-3 font-mono text-xs ${value.trim() === preset ? "bg-accent text-accent-ink" : "bg-surface-2 text-fg"}`}
          >
            {preset}
          </button>
        ))}
      </div>
    </div>
  );
}
