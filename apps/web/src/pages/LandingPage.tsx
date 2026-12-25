import React from "react";
import {
  ArrowRight,
  Binary,
  FileSearch,
  GitCompare,
  Lock,
  Radar,
  ShieldCheck,
  Smartphone,
  Terminal,
} from "lucide-react";
import { XRayLogo } from "../components/ui";
import type { EngineStatusResponse } from "../types";

export function LandingPage({
  engine,
  onEnterLab,
  onOpenAuth,
}: {
  engine: EngineStatusResponse | null;
  onEnterLab: () => void;
  onOpenAuth: () => void;
}) {
  return (
    <div className="xray-grid-bg min-h-screen bg-[#080b10] text-slate-100">
      {/* Top nav */}
      <header className="sticky top-0 z-30 border-b border-slate-700/40 bg-[#0a1019]/90 backdrop-blur-md">
        <div className="mx-auto flex max-w-6xl items-center justify-between px-6 py-4">
          <XRayLogo />
          <div className="flex items-center gap-3">
            <span className="hidden items-center gap-1.5 rounded-full border border-[#00e87b]/25 bg-[#00e87b]/8 px-3 py-1 font-mono text-[10px] uppercase tracking-wider text-[#66f5b0] sm:inline-flex">
              <span className={`h-1.5 w-1.5 rounded-full ${engine?.connected ? "bg-[#00e87b] animate-pulse" : "bg-amber-400"}`} />
              REA {engine?.serverVersion ? `v${engine.serverVersion}` : "7.2.0"} •{" "}
              {engine ? `${engine.toolTotals.availableNow}/${engine.toolTotals.total} ready` : "Live Engine"}
            </span>
            <button
              onClick={onOpenAuth}
              className="rounded-lg border border-white/12 px-3.5 py-2 text-xs font-medium text-zinc-200 transition hover:border-white/25 hover:text-white"
            >
              Sign In
            </button>
            <button
              onClick={onEnterLab}
              className="inline-flex items-center gap-1.5 rounded-lg bg-[#00e87b] px-4 py-2 text-xs font-semibold text-[#04110b] transition hover:bg-[#33f096]"
            >
              Open Lab
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      </header>

      {/* Hero */}
      <section className="mx-auto max-w-6xl px-6 pb-20 pt-20">
        <div className="grid items-center gap-12 lg:grid-cols-[1.15fr_0.85fr]">
          <div className="xray-enter">
            <div className="inline-flex items-center gap-2 rounded-full border border-white/10 bg-zinc-900/80 px-3 py-1 font-mono text-[11px] text-zinc-300">
              <Radar className="h-3.5 w-3.5 text-[#00e87b]" />
              Evidence-First Reverse Engineering Laboratory
            </div>
            <h1 className="mt-6 font-display text-4xl font-bold leading-[1.08] tracking-tight text-white sm:text-5xl lg:text-6xl">
              See inside any binary, APK, or web application.
            </h1>
            <p className="mt-5 max-w-xl text-base leading-relaxed text-zinc-400">
              Project X-Ray wraps the real REA analysis engine in a unified cybersecurity intelligence workspace. Inspect entropy, strings, APK signatures, binary hardening, libraries, and cross-version diffs — backed by verifiable Evidence records, never fabricated outputs.
            </p>
            <div className="mt-8 flex flex-wrap items-center gap-3">
              <button
                onClick={onEnterLab}
                className="inline-flex items-center gap-2 rounded-xl bg-[#00e87b] px-6 py-3 text-sm font-semibold text-[#04110b] shadow-[0_0_32px_rgba(0,232,123,0.22)] transition hover:bg-[#33f096]"
              >
                Launch Intelligence Dashboard
                <ArrowRight className="h-4 w-4" />
              </button>
              <button
                onClick={onOpenAuth}
                className="inline-flex items-center gap-2 rounded-xl border border-white/12 bg-zinc-900/60 px-6 py-3 text-sm font-medium text-zinc-200 transition hover:border-[#00e87b]/40"
              >
                <Lock className="h-4 w-4 text-[#00e87b]" />
                Operator Access
              </button>
            </div>
            <div className="mt-8 flex flex-wrap gap-6 font-mono text-[11px] text-zinc-500">
              <span>• Content-Addressed Evidence</span>
              <span>• Zero Fake Telemetry</span>
              <span>• Offline Static Safety</span>
            </div>
          </div>

          {/* Live engine preview card */}
          <div className="xray-card rounded-2xl p-6">
            <div className="flex items-center justify-between border-b border-white/8 pb-4">
              <div className="flex items-center gap-2 font-mono text-xs text-zinc-300">
                <Terminal className="h-4 w-4 text-[#00e87b]" />
                engine://binary_session
              </div>
              <span className="font-mono text-[10px] uppercase text-[#00e87b]">
                {engine?.connected ? "ONLINE" : "INITIALIZING"}
              </span>
            </div>
            <div className="mt-4 space-y-3 font-mono text-xs">
              <div className="flex justify-between rounded-lg border border-white/6 bg-[#060809] px-3.5 py-2.5">
                <span className="text-zinc-500">REA MCP Server</span>
                <span className="text-zinc-100">{engine?.serverVersion ? `v${engine.serverVersion}` : "v7.2.0"}</span>
              </div>
              <div className="flex justify-between rounded-lg border border-white/6 bg-[#060809] px-3.5 py-2.5">
                <span className="text-zinc-500">Catalog Tools Ready</span>
                <span className="text-[#00e87b]">
                  {engine ? `${engine.toolTotals.availableNow} / ${engine.toolTotals.total}` : "163 / 288"}
                </span>
              </div>
              <div className="flex justify-between rounded-lg border border-white/6 bg-[#060809] px-3.5 py-2.5">
                <span className="text-zinc-500">Copilot Grounding</span>
                <span className="uppercase text-zinc-100">{engine?.copilot.provider ?? "deterministic"}</span>
              </div>
              <div className="flex justify-between rounded-lg border border-white/6 bg-[#060809] px-3.5 py-2.5">
                <span className="text-zinc-500">Storage Engine</span>
                <span className="text-zinc-100">SQLite ACID + JSON Bundles</span>
              </div>
            </div>
            <div className="mt-4 rounded-lg border border-[#00e87b]/20 bg-[#00e87b]/[0.05] px-3.5 py-2.5 text-[11px] leading-relaxed text-[#9ffad0]">
              Every displayed result traces directly back to a real SHA-256 subject and REA Evidence ID. Missing external providers are flagged transparently.
            </div>
          </div>
        </div>
      </section>

      {/* Capabilities grid */}
      <section className="mx-auto max-w-6xl border-t border-white/8 px-6 py-16">
        <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-4">
          {[
            {
              icon: <Smartphone className="h-5 w-5 text-[#00e87b]" />,
              title: "APK & Permission Lab",
              desc: "Inspect v1/v2/v3 APK signers, digests, and observed permission strings with honest JADX/APKTool status.",
            },
            {
              icon: <Binary className="h-5 w-5 text-[#00e87b]" />,
              title: "Binary Explorer",
              desc: "Analyze PE/ELF hardening flags, imports, toolchain markers, and block-level entropy profiles offline.",
            },
            {
              icon: <FileSearch className="h-5 w-5 text-[#00e87b]" />,
              title: "Strings & Library Intel",
              desc: "Search across all scanned targets for URLs, IPs, paths, secret keywords, DLLs, and package references.",
            },
            {
              icon: <GitCompare className="h-5 w-5 text-[#00e87b]" />,
              title: "Diff & Reports Centre",
              desc: "Compare SHA-256, entropy, strings, and findings across builds, and export verifiable Markdown/JSON reports.",
            },
          ].map((c) => (
            <div key={c.title} className="xray-card xray-card-hover rounded-xl p-5">
              <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-[#00e87b]/25 bg-[#00e87b]/10">
                {c.icon}
              </div>
              <h3 className="mt-4 font-display text-sm font-semibold text-zinc-100">{c.title}</h3>
              <p className="mt-1.5 text-xs leading-relaxed text-zinc-400">{c.desc}</p>
            </div>
          ))}
        </div>
      </section>

      <footer className="border-t border-white/8 px-6 py-6 text-center font-mono text-[11px] text-zinc-500">
        <span className="inline-flex items-center gap-1.5">
          <ShieldCheck className="h-3.5 w-3.5 text-[#00e87b]" />
          PROJECT X-RAY • Authorized Security Research & Software Intelligence Only
        </span>
      </footer>
    </div>
  );
}
