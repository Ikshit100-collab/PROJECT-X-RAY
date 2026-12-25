import React, { useState } from "react";
import { ArrowLeft, Loader2, Lock, ShieldCheck, UserPlus } from "lucide-react";
import { api, setStoredToken } from "../api";
import { XRayLogo } from "../components/ui";
import type { UserProfile } from "../types";

export function AuthPage({
  onAuthenticated,
  onContinueLocal,
  onBack,
}: {
  onAuthenticated: (user: UserProfile) => void;
  onContinueLocal: () => void;
  onBack: () => void;
}) {
  const [mode, setMode] = useState<"login" | "register">("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [organization, setOrganization] = useState("Local Intelligence Lab");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      if (mode === "login") {
        const res = await api.login(email, password);
        setStoredToken(res.token);
        onAuthenticated(res.user);
      } else {
        const res = await api.register(email, password, displayName, organization);
        setStoredToken(res.token);
        onAuthenticated(res.user);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="xray-grid-bg flex min-h-screen flex-col items-center justify-center bg-[#080b10] px-4 py-12">
      <div className="w-full max-w-md space-y-6 xray-enter">
        <button
          onClick={onBack}
          className="inline-flex items-center gap-1.5 text-xs text-zinc-400 transition hover:text-[#00e87b]"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          Back to Landing
        </button>

        <div className="xray-card rounded-2xl p-7">
          <div className="flex justify-center">
            <XRayLogo />
          </div>
          <p className="mt-3 text-center text-xs text-zinc-400">
            Local scrypt-hashed operator authentication stored in your workspace SQLite database.
          </p>

          <div className="mt-6 grid grid-cols-2 rounded-lg border border-white/8 bg-[#060809] p-1">
            <button
              type="button"
              onClick={() => { setMode("login"); setError(null); }}
              className={`rounded-md py-1.5 text-xs font-medium transition ${
                mode === "login" ? "bg-[#00e87b]/15 text-[#66f5b0]" : "text-zinc-400 hover:text-zinc-200"
              }`}
            >
              Sign In
            </button>
            <button
              type="button"
              onClick={() => { setMode("register"); setError(null); }}
              className={`rounded-md py-1.5 text-xs font-medium transition ${
                mode === "register" ? "bg-[#00e87b]/15 text-[#66f5b0]" : "text-zinc-400 hover:text-zinc-200"
              }`}
            >
              Create Account
            </button>
          </div>

          <form onSubmit={handleSubmit} className="mt-5 space-y-4">
            {mode === "register" && (
              <>
                <div>
                  <label className="block font-mono text-[10px] uppercase tracking-wider text-zinc-400">
                    Operator Name
                  </label>
                  <input
                    required
                    value={displayName}
                    onChange={(e) => setDisplayName(e.target.value)}
                    placeholder="Alex Mercer"
                    className="mt-1.5 w-full rounded-lg border border-white/10 bg-[#060809] px-3 py-2 text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-[#00e87b] focus:outline-none"
                  />
                </div>
                <div>
                  <label className="block font-mono text-[10px] uppercase tracking-wider text-zinc-400">
                    Laboratory / Team
                  </label>
                  <input
                    value={organization}
                    onChange={(e) => setOrganization(e.target.value)}
                    className="mt-1.5 w-full rounded-lg border border-white/10 bg-[#060809] px-3 py-2 text-sm text-zinc-100 focus:border-[#00e87b] focus:outline-none"
                  />
                </div>
              </>
            )}

            <div>
              <label className="block font-mono text-[10px] uppercase tracking-wider text-zinc-400">
                Email
              </label>
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="researcher@lab.local"
                className="mt-1.5 w-full rounded-lg border border-white/10 bg-[#060809] px-3 py-2 text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-[#00e87b] focus:outline-none"
              />
            </div>

            <div>
              <label className="block font-mono text-[10px] uppercase tracking-wider text-zinc-400">
                Password
              </label>
              <input
                type="password"
                required
                minLength={6}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Minimum 6 characters"
                className="mt-1.5 w-full rounded-lg border border-white/10 bg-[#060809] px-3 py-2 text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-[#00e87b] focus:outline-none"
              />
            </div>

            {error && (
              <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
                {error}
              </div>
            )}

            <button
              type="submit"
              disabled={busy}
              className="flex w-full items-center justify-center gap-2 rounded-lg bg-[#00e87b] py-2.5 text-sm font-semibold text-[#04110b] transition hover:bg-[#33f096] disabled:opacity-50"
            >
              {busy ? (
                <Loader2 className="h-4 w-4 animate-spin" />
              ) : mode === "login" ? (
                <Lock className="h-4 w-4" />
              ) : (
                <UserPlus className="h-4 w-4" />
              )}
              {mode === "login" ? "Authenticate" : "Create Operator Account"}
            </button>
          </form>

          <div className="mt-5 border-t border-white/8 pt-4 text-center">
            <button
              type="button"
              onClick={onContinueLocal}
              className="inline-flex items-center gap-1.5 text-xs text-zinc-400 transition hover:text-[#00e87b]"
            >
              <ShieldCheck className="h-3.5 w-3.5" />
              Continue directly in Local Lab Mode
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
