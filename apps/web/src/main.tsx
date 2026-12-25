import React, { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import "./index.css";

class XRayErrorBoundary extends React.Component<
  { children: React.ReactNode },
  { error: Error | null }
> {
  state: { error: Error | null } = { error: null };

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  render() {
    if (this.state.error) {
      return (
        <div style={{ minHeight: "100vh", background: "#080b10", color: "#e2e8f0", padding: 32, fontFamily: "ui-monospace, monospace" }}>
          <div style={{ maxWidth: 680, margin: "40px auto", border: "1px solid rgba(244,63,94,0.4)", borderRadius: 8, padding: 20, background: "#0d1420" }}>
            <div style={{ color: "#fb7185", fontSize: 12, textTransform: "uppercase", letterSpacing: 1.5 }}>
              PROJECT X-RAY // UI Render Error
            </div>
            <div style={{ marginTop: 10, fontSize: 13 }}>{this.state.error.message}</div>
            <button
              onClick={() => window.location.reload()}
              style={{ marginTop: 16, padding: "8px 14px", background: "#00e87b", color: "#04110b", border: "none", borderRadius: 6, fontWeight: 700, cursor: "pointer" }}
            >
              Reload Workstation
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <XRayErrorBoundary>
      <App />
    </XRayErrorBoundary>
  </StrictMode>
);
