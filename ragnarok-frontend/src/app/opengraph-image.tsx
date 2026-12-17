import { ImageResponse } from "next/og";

export const alt = "Ragnarøk — online website pentest by Svalbard Security";
export const size = { width: 1200, height: 630 };
export const contentType = "image/png";

export default function OpengraphImage() {
  return new ImageResponse(
    (
      <div
        style={{
          width: "100%",
          height: "100%",
          display: "flex",
          flexDirection: "column",
          justifyContent: "space-between",
          padding: "72px 80px",
          background: "linear-gradient(135deg, #0a0a0a 0%, #120a1f 60%, #2a1347 100%)",
          color: "#ffffff",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", fontSize: 30, color: "#E3CAFE", letterSpacing: 2 }}>
          RAGNARØK · SVALBARD SECURITY
        </div>
        <div style={{ display: "flex", flexDirection: "column" }}>
          <div style={{ fontSize: 76, fontWeight: 600, lineHeight: 1.05, letterSpacing: -2 }}>
            See your website the way an attacker does
          </div>
          <div style={{ marginTop: 28, fontSize: 32, color: "#c4c4c4", lineHeight: 1.35 }}>
            Automated external pentest: exposed services, vulnerabilities, TLS, subdomains and leaked credentials.
          </div>
        </div>
        <div style={{ display: "flex", justifyContent: "space-between", fontSize: 28 }}>
          <span style={{ color: "#34d399" }}>Free overview in minutes</span>
          <span style={{ color: "#a3a3a3" }}>ragnarok.svalbard.ca</span>
        </div>
      </div>
    ),
    size,
  );
}
