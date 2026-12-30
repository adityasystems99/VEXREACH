import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "VEXReach — Understand the Path. Prove the Risk.",
  description:
    "AI-assisted, Kubernetes-native vulnerability intelligence investigating dependency vulnerabilities, application reachability, attack paths, runtime evidence, and OpenVEX remediation impact.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark">
      <body className="bg-graphite text-signal-ice antialiased selection:bg-signal-blue/25 selection:text-signal-ice">
        {children}
      </body>
    </html>
  );
}
