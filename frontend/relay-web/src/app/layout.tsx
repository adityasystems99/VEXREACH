import type { Metadata } from "next";
import { SITE_CONFIG } from "@/config/copy";
import "./globals.css";

export const metadata: Metadata = {
  title: `${SITE_CONFIG.codename} — ${SITE_CONFIG.protocolName}`,
  description:
    "Send first. Be seen later. An interactive six-scene journey through a private-relay architecture.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark">
      <body className="bg-obsidian text-ivory antialiased selection:bg-ambercore-400/25 selection:text-ambercore-200">
        {children}
      </body>
    </html>
  );
}
