import type { Metadata } from "next";
import { Questrial } from "next/font/google";
import type { ReactNode } from "react";
import "./globals.css";

// Self-hosted at build time by next/font: visitors' browsers never contact Google.
const display = Questrial({ weight: "400", subsets: ["latin"], variable: "--font-display", display: "swap" });

// The brand mark, inlined as a data URI: no extra request, so nothing for the sign-in
// middleware to redirect, and no 404 for /favicon.ico.
const ICON = `data:image/svg+xml,${encodeURIComponent(
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">' +
    '<rect width="32" height="32" rx="8" fill="#17131d"/>' +
    '<path d="M8 21 15 10l9 6-7 8z" fill="none" stroke="#c4a5ff" stroke-opacity=".55" stroke-width="1.3"/>' +
    '<circle cx="8" cy="21" r="2.6" fill="#f3ecff"/><circle cx="15" cy="10" r="3" fill="#c4a5ff"/>' +
    '<circle cx="24" cy="16" r="2.3" fill="#a77bf3"/><circle cx="17" cy="24" r="1.9" fill="#e9d5ff"/>' +
    "</svg>",
)}`;

export const metadata: Metadata = {
  title: "VEXReach Console",
  description: "Operator console for the VEXReach vulnerability intelligence backend",
  robots: { index: false, follow: false },
  icons: { icon: ICON },
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en" className={display.variable}>
      <body>{children}</body>
    </html>
  );
}
