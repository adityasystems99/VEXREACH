import type { Metadata } from "next";
import "@fontsource/inter/700.css";
import "./globals.css";
import "./portal.css";

export const metadata: Metadata = {
  title: "Dayzero — Day 0 ready.",
  description:
    "Learn the craft, ship work with a real team, and start your first day with proof.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body className="antialiased">{children}</body>
    </html>
  );
}
