import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  reactStrictMode: true,
  poweredByHeader: false,
  // The console must never be framed: its form starts scans when writes are enabled.
  async headers() {
    return [
      {
        source: "/:path*",
        headers: [
          { key: "X-Frame-Options", value: "DENY" },
          { key: "Content-Security-Policy", value: "frame-ancestors 'none'" },
          { key: "X-Content-Type-Options", value: "nosniff" },
          { key: "Referrer-Policy", value: "no-referrer" },
        ],
      },
    ];
  },
  // The container build sets NEXT_OUTPUT=standalone to emit a self-contained server
  // (.next/standalone) with only the traced production dependencies. Local
  // `next dev` / `next start` and Vercel are unaffected.
  ...(process.env.NEXT_OUTPUT === "standalone"
    ? {
        output: "standalone" as const,
        // The compiled config is embedded in server.js; the TypeScript compiler is
        // a build-time dependency and must not ship in the runtime image.
        outputFileTracingExcludes: { "*": ["node_modules/typescript/**"] },
      }
    : {}),
};

export default nextConfig;
