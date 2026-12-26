import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  reactStrictMode: true,
  poweredByHeader: false,
  // The container build sets NEXT_OUTPUT=standalone to emit a self-contained server
  // (.next/standalone) with only the traced production dependencies. Local
  // `next dev` / `next start` are unaffected.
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
