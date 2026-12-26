import type { Config } from "tailwindcss";

const config: Config = {
  content: ["./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        graphite: "#06090F",
        navy: { 950: "#0A111F", 900: "#0E1729", 800: "#16233B", 700: "#22324F" },
        signal: {
          blue: "#38BDF8",
          ice: "#E2F1FF",
          amber: "#F59E0B",
          red: "#EF4444",
          emerald: "#10B981",
        },
      },
      fontFamily: {
        display: ["var(--font-display)", "Inter", "system-ui", "sans-serif"],
        sans: ["Inter", "system-ui", "-apple-system", "Segoe UI", "sans-serif"],
        mono: ['"JetBrains Mono"', '"Cascadia Code"', "Consolas", "monospace"],
      },
    },
  },
  plugins: [],
};

export default config;
