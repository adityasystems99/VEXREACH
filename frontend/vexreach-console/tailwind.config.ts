import type { Config } from "tailwindcss";

/**
 * "Neural" theme, shared by the sign-in page and the console.
 * Contrast was checked with the dataviz validator (WCAG 2 ratio, APCA Lc) on the
 * surfaces below: ink, mist-200…500 and accent are ≥ 4.5:1 for small text;
 * mist-600 is ~3.3:1 (non-text marks and disabled controls only).
 */
const config: Config = {
  content: ["./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        void: "#0C0A10", // page plane
        surface: { 950: "#110E16", 900: "#17131D", 800: "#241E2D", 700: "#342B40" },
        ink: "#F4EFFA", // headings and primary figures
        mist: { 200: "#E6E0EE", 300: "#CFC7DA", 400: "#A89FB5", 500: "#8F85A0", 600: "#6E6579", 700: "#4A4256" },
        accent: { DEFAULT: "#C4A5FF", 500: "#A77BF3", 600: "#7C3AED", 700: "#6D28D9" },
        // Status (reserved meaning; always paired with an icon and a label).
        signal: { amber: "#F59E0B", red: "#EF4444", emerald: "#10B981" },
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
