import type { Config } from "tailwindcss";

const config: Config = {
  content: [
    "./src/app/**/*.{js,ts,jsx,tsx,mdx}",
    "./src/components/**/*.{js,ts,jsx,tsx,mdx}",
    "./src/config/**/*.{js,ts,jsx,tsx,mdx}",
  ],
  theme: {
    extend: {
      colors: {
        obsidian: "#03050a",
        midnight: {
          950: "#050914",
          900: "#091124",
          800: "#101b36",
        },
        ambercore: {
          200: "#fde7b7",
          300: "#f7cf86",
          400: "#ebb253",
          500: "#d48f2a",
        },
        ivory: "#f4efe6",
      },
      fontFamily: {
        serif: [
          '"Cormorant Garamond"',
          "Georgia",
          '"Times New Roman"',
          "serif",
        ],
        sans: ['"Inter"', "system-ui", "-apple-system", "sans-serif"],
      },
    },
  },
  plugins: [],
};

export default config;
