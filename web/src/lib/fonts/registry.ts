// Real font files only: the three Geist families shipped by the `geist`
// package. The previous registry aliased 15 additional names (Inter, Roboto,
// JetBrains Mono, …) to the same Geist files, so the settings switcher
// appeared to work but never changed the rendered font; those options were
// removed (see options.ts). Stored preferences naming a removed font fall
// back to the default via FONT_KEYS validation in the boot script/provider.
//
// Server-side only (next/font): client components import options.ts instead.
import { GeistMono } from "geist/font/mono";
import { GeistSans } from "geist/font/sans";
import localFont from "next/font/local";

// Declared directly instead of via geist/font/pixel: that module also
// defines Grid/Circle/Triangle/Line, and importing it preloads all five
// pixel variants on every page even though only Square is offered.
const GeistPixelSquare = localFont({
  src: "../../../node_modules/geist/dist/fonts/geist-pixel/GeistPixel-Square.woff2",
  variable: "--font-geist-pixel-square",
  weight: "500",
  fallback: ["Geist Mono", "ui-monospace", "monospace"],
  adjustFontFallback: false,
});

import type { FontKey } from "./options";

export type { FontKey } from "./options";
export { fontOptions } from "./options";

export const fontRegistry: Record<FontKey, { label: string; font: typeof GeistSans }> = {
  geist: { label: "Geist", font: GeistSans },
  geistMono: { label: "Geist Mono", font: GeistMono },
  geistPixelSquare: { label: "Geist Pixel Square", font: GeistPixelSquare },
};

export const fontVars = Object.values(fontRegistry)
  .map((f) => f.font.variable)
  .join(" ");
