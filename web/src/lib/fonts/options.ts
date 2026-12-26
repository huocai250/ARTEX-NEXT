// Font choices offered in settings. Only fonts with a real font file in the
// repo (the `geist` package) are listed — previously 15 extra options
// (Inter, Roboto, Lora, …) all aliased the same Geist file, so switching
// changed nothing. Add an option here only together with its real font file
// in registry.ts; do not re-add placeholder aliases.
//
// This module is pure metadata so client components can import the options
// without pulling next/font loaders into their bundle.
export const FONT_OPTIONS = [
  { key: "geist", label: "Geist" },
  { key: "geistMono", label: "Geist Mono" },
  { key: "geistPixelSquare", label: "Geist Pixel Square" },
] as const;

export type FontKey = (typeof FONT_OPTIONS)[number]["key"];

export const FONT_KEYS = FONT_OPTIONS.map((font) => font.key) as readonly FontKey[];

export const fontOptions = FONT_OPTIONS;
