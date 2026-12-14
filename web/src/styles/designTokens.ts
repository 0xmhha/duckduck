// SPDX-License-Identifier: AGPL-3.0-only

/**
 * Machine-readable source of truth for DuckDuck design tokens (docs/10-planning/design-tokens.md)
 * and WCAG 2.2 AA contrast verification utilities.
 */
export const DESIGN_TOKENS = {
  color: {
    primary: {
      50: "#FFF5EC",
      100: "#FFE8D6",
      200: "#FFD2B2",
      300: "#FFB687",
      400: "#FF924D",
      500: "#EE6600",
      600: "#DE5600",
      700: "#B84006",
      800: "#923312",
      900: "#6E2712",
      950: "#48190D",
    },
    neutral: {
      0: "#FFFFFF",
      50: "#FCFAF8",
      100: "#F5F2EF",
      200: "#EAE5E2",
      300: "#D9D3CE",
      400: "#B0A9A4",
      500: "#8C857F",
      600: "#6E6762",
      700: "#58514C",
      800: "#3F3935",
      900: "#2A2522",
      950: "#1A1613",
    },
    success: {
      50: "#EEFBF0",
      300: "#8EDF9F",
      400: "#61CB7C",
      600: "#25984D",
      700: "#1D7D3E",
      950: "#0F3118",
    },
    warning: {
      50: "#FFF8E9",
      300: "#FDCB5B",
      400: "#F1B707",
      700: "#A06B00",
      800: "#7E4F00",
      950: "#3F2404",
    },
    danger: {
      50: "#FFF2F0",
      300: "#FFA8A0",
      400: "#FF7871",
      600: "#D92931",
      700: "#B72028",
      950: "#461211",
    },
    info: {
      50: "#EFF6FF",
      300: "#9CC7FF",
      400: "#6DAAF8",
      600: "#2E76CB",
      700: "#2160AB",
      950: "#0E2440",
    },
  },
  roles: {
    light: {
      bgCanvas: "#FCFAF8",
      bgSurface: "#FFFFFF",
      bgSunken: "#F5F2EF",
      bgSelected: "#FFF5EC",
      textDefault: "#2A2522",
      textSecondary: "#58514C",
      textPlaceholder: "#6E6762",
      textLink: "#B84006",
      actionPrimaryBgDefault: "#EE6600",
      actionPrimaryBgHover: "#FF924D",
      actionPrimaryBgPressed: "#DE5600",
      actionPrimaryText: "#1A1613",
      actionDangerBgDefault: "#D92931",
      actionDangerText: "#FFFFFF",
    },
    dark: {
      bgCanvas: "#1A1613",
      bgSurface: "#2A2522",
      bgRaised: "#3F3935",
      bgSelected: "#48190D",
      textDefault: "#FCFAF8",
      textSecondary: "#D9D3CE",
      textPlaceholder: "#B0A9A4",
      textLink: "#FFB687",
      actionPrimaryBgDefault: "#EE6600",
      actionPrimaryBgHover: "#FF924D",
      actionPrimaryBgPressed: "#DE5600",
      actionPrimaryText: "#1A1613",
      actionDangerBgDefault: "#D92931",
      actionDangerText: "#FFFFFF",
    },
  },
  size: {
    targetMinPx: 44,
  },
} as const;

export function hexToRelativeLuminance(hex: string): number {
  const clean = hex.replace(/^#/, "");
  const r = parseInt(clean.slice(0, 2), 16) / 255;
  const g = parseInt(clean.slice(2, 4), 16) / 255;
  const b = parseInt(clean.slice(4, 6), 16) / 255;

  const linearize = (v: number) =>
    v <= 0.04045 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4);

  return 0.2126 * linearize(r) + 0.7152 * linearize(g) + 0.0722 * linearize(b);
}

export function contrastRatio(hexA: string, hexB: string): number {
  const lumA = hexToRelativeLuminance(hexA);
  const lumB = hexToRelativeLuminance(hexB);
  const lighter = Math.max(lumA, lumB);
  const darker = Math.min(lumA, lumB);
  return (lighter + 0.05) / (darker + 0.05);
}
