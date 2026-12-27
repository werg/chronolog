/**
 * What an app's page may choose of its looks: colours for light and dark, a font of the system, sizes. It is checked once, when it is loaded, so that all of it can be read; what
 * covers or hides something is checked at each press (`seen.ts`).
 */
import type { ThemeOptions } from '@mui/material'

/** Colours as `#rrggbb`. */
export interface Palette {
  readonly background: string
  readonly surface: string
  readonly text: string
  readonly textSecondary: string
  readonly primary: string
  readonly primaryContrast: string
  readonly error: string
  readonly border: string
}
export interface UiTheme {
  readonly light: Palette
  readonly dark: Palette
  readonly fontStack: keyof typeof FONTS
  /** From 13 to 24. */
  readonly baseFontPx: number
  /** From 0 to 24. */
  readonly radiusPx: number
}

/** Fonts that a device has. One that is loaded could draw other letters than are written. */
export const FONTS = {
  system: 'system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif',
  editorial: 'ui-serif, Georgia, Cambria, "Times New Roman", serif',
  mono: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
  rounded: 'ui-rounded, "SF Pro Rounded", system-ui, sans-serif',
} as const

function parseHex(hex: string): readonly [number, number, number] | null {
  const m = /^#([0-9a-f]{6})$/iu.exec(hex)
  if (!m) return null
  const n = Number.parseInt(m[1]!, 16)
  return [(n >> 16) & 255, (n >> 8) & 255, n & 255]
}

function relLuminance([r, g, b]: readonly [number, number, number]): number {
  const ch = (v: number) => { const s = v / 255; return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4 }
  return 0.2126 * ch(r) + 0.7152 * ch(g) + 0.0722 * ch(b)
}

export function hexContrast(a: string, b: string): number {
  const ca = parseHex(a), cb = parseHex(b)
  if (!ca || !cb) return 0
  const l1 = relLuminance(ca), l2 = relLuminance(cb)
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05)
}

/** What is wrong with it: text needs a contrast of 4.5, and what only has to be seen 3 (WCAG AA). */
export function themeIssues({ light, dark, fontStack, baseFontPx, radiusPx }: UiTheme): string[] {
  const issues: string[] = [], within = (name: string, x: number, from: number, to: number) => { if (!(x >= from && x <= to)) issues.push(`${name} is ${x}, not from ${from} to ${to}`) }
  if (!Object.hasOwn(FONTS, fontStack)) issues.push(`the font ${String(fontStack)} isn't one of ${Object.keys(FONTS).join(', ')}`)
  within('baseFontPx', baseFontPx, 13, 24); within('radiusPx', radiusPx, 0, 24)
  for (const [mode, p] of Object.entries({ light, dark })) {
    const bad = (Object.entries(p) as [string, string][]).filter(([, colour]) => !parseHex(colour))
    for (const [name, colour] of bad) issues.push(`${mode} ${name} is ${colour}, not #rrggbb`)
    if (bad.length > 0) continue
    for (const [on, under, least] of [['text', 'background', 4.5], ['text', 'surface', 4.5], ['textSecondary', 'background', 4.5], ['textSecondary', 'surface', 4.5], ['primaryContrast', 'primary', 4.5], ['primary', 'surface', 3], ['error', 'surface', 3]] as const)
      if (hexContrast(p[on], p[under]) < least) issues.push(`${mode} ${on} can't be read on ${under}`)
  }
  return issues
}
const checked = (theme: UiTheme): UiTheme => { const issues = themeIssues(theme); if (issues.length > 0) throw new Error(`This theme can't be used: ${issues.join('; ')}`); return theme }

/** For what isn't the library's: the page, the editor, what is dragged, and the Guard's sheet. */
export function themeVars(theme: UiTheme): Readonly<Record<string, string>> {
  const { light, dark, fontStack, baseFontPx, radiusPx } = checked(theme), both = (name: keyof Palette) => `light-dark(${light[name]}, ${dark[name]})`
  return {
    '--page': both('background'), '--surface': both('surface'), '--ink': both('text'), '--quiet': both('textSecondary'), '--accent': both('primary'), '--accent-ink': both('primaryContrast'), '--line': both('border'),
    '--radius': `${radiusPx}px`, '--font': FONTS[fontStack], '--font-size': `${baseFontPx}px`,
  }
}
/** The same for Material UI. */
export function themeOfLibrary(theme: UiTheme): ThemeOptions {
  const { light, dark, fontStack, baseFontPx, radiusPx } = checked(theme)
  const palette = (p: Palette) => ({ palette: {
    background: { default: p.background, paper: p.surface }, text: { primary: p.text, secondary: p.textSecondary }, primary: { main: p.primary, contrastText: p.primaryContrast }, error: { main: p.error }, divider: p.border,
  } })
  // The library's body text is 1rem at a `fontSize` of 14
  return { colorSchemes: { light: palette(light), dark: palette(dark) }, typography: { fontFamily: FONTS[fontStack], fontSize: baseFontPx * 14 / 16 }, shape: { borderRadius: radiusPx } }
}
