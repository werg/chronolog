import { describe, expect, it } from 'vitest'
import { hexContrast, themeIssues, themeOfLibrary, themeVars, type UiTheme } from './web/theme.js'

const theme: UiTheme = {
  light: { background: '#f6f6f5', surface: '#ffffff', text: '#191919', textSecondary: '#575757', primary: '#7b1fa2', primaryContrast: '#ffffff', error: '#c62828', border: '#deddd9' },
  dark: { background: '#121212', surface: '#1b1b1e', text: '#f2f2f2', textSecondary: '#b3b3b8', primary: '#ce93d8', primaryContrast: '#1a0b1e', error: '#ef9a9a', border: '#323238' },
  fontStack: 'editorial', baseFontPx: 18, radiusPx: 4,
}

describe('a theme', () => {
  it('reaches the library and all that stands around it, in light and in dark', () => {
    expect(themeIssues(theme)).toEqual([])
    expect(themeVars(theme)).toMatchObject({ '--accent': 'light-dark(#7b1fa2, #ce93d8)', '--accent-ink': 'light-dark(#ffffff, #1a0b1e)', '--font-size': '18px', '--radius': '4px' })
    expect(themeOfLibrary(theme)).toMatchObject({
      colorSchemes: { light: { palette: { primary: { main: '#7b1fa2' }, background: { paper: '#ffffff' } } }, dark: { palette: { primary: { main: '#ce93d8' }, background: { paper: '#1b1b1e' } } } },
      typography: { fontSize: 15.75 }, shape: { borderRadius: 4 },
    })
    expect(hexContrast('#000000', '#ffffff')).toBeCloseTo(21)
  })
  it('is refused if it can\'t be read, in either of them, or has a font from elsewhere', () => {
    expect(themeIssues({ ...theme, dark: { ...theme.dark, text: '#333333' } })).toEqual(["dark text can't be read on background", "dark text can't be read on surface"])
    expect(themeIssues({ ...theme, baseFontPx: 8 })).toEqual(['baseFontPx is 8, not from 13 to 24'])
    expect(() => themeVars({ ...theme, fontStack: 'https://evil.example/a.woff2' as 'system' })).toThrow("the font https://evil.example/a.woff2 isn't one of")
    expect(() => themeOfLibrary({ ...theme, light: { ...theme.light, primary: 'red' } })).toThrow('light primary is red, not #rrggbb')
  })
})
