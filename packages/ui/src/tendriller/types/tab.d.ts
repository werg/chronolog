export interface Session { readonly extensions: { call(name: string, args: unknown[]): Promise<unknown>; subscribe(tell: (message: unknown) => void): () => void } }
/** Colours as `#rrggbb`. */
export interface Palette { readonly background: string; readonly surface: string; readonly text: string; readonly textSecondary: string; readonly primary: string; readonly primaryContrast: string; readonly error: string; readonly border: string }
/** One that can't be read is refused. */
export interface UiTheme { readonly light: Palette; readonly dark: Palette; readonly fontStack: 'system' | 'editorial' | 'mono' | 'rounded'; readonly baseFontPx: number; readonly radiusPx: number }
export interface ShowOptions { readonly theme?: UiTheme; /** Where the approval window is, for an app that signs with somebody's passkey. */ readonly approval?: string; readonly fallback?: boolean }
/** Draws the app that the page's Worker has. The answer takes it away again. */
export function showVerified(element: Element, session: Session, options?: ShowOptions): Promise<() => void>
