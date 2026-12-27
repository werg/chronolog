// eslint-disable-next-line @typescript-eslint/triple-slash-reference -- it says what any `.css` is, so there is nothing to import from it
/// <reference path="./css.d.ts" />
/** For the tab of a verified page (Tendriller): draws the app that the Worker has, with its style. */
import style from '../web/style.css'
import { show, type ScreenOptions, type Session } from '../web/index.js'

export async function showVerified(element: Element, session: Session, options?: ScreenOptions): Promise<() => void> {
  const sheet = document.createElement('style')
  sheet.textContent = style
  document.head.append(sheet)
  const gone = await show(element, session, options)
  return () => { gone(); sheet.remove() }
}
