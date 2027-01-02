/** The colours and sizes that a page chose (`themeVars`), for what a library lays beside the app's part of the page, where it would inherit none of them. */
import { createContext } from 'react'

export const VarsOf = createContext<object | undefined>(undefined)
