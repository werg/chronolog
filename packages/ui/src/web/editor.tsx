/// <reference lib="dom" />
/** CodeMirror, as one more element (see `extra.tsx`). */
import { json } from '@codemirror/lang-json'
import { javascript } from '@codemirror/lang-javascript'
import { markdown } from '@codemirror/lang-markdown'
import { EditorState } from '@codemirror/state'
import { Box, FormLabel, useMediaQuery } from '@mui/material'
import { basicSetup, EditorView } from 'codemirror'
import { useEffect, useId, useRef, type ReactNode } from 'react'

const LANGUAGES = { text: null, markdown: () => markdown(), javascript: () => javascript(), typescript: () => javascript({ typescript: true }), json: () => json() }
export interface EditorProps { label?: ReactNode; value: string; language?: 'text' | 'markdown' | 'javascript' | 'typescript' | 'json'; disabled?: boolean; onChange?: (event: unknown, value: string) => void }
/** A longer text or a program, with colours and numbered lines. */
export function Editor({ label, value, language = 'text', disabled = false, onChange, ...rest }: EditorProps) {
  const id = useId(), box = useRef<HTMLDivElement>(null), view = useRef<EditorView | null>(null), now = useRef({ value, onChange }), dark = useMediaQuery('(prefers-color-scheme: dark)', { noSsr: true })
  now.current = { value, onChange }
  useEffect(() => {
    const colours = LANGUAGES[language]
    const made = view.current = new EditorView({ parent: box.current!, state: EditorState.create({ doc: now.current.value, extensions: [basicSetup, ...(colours ? [colours()] : []), EditorView.lineWrapping, EditorView.darkTheme.of(dark), EditorState.readOnly.of(disabled), EditorView.editable.of(!disabled),
      EditorView.contentAttributes.of({ 'aria-labelledby': id }), EditorView.updateListener.of(u => { if (u.docChanged && !u.transactions.some(t => t.isUserEvent('told'))) now.current.onChange?.(null, u.state.doc.toString()) })] }) })
    return () => { made.destroy(); view.current = null }
  }, [language, disabled, id, dark])
  useEffect(() => {
    const at = view.current, is = at?.state.doc.toString()
    if (!at || is === undefined || is === value) return
    // Only what is different, so that the caret stays where it was
    let from = 0, end = 0
    while (from < is.length && from < value.length && is[from] === value[from]) from++
    while (end < is.length - from && end < value.length - from && is.at(-1 - end) === value.at(-1 - end)) end++
    at.dispatch({ changes: { from, to: is.length - end, insert: value.slice(from, value.length - end) }, userEvent: 'told' })
  }, [value])
  return <Box {...rest} className="ui-editor"><FormLabel component="span" id={id}>{label}</FormLabel><div ref={box} /></Box>
}
