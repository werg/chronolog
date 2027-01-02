import { describe, expect, it } from 'vitest'
import { isLogWord, isWord, placeOf } from './standard-constants.js'

describe('words and places', () => {
  it('knows the words of the runtime, of a program and of one command, and none of the old ones', () => {
    for (const word of ['read', 'bind', 'govern', 'device', 'vouch', 'enter', 'host', 'crm.sales', 'do:post', 'do:notes/add']) expect(isWord(word), word).toBe(true)
    for (const word of ['administrator', 'publisher', 'writer', 'reader', 'member', 'scope:x', 'admin', 'do:', 'Crm.sales', '']) expect(isWord(word), word).toBe(false)
    expect(isLogWord('crm.sales')).toBe(false)
  })
  it('takes a name for a topic, also one that is called page', () => {
    expect(placeOf(undefined, 'crm')).toBe('topic:crm')
    expect(placeOf(undefined, undefined)).toBeNull()
    expect(placeOf('/', 'crm')).toBe('page')
    expect(placeOf('page', 'crm')).toBe('topic:page')
    expect(placeOf('branch:main', 'crm')).toBe('branch:main')
    expect(placeOf('', 'crm')).toBeNull()
  })
})
