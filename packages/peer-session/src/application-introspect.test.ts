// SPDX-License-Identifier: MIT
import { describe, expect, it } from 'vitest'
import {
  defineApplication,
  defineCommand,
  defineQuery,
  describeApplicationRoute,
  exampleFromInputSchema,
  introspectApplication,
} from './definition.js'

describe('introspectApplication & exampleFromInputSchema', () => {
  const app = defineApplication({
    id: 'demo.tasks',
    version: '1.0.0',
    commands: {
      addTask: defineCommand({
        description: 'Create a task',
        topic: 'tasks',
        command: 'add',
        input: {
          type: 'object',
          properties: {
            title: { type: 'string', minLength: 1, maxLength: 120 },
            priority: { type: 'string', enum: ['low', 'medium', 'high'] },
          },
          required: ['title', 'priority'],
        },
      }),
    },
    queries: {
      listTasks: defineQuery({
        description: 'List all tasks',
        topic: 'tasks',
        query: 'list',
        input: {
          type: 'object',
          properties: {
            limit: { type: 'integer', minimum: 1, maximum: 100 },
          },
        },
      }),
    },
  })

  it('produces sorted self-documenting commands, queries, topics, and examples', () => {
    const doc = introspectApplication(app)
    expect(doc.id).toBe('demo.tasks')
    expect(doc.topics).toEqual(['tasks'])
    expect(doc.queries.length).toBe(1)
    expect(doc.commands.length).toBe(1)
    expect(doc.commands[0]?.exampleInput).toEqual({ title: 'example', priority: 'low' })
    expect(doc.queries[0]?.exampleInput).toEqual({ limit: 1 })
  })

  it('resolves routes by bare name or qualified kind prefix', () => {
    expect(describeApplicationRoute(app, 'addTask')?.kind).toBe('command')
    expect(describeApplicationRoute(app, 'command:addTask')?.access).toBe('write')
    expect(describeApplicationRoute(app, 'query:listTasks')?.access).toBe('read')
    expect(describeApplicationRoute(app, 'missing')).toBeNull()
  })

  it('synthesizes examples for nested arrays, booleans, and defaults', () => {
    const ex = exampleFromInputSchema({
      type: 'object',
      properties: {
        tags: { type: 'array', minItems: 1, items: { type: 'string' } },
        active: { type: 'boolean', default: true },
      },
      required: ['tags', 'active'],
    })
    expect(ex).toEqual({ tags: ['example'], active: true })
  })
})
