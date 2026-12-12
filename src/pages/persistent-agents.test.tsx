// @vitest-environment jsdom
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import { PersistentAgentsPage } from './persistent-agents'

afterEach(() => vi.unstubAllGlobals())
it('reveals a created header only in a masked input and copies directly to the clipboard', async () => {
  const writeText = vi.fn().mockResolvedValue(undefined)
  Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText } })
  const fetchMock = vi.fn().mockImplementation((_url, options) => Promise.resolve({
    ok: true, status: options?.method === 'POST' ? 201 : 200,
    json: async () => options?.method === 'POST' ? { credential: 'synthetic-test-value' } : { agents: [] },
  }))
  vi.stubGlobal('fetch', fetchMock)
  render(<PersistentAgentsPage />)
  fireEvent.change(screen.getByPlaceholderText('Claude Duet'), { target: { value: 'Claude Duet' } })
  fireEvent.click(screen.getByRole('button', { name: 'Create agent access' }))
  const field = screen.getByLabelText('New Authorization header value') as HTMLInputElement
  await waitFor(() => expect(field.value).toBe('Bearer synthetic-test-value'))
  expect(field.type).toBe('password')
  expect(document.body.textContent?.includes('synthetic-test-value')).toBe(false)
  fireEvent.click(screen.getByRole('button', { name: 'Copy value' }))
  await waitFor(() => expect(writeText).toHaveBeenCalledWith('Bearer synthetic-test-value'))
  fireEvent.click(screen.getByRole('button', { name: 'Hide value' }))
  expect(field.value).toBe('')
})
