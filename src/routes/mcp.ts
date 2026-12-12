import { withDuetOAuthChallenge } from '../lib/auth/duet-oauth-server'
import { createFileRoute } from '@tanstack/react-router'
import { handleMcpRequest } from '../lib/mcp/http'

export const Route = createFileRoute('/mcp')({
  server: {
    handlers: {
      GET: ({ request }) => withDuetOAuthChallenge(request,handleMcpRequest),
      POST: ({ request }) => withDuetOAuthChallenge(request,handleMcpRequest),
    },
  },
})
