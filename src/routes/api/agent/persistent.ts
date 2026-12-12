import { createFileRoute } from '@tanstack/react-router'
import { handlePersistentAgentRequest } from '../../../lib/auth/persistent-agent-http'

const handle = ({ request }: { request: Request }) => handlePersistentAgentRequest(request)
export const Route = createFileRoute('/api/agent/persistent')({
  server: { handlers: { GET: handle, POST: handle, PATCH: handle, DELETE: handle } },
})
