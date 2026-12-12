import { createFileRoute } from '@tanstack/react-router'
import { handleDuetOAuth } from '../lib/auth/duet-oauth-server'
const handle = ({request}: {request: Request}) => handleDuetOAuth(request)
export const Route = createFileRoute('/.well-known/$')({server:{handlers:{GET:handle,POST:handle}}})
