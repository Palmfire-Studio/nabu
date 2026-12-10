import { createFileRoute } from '@tanstack/react-router'
import { getSharedSpaceService, requireSharedSpaceOwner, sharedSpaceErrorResponse } from '../../../../lib/shared-spaces/http'

async function readOptionalInviteTtlHours(request: Request): Promise<number | null> {
  const text = await request.text().catch(() => '')
  if (!text.trim()) {
    return null
  }
  try {
    const body = JSON.parse(text) as { inviteTtlHours?: unknown }
    return typeof body.inviteTtlHours === 'number' ? body.inviteTtlHours : null
  } catch {
    return null
  }
}

export const Route = createFileRoute('/api/shared-spaces/$sharedSpaceId/invites')({
  server: {
    handlers: {
      POST: async ({ request, params }) => {
        const auth = await requireSharedSpaceOwner(request)
        if (auth.response) {
          return auth.response
        }

        try {
          const inviteTtlHours = await readOptionalInviteTtlHours(request)
          const invite = await getSharedSpaceService(request).createSharedSpaceInvite({
            ownerPrincipalId: auth.principal!.principalId,
            sharedSpaceId: params.sharedSpaceId,
            inviteTtlHours,
          })
          return Response.json(invite, { status: 201 })
        } catch (error) {
          return sharedSpaceErrorResponse(error)
        }
      },
    },
  },
})
