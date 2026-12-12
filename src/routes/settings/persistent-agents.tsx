import { createFileRoute } from '@tanstack/react-router'
import { PersistentAgentsPage } from '../../pages/persistent-agents'

export const Route = createFileRoute('/settings/persistent-agents')({ component: PersistentAgentsPage })
