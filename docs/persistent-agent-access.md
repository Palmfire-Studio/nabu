# Persistent agent access

The human owner can open `/settings/persistent-agents`, sign in, and create a named read-only or read/write credential. It lasts until revoked and covers the vault. It grants no shared-space management, credential management, or human approval authority. This is separate from all existing temporary connections, invitations and shared-space leases; their lifetimes are unchanged.

Set a connector to **No sign-in**, use the service's `/mcp` endpoint, and add required header **Authorization**. Copy the complete `Bearer …` value from the owner page directly into the connector's secure header-value field. Never paste it into an AI conversation, ordinary files, task records or logs. Creation and rotation reveal a secret once, in browser memory only. The service stores only its SHA-256 hash in `NABU_DATA_PATH/persistent-agents.sqlite`. That directory must be mounted on durable storage. Do not copy browser sessions or use agent tools to read the displayed secret.

Use **Rotate credential** to atomically replace a credential without changing its identity or permissions. The old credential stops working immediately. Update the connector's secure field with the new value. Use **Revoke access** to disable the identity permanently; re-enrollment creates a new identity.

The owner-session-only API at `/api/agent/persistent` supports GET (metadata only), POST `{name, permissions}`, PATCH `{id}` (rotate), and DELETE `{id}` (revoke). Mutations require same-origin JSON; bearer credentials cannot manage this endpoint. Credential metadata has `expiresAt: null` and `canManageSharedSpaces: false`. Names are labels, not authentication secrets. Back up the credential metadata database along with the existing metadata and Markdown vault.

Rollback to an earlier application image ignores the separate persistent store and disables these credentials; it does not broaden them into owner access. Temporary token records remain untouched. Existing in-flight requests may finish when rotation/revocation occurs; all subsequent authentication checks reject the retired secret.
