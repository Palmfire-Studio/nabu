# Zero-owner-step duet enrollment

Raphael authorized operator enrollment of duet for four named Nabūs and four Highway workspaces. This delegates scoped provisioning to the existing server operator, never human approval powers to duet.

Flow: Claude creates an OAuth public client with its exact supported callback, starts authorization with PKCE S256 and state, and opens a pending consent page. Skipper reads the public pending request ID from that browser page. Ferb checks client, callback, resource and challenge fingerprint against that browser request and approves this exact one-time request using root-only local operator control. The page then completes the OAuth redirect. Claude exchanges the authorization code with its secret PKCE verifier and stores access/refresh tokens. No human owner secret, API client or manual copy step.

Trust boundary: ordinary requests cannot self-approve. Registration is not approval. Only an authenticated existing server operator can authorize the exact pending request for the preauthorized duet identity and fixed resource scope. Codes are one-time, short lived, PKCE-bound and redirect/client/resource-bound. Refresh credentials rotate, replay revokes their family, access tokens expire, and the revocable authorization family has no scheduled expiry. Store only hashes of codes/access/refresh tokens in the dedicated SQLite credential store. No credentials in application logs, conversation or ordinary files. The OAuth authorization code uses the supported callback protocol; it is not a bearer resource credential.

Existing normal-agent permission checks remain authoritative. Revoking the underlying named identity or the OAuth grant denies access. No changes to existing tokens, temporary invites, owner login, administrative permissions or unrelated deployments.

Open integration check: actual Claude connector registration mode and callback must be verified by Skipper before enabling production enrollment. Do not approve unidentified pending requests or mint duplicate duet identities.
