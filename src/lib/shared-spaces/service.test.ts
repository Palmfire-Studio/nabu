import { afterEach, describe, expect, it } from 'vitest'
import { mkdir, mkdtemp, rm, symlink, writeFile } from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import {
  DEFAULT_SHARED_SPACE_DURATION_DAYS,
  DEFAULT_INVITE_TTL_HOURS,
  INVITE_TTL_MS,
  MAX_INVITE_TTL_HOURS,
  MAX_SHARED_SPACE_DURATION_DAYS,
  MIN_SHARED_SPACE_DURATION_DAYS,
  PROPOSAL_TTL_MS,
  SharedSpaceService,
  __resetSharedSpaceServiceForTests,
} from './service'
import { hashSecret } from './crypto'
import { getSharedSpaceStore } from './store'

const originalKnowledgePath = process.env.KNOWLEDGE_PATH
const originalDataPath = process.env.NABU_DATA_PATH
const tempRoots: string[] = []

async function createFixture(files: Record<string, string>) {
  const root = await mkdtemp(path.join(os.tmpdir(), 'nabu-shared-space-'))
  const dataPath = await mkdtemp(path.join(os.tmpdir(), 'nabu-shared-space-data-'))
  tempRoots.push(root, dataPath)

  await Promise.all(
    Object.entries(files).map(async ([relPath, contents]) => {
      const absolutePath = path.join(root, relPath)
      await mkdir(path.dirname(absolutePath), { recursive: true })
      await writeFile(absolutePath, contents)
    }),
  )

  process.env.KNOWLEDGE_PATH = root
  process.env.NABU_DATA_PATH = dataPath
  __resetSharedSpaceServiceForTests()
  return root
}

afterEach(async () => {
  process.env.KNOWLEDGE_PATH = originalKnowledgePath
  process.env.NABU_DATA_PATH = originalDataPath
  __resetSharedSpaceServiceForTests()
  await Promise.allSettled(tempRoots.map((root) => rm(root, { recursive: true, force: true })))
  tempRoots.length = 0
})

describe('shared-space service', () => {
  it('creates a complete recursive live-scope proposal without sharing', async () => {
    await createFixture({
      'little-helpers/README.md': '# Helpers',
      'little-helpers/decisions/api.md': '# API',
      'little-helpers/research/competitors.md': '# Competitors',
      'little-helpers/assets/logo.txt': 'asset',
    })
    const service = new SharedSpaceService({ now: () => 1_000, baseUrl: 'https://nabu.example' })

    const proposal = await service.proposeSharedSpace({ ownerPrincipalId: 'owner', path: 'little-helpers' })

    expect(proposal).toMatchObject({
      rootPath: 'little-helpers',
      files: [
        'little-helpers/README.md',
        'little-helpers/assets/logo.txt',
        'little-helpers/decisions/api.md',
        'little-helpers/research/competitors.md',
      ],
      folders: ['little-helpers/assets', 'little-helpers/decisions', 'little-helpers/research'],
      fileCount: 4,
      totalBytes: expect.any(Number),
      liveRecursiveScope: true,
      expiresAt: new Date(1_000 + 10 * 60 * 1_000).toISOString(),
    })
    expect(proposal.warnings.join(' ')).toContain('added under this path later')
    expect(await service.listSharedSpaces({ ownerPrincipalId: 'owner' })).toEqual([])
  })

  it('rejects root, traversal, absolute, and symlink proposal paths', async () => {
    const root = await createFixture({ 'little-helpers/readme.md': '# Helpers' })
    const outside = await mkdtemp(path.join(os.tmpdir(), 'nabu-shared-space-outside-'))
    tempRoots.push(outside)
    await symlink(outside, path.join(root, 'linked'), 'junction')
    const service = new SharedSpaceService({ now: () => 1_000 })

    for (const unsafePath of ['', '.', '..', '../private', path.join(root, 'little-helpers'), 'linked']) {
      await expect(service.proposeSharedSpace({ ownerPrincipalId: 'owner', path: unsafePath })).rejects.toMatchObject({
        code: 'SHARED_SPACE_PATH_UNSAFE',
      })
    }
  })

  it('shares the whole vault only when the owner explicitly asks for "/"', async () => {
    await createFixture({ 'top.md': '# Top', 'little-helpers/readme.md': '# Helpers' })
    const service = new SharedSpaceService({ now: () => 1_000, baseUrl: 'https://nabu.example' })

    const proposal = await service.proposeSharedSpace({ ownerPrincipalId: 'owner', path: '/' })
    expect(proposal).toMatchObject({ rootPath: '', files: ['little-helpers/readme.md', 'top.md'], folders: ['little-helpers'] })

    const confirmed = await service.confirmSharedSpace({ ownerPrincipalId: 'owner', proposalId: proposal.proposalId, confirmed: true })
    expect(confirmed.rootPath).toBe('')
    const redeemed = await service.redeemSharedSpaceInvite({ inviteUrl: confirmed.inviteUrl })
    expect(redeemed.rootPath).toBe('')
  })

  it('defaults invites to six hours and lets the owner choose a lifetime within bounds', async () => {
    await createFixture({ 'little-helpers/readme.md': '# Helpers' })
    const hour = 60 * 60 * 1_000
    const service = new SharedSpaceService({ now: () => 1_000, baseUrl: 'https://nabu.example' })
    expect(DEFAULT_INVITE_TTL_HOURS).toBe(6)
    expect(INVITE_TTL_MS).toBe(6 * hour)

    const proposal = await service.proposeSharedSpace({ ownerPrincipalId: 'owner', path: 'little-helpers' })
    await expect(service.confirmSharedSpace({
      ownerPrincipalId: 'owner', proposalId: proposal.proposalId, confirmed: true, inviteTtlHours: 0,
    })).rejects.toMatchObject({ code: 'SHARED_SPACE_INVITE_TTL_INVALID' })
    const confirmed = await service.confirmSharedSpace({
      ownerPrincipalId: 'owner', proposalId: proposal.proposalId, confirmed: true, durationDays: 90, inviteTtlHours: 48,
    })
    expect(confirmed.inviteExpiresAt).toBe(new Date(1_000 + 48 * hour).toISOString())
    expect(confirmed.redemption.expiresAt).toBe(confirmed.inviteExpiresAt)

    const replacement = await service.createSharedSpaceInvite({ ownerPrincipalId: 'owner', sharedSpaceId: confirmed.sharedSpaceId })
    expect(replacement.inviteExpiresAt).toBe(new Date(1_000 + 6 * hour).toISOString())
    const custom = await service.createSharedSpaceInvite({ ownerPrincipalId: 'owner', sharedSpaceId: confirmed.sharedSpaceId, inviteTtlHours: 12 })
    expect(custom.inviteExpiresAt).toBe(new Date(1_000 + 12 * hour).toISOString())
    await expect(service.createSharedSpaceInvite({
      ownerPrincipalId: 'owner', sharedSpaceId: confirmed.sharedSpaceId, inviteTtlHours: MAX_INVITE_TTL_HOURS + 1,
    })).rejects.toMatchObject({ code: 'SHARED_SPACE_INVITE_TTL_INVALID' })
  })

  it('never lets an invite outlive its shared space', async () => {
    await createFixture({ 'little-helpers/readme.md': '# Helpers' })
    const service = new SharedSpaceService({ now: () => 1_000, baseUrl: 'https://nabu.example' })
    const proposal = await service.proposeSharedSpace({ ownerPrincipalId: 'owner', path: 'little-helpers' })
    const confirmed = await service.confirmSharedSpace({
      ownerPrincipalId: 'owner', proposalId: proposal.proposalId, confirmed: true, durationDays: 1, inviteTtlHours: MAX_INVITE_TTL_HOURS,
    })
    expect(confirmed.inviteExpiresAt).toBe(confirmed.sharedSpaceExpiresAt)
  })

  it('requires explicit confirmation and enforces lease duration bounds', async () => {
    await createFixture({ 'little-helpers/readme.md': '# Helpers' })
    const service = new SharedSpaceService({ now: () => 1_000, baseUrl: 'https://nabu.example' })
    const proposal = await service.proposeSharedSpace({ ownerPrincipalId: 'owner', path: 'little-helpers' })

    await expect(
      service.confirmSharedSpace({ ownerPrincipalId: 'owner', proposalId: proposal.proposalId, confirmed: false }),
    ).rejects.toMatchObject({ code: 'SHARED_SPACE_CONFIRMATION_REQUIRED' })
    await expect(
      service.confirmSharedSpace({
        ownerPrincipalId: 'owner',
        proposalId: proposal.proposalId,
        confirmed: true,
        durationDays: MIN_SHARED_SPACE_DURATION_DAYS - 1,
      }),
    ).rejects.toMatchObject({ code: 'SHARED_SPACE_DURATION_INVALID' })
    await expect(
      service.confirmSharedSpace({
        ownerPrincipalId: 'owner',
        proposalId: proposal.proposalId,
        confirmed: true,
        durationDays: MAX_SHARED_SPACE_DURATION_DAYS + 1,
      }),
    ).rejects.toMatchObject({ code: 'SHARED_SPACE_DURATION_INVALID' })

    const confirmed = await service.confirmSharedSpace({
      ownerPrincipalId: 'owner',
      proposalId: proposal.proposalId,
      confirmed: true,
    })
    expect(confirmed.sharedSpaceExpiresAt).toBe(
      new Date(1_000 + DEFAULT_SHARED_SPACE_DURATION_DAYS * 24 * 60 * 60 * 1_000).toISOString(),
    )
    expect(confirmed.inviteExpiresAt).toBe(new Date(1_000 + INVITE_TTL_MS).toISOString())
    expect(confirmed.inviteUrl).toMatch(/^https:\/\/nabu\.example\/invites\/[A-Za-z0-9_-]+$/)
  })

  it('expires proposals before they can create a shared space', async () => {
    await createFixture({ 'little-helpers/readme.md': '# Helpers' })
    let now = 1_000
    const service = new SharedSpaceService({ now: () => now })
    const proposal = await service.proposeSharedSpace({ ownerPrincipalId: 'owner', path: 'little-helpers' })
    now += 10 * 60 * 1_000 + 1

    await expect(
      service.confirmSharedSpace({ ownerPrincipalId: 'owner', proposalId: proposal.proposalId, confirmed: true }),
    ).rejects.toMatchObject({ code: 'SHARED_SPACE_PROPOSAL_INVALID', status: 410 })
  })

  it('binds version-2 proposal scope, duration, and permissions to confirmation', async () => {
    await createFixture({ 'little-helpers/readme.md': '# Helpers' })
    const service = new SharedSpaceService({ now: () => 1_000, baseUrl: 'https://nabu.example/base' })
    const proposal = await service.proposeSharedSpace({
      ownerPrincipalId: 'owner',
      path: 'little-helpers',
      durationDays: 14,
      permissions: ['read'],
      contractVersion: 2,
    })

    await expect(service.confirmSharedSpace({
      ownerPrincipalId: 'owner',
      proposalId: proposal.proposalId,
      confirmed: true,
      contractVersion: 2,
      durationDays: 7,
      permissions: ['read'],
    })).rejects.toMatchObject({ code: 'SHARED_SPACE_PROPOSAL_CONSENT_MISMATCH', status: 400 })

    const confirmed = await service.confirmSharedSpace({
      ownerPrincipalId: 'owner',
      proposalId: proposal.proposalId,
      confirmed: true,
      contractVersion: 2,
      durationDays: 14,
      permissions: ['read'],
      path: 'little-helpers',
    })
    expect(confirmed.contractVersion).toBe(2)
    expect(confirmed.permissions).toEqual(['read'])
    expect(confirmed.redemption).toMatchObject({
      contractVersion: 2,
      endpoint: '/api/shared-spaces/invites/redeem',
      method: 'POST',
      bodyField: 'inviteUrl',
      idempotencyHeader: 'Idempotency-Key',
      idempotencyRequired: true,
      expiresAt: confirmed.inviteExpiresAt,
      nextAction: 'redeem_and_save_profile',
    })
    expect(confirmed.inviteUrl).toMatch(/^https:\/\/nabu\.example\/base\/invites\//)
  })

  it('replays the same idempotent redemption and rejects a different key', async () => {
    await createFixture({ 'little-helpers/readme.md': '# Helpers' })
    const service = new SharedSpaceService({ now: () => 1_000, baseUrl: 'https://nabu.example/base' })
    const proposal = await service.proposeSharedSpace({ ownerPrincipalId: 'owner', path: 'little-helpers' })
    const confirmed = await service.confirmSharedSpace({ ownerPrincipalId: 'owner', proposalId: proposal.proposalId, confirmed: true })
    const key = 'client-key-12345678901234567890'

    const first = await service.redeemSharedSpaceInvite({ inviteUrl: confirmed.inviteUrl, idempotencyKey: key })
    const replay = await service.redeemSharedSpaceInvite({ inviteUrl: confirmed.inviteUrl, idempotencyKey: key })
    expect(replay).toEqual(first)
    const inviteSecret = new URL(confirmed.inviteUrl).pathname.split('/').at(-1)!
    const context = (await getSharedSpaceStore()).getInviteContext(hashSecret(inviteSecret))
    expect(context?.invite.idempotencyKeyHash).toBe(hashSecret(key))
    expect(context?.invite.accessTokenHash).toBe(hashSecret(first.accessToken))
    expect(context?.invite.accessTokenHash).not.toContain(first.accessToken)
    expect(first).toMatchObject({
      contractVersion: 2,
      profileId: expect.stringMatching(/^nabu-profile-/),
      nextAction: 'save_credential_profile',
      links: {
        tree: expect.stringContaining('api/vault/tree'),
        rootFolder: expect.stringContaining('api/vault/folders?path={rootPath}'),
        noteByPath: expect.stringContaining('api/vault/notes/by-path?path={path}'),
        search: expect.stringContaining('api/vault/search?path={rootPath}&q={query}'),
      },
    })
    expect(first.links.tree).not.toContain('?path=')
    expect(first.links.tree).not.toContain('{rootPath}')
    expect(Object.values(first.links).join(' ')).not.toContain(first.accessToken)
    expect(Object.values(first.links)).toEqual([
      '/api/vault/tree',
      '/api/vault/folders?path={rootPath}',
      '/api/vault/notes/by-path?path={path}',
      '/api/vault/search?path={rootPath}&q={query}',
    ])
    expect(Object.values(first.links).join(' ')).not.toContain('/base/base/')

    await expect(service.redeemSharedSpaceInvite({ inviteUrl: confirmed.inviteUrl, idempotencyKey: 'another-key-12345678901234567890' }))
      .rejects.toMatchObject({ code: 'SHARED_SPACE_INVITE_INVALID', status: 410 })
  })

  it('replays an already-redeemed invite with the same key after the invite TTL', async () => {
    await createFixture({ 'little-helpers/readme.md': '# Helpers' })
    let now = 1_000
    const service = new SharedSpaceService({ now: () => now, baseUrl: 'https://nabu.example' })
    const proposal = await service.proposeSharedSpace({ ownerPrincipalId: 'owner', path: 'little-helpers' })
    const confirmed = await service.confirmSharedSpace({ ownerPrincipalId: 'owner', proposalId: proposal.proposalId, confirmed: true })
    const key = 'recovery-key-12345678901234567890'
    const first = await service.redeemSharedSpaceInvite({ inviteUrl: confirmed.inviteUrl, idempotencyKey: key })

    now += INVITE_TTL_MS + 1
    const recovered = await service.redeemSharedSpaceInvite({ inviteUrl: confirmed.inviteUrl, idempotencyKey: key })

    expect(recovered.accessToken).toBe(first.accessToken)
    expect(recovered.sharedSpaceId).toBe(first.sharedSpaceId)
    await expect(service.redeemSharedSpaceInvite({
      inviteUrl: confirmed.inviteUrl,
      idempotencyKey: 'different-key-123456789012345678',
    })).rejects.toMatchObject({ code: 'SHARED_SPACE_INVITE_INVALID', status: 410 })
  })

  it('describes redemption for replacement invites on an existing shared space', async () => {
    await createFixture({ 'little-helpers/readme.md': '# Helpers' })
    const service = new SharedSpaceService({ now: () => 1_000, baseUrl: 'https://nabu.example/base' })
    const proposal = await service.proposeSharedSpace({ ownerPrincipalId: 'owner', path: 'little-helpers' })
    const confirmed = await service.confirmSharedSpace({ ownerPrincipalId: 'owner', proposalId: proposal.proposalId, confirmed: true })

    const replacement = await service.createSharedSpaceInvite({ ownerPrincipalId: 'owner', sharedSpaceId: confirmed.sharedSpaceId })

    expect(replacement).toMatchObject({
      sharedSpaceId: confirmed.sharedSpaceId,
      rootPath: 'little-helpers',
      permissions: confirmed.permissions,
      sharedSpaceExpiresAt: confirmed.sharedSpaceExpiresAt,
      contractVersion: 2,
      redemption: {
        endpoint: '/api/shared-spaces/invites/redeem',
        idempotencyHeader: 'Idempotency-Key',
        idempotencyRequired: true,
      },
    })
  })

  it('canonicalizes equivalent version-2 permission order during consent', async () => {
    await createFixture({ 'little-helpers/readme.md': '# Helpers' })
    const service = new SharedSpaceService({ now: () => 1_000, baseUrl: 'https://nabu.example' })
    const proposal = await service.proposeSharedSpace({
      ownerPrincipalId: 'owner',
      path: 'little-helpers',
      durationDays: 14,
      permissions: ['write', 'read'],
      contractVersion: 2,
    })

    const confirmed = await service.confirmSharedSpace({
      ownerPrincipalId: 'owner',
      proposalId: proposal.proposalId,
      confirmed: true,
      contractVersion: 2,
      durationDays: 14,
      permissions: ['read', 'write'],
    })
    expect(confirmed.permissions).toEqual(['read', 'write'])
  })

  it('returns owner-only recovery metadata for an expired version-2 proposal', async () => {
    await createFixture({ 'little-helpers/readme.md': '# Helpers' })
    let now = 1_000
    const service = new SharedSpaceService({ now: () => now })
    const proposal = await service.proposeSharedSpace({
      ownerPrincipalId: 'owner',
      path: 'little-helpers',
      durationDays: 7,
      permissions: ['read', 'write'],
      contractVersion: 2,
    })
    now += PROPOSAL_TTL_MS + 1

    await expect(service.confirmSharedSpace({
      ownerPrincipalId: 'owner',
      proposalId: proposal.proposalId,
      confirmed: true,
      contractVersion: 2,
    })).rejects.toMatchObject({
      code: 'SHARED_SPACE_PROPOSAL_EXPIRED',
      status: 410,
      nextAction: 'create_new_proposal',
    })
    await expect(service.confirmSharedSpace({
      ownerPrincipalId: 'other-owner',
      proposalId: proposal.proposalId,
      confirmed: true,
      contractVersion: 2,
    })).rejects.toMatchObject({ code: 'SHARED_SPACE_PROPOSAL_INVALID', status: 410 })
  })

  it('redeems a one-time invite atomically and stores only hashes', async () => {
    await createFixture({ 'little-helpers/readme.md': '# Helpers' })
    const service = new SharedSpaceService({ now: () => 1_000, baseUrl: 'https://nabu.example' })
    const proposal = await service.proposeSharedSpace({ ownerPrincipalId: 'owner', path: 'little-helpers' })
    const confirmed = await service.confirmSharedSpace({
      ownerPrincipalId: 'owner',
      proposalId: proposal.proposalId,
      confirmed: true,
      permissions: ['read', 'write'],
    })

    const results = await Promise.allSettled(
      Array.from({ length: 8 }, () => service.redeemSharedSpaceInvite({ inviteUrl: confirmed.inviteUrl })),
    )
    const successes = results.filter((result) => result.status === 'fulfilled')
    const failures = results.filter((result) => result.status === 'rejected')

    expect(successes).toHaveLength(1)
    expect(failures).toHaveLength(7)
    const redeemed = successes[0]
    if (redeemed?.status !== 'fulfilled') {
      throw new Error('expected a successful redemption')
    }
    expect('accessTokenHash' in redeemed.value).toBe(false)
    expect(redeemed.value.sharedSpaceId).toBe(confirmed.sharedSpaceId)

    const accessToken = await service.getAccessTokenForTest(hashSecret(redeemed.value.accessToken))
    expect(accessToken?.tokenHash).toBe(hashSecret(redeemed.value.accessToken))
    expect(accessToken?.tokenHash).not.toContain(redeemed.value.accessToken)
  })

  it('rejects expired and revoked invites and access tokens using server time', async () => {
    await createFixture({ 'little-helpers/readme.md': '# Helpers' })
    let now = 1_000
    const service = new SharedSpaceService({ now: () => now, baseUrl: 'https://nabu.example' })
    const proposal = await service.proposeSharedSpace({ ownerPrincipalId: 'owner', path: 'little-helpers' })
    const confirmed = await service.confirmSharedSpace({
      ownerPrincipalId: 'owner',
      proposalId: proposal.proposalId,
      confirmed: true,
    })

    now += INVITE_TTL_MS + 1
    await expect(service.redeemSharedSpaceInvite({ inviteUrl: confirmed.inviteUrl })).rejects.toMatchObject({
      code: 'SHARED_SPACE_INVITE_INVALID',
    })

    now = 1_000
    const secondProposal = await service.proposeSharedSpace({ ownerPrincipalId: 'owner', path: 'little-helpers' })
    const second = await service.confirmSharedSpace({
      ownerPrincipalId: 'owner',
      proposalId: secondProposal.proposalId,
      confirmed: true,
    })
    await service.revokeSharedSpace({ ownerPrincipalId: 'owner', sharedSpaceId: second.sharedSpaceId })
    await expect(service.redeemSharedSpaceInvite({ inviteUrl: second.inviteUrl })).rejects.toMatchObject({
      code: 'SHARED_SPACE_INVITE_INVALID',
    })
  })

  it('extends active leases and keeps redeemed tokens valid through the extension', async () => {
    await createFixture({ 'little-helpers/readme.md': '# Helpers' })
    const service = new SharedSpaceService({ now: () => 1_000, baseUrl: 'https://nabu.example' })
    const proposal = await service.proposeSharedSpace({ ownerPrincipalId: 'owner', path: 'little-helpers' })
    const confirmed = await service.confirmSharedSpace({
      ownerPrincipalId: 'owner',
      proposalId: proposal.proposalId,
      confirmed: true,
      durationDays: 7,
    })
    const redeemed = await service.redeemSharedSpaceInvite({ inviteUrl: confirmed.inviteUrl })
    const extended = await service.extendSharedSpace({
      ownerPrincipalId: 'owner',
      sharedSpaceId: confirmed.sharedSpaceId,
      durationDays: 14,
      confirmed: true,
    })

    const accessToken = await service.getAccessTokenForTest(hashSecret(redeemed.accessToken))
    expect(extended.sharedSpaceExpiresAt).toBe(new Date(1_000 + 14 * 24 * 60 * 60 * 1_000).toISOString())
    expect(accessToken?.expiresAt).toBe(Date.parse(extended.sharedSpaceExpiresAt))
  })

  it('issues a hashed, read-only URL with an effective parent-clamped expiry and rotates it', async () => {
    await createFixture({ 'little-helpers/readme.md': '# Helpers' })
    const service = new SharedSpaceService({ now: () => 1_000, baseUrl: 'https://nabu.example' })
    const proposal = await service.proposeSharedSpace({ ownerPrincipalId: 'owner', path: 'little-helpers' })
    const confirmed = await service.confirmSharedSpace({
      ownerPrincipalId: 'owner',
      proposalId: proposal.proposalId,
      confirmed: true,
      durationDays: 1,
    })

    const first = await service.issueReadLink({
      ownerPrincipalId: 'owner',
      sharedSpaceId: confirmed.sharedSpaceId,
      durationDays: 183,
    })
    const firstUrl = new URL(first.shareUrl)
    const firstSecret = firstUrl.searchParams.get('token')
    expect(first).toMatchObject({
      sharedSpaceId: confirmed.sharedSpaceId,
      rootPath: 'little-helpers',
      permission: 'read',
      durationDays: 183,
      expiresAt: confirmed.sharedSpaceExpiresAt,
    })
    expect(firstUrl.pathname).toBe('/')
    expect(firstUrl.searchParams.get('path')).toBe('little-helpers')
    expect(firstSecret).toEqual(expect.any(String))
    const stored = await service.getReadLinkForTest(confirmed.sharedSpaceId)
    expect(stored?.tokenHash).toBe(hashSecret(firstSecret!))
    expect(stored?.tokenHash).not.toContain(firstSecret!)

    const second = await service.issueReadLink({
      ownerPrincipalId: 'owner',
      sharedSpaceId: confirmed.sharedSpaceId,
      durationDays: 7,
    })
    const secondSecret = new URL(second.shareUrl).searchParams.get('token')!
    const store = await getSharedSpaceStore()
    expect(store.findReadLink(hashSecret(firstSecret!), 1_000)).toBeNull()
    expect(store.findReadLink(hashSecret(secondSecret), 1_000)).toMatchObject({
      sharedSpaceId: confirmed.sharedSpaceId,
      expiresAt: Date.parse(confirmed.sharedSpaceExpiresAt),
    })
  })

  it('revokes a read link without revoking the shared space and is idempotent', async () => {
    await createFixture({ 'little-helpers/readme.md': '# Helpers' })
    const service = new SharedSpaceService({ now: () => 1_000 })
    const proposal = await service.proposeSharedSpace({ ownerPrincipalId: 'owner', path: 'little-helpers' })
    const confirmed = await service.confirmSharedSpace({ ownerPrincipalId: 'owner', proposalId: proposal.proposalId, confirmed: true })
    const link = await service.issueReadLink({ ownerPrincipalId: 'owner', sharedSpaceId: confirmed.sharedSpaceId })

    await expect(service.revokeReadLink({ ownerPrincipalId: 'owner', sharedSpaceId: confirmed.sharedSpaceId })).resolves.toBeUndefined()
    await expect(service.revokeReadLink({ ownerPrincipalId: 'owner', sharedSpaceId: confirmed.sharedSpaceId })).resolves.toBeUndefined()
    const stored = await service.getReadLinkForTest(confirmed.sharedSpaceId)
    expect(stored?.revokedAt).toBe(1_000)
    expect((await service.getSharedSpace({ ownerPrincipalId: 'owner', sharedSpaceId: confirmed.sharedSpaceId })).revokedAt).toBeNull()
    expect((await getSharedSpaceStore()).findReadLink(hashSecret(new URL(link.shareUrl).searchParams.get('token')!), 1_000)).toBeNull()
  })
})
