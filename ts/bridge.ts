/**
 * catbird-mls-web TypeScript bridge — typed async wrappers over default WASM exports.
 *
 * Safe in both main-thread and Dedicated Worker scopes (never assumes `window`
 * or `localStorage`).
 *
 * Usage:
 *   import { openMlsClient, checkOptInStatus } from 'catbird-mls-web/ts/bridge'
 *
 *   const client = await openMlsClient({
 *     accountDid: 'did:plc:...',
 *     deviceId: '...',
 *     homeDsDid: 'did:web:chat.catbird.blue',
 *     homeDsEndpoint: 'https://chat.catbird.blue',
 *     pdsEndpoint: 'https://bsky.social',
 *     dbKeyHex: '...',
 *   })
 *   client.setAuthToken(token)
 *   const convos = client.listConversationsDetailed()
 */

import type { WasmAuthClient, WasmMlsClient } from 'catbird-mls-web'
import type {
  AuthClientConfig,
  ConversationRow,
  CreateGroupParams,
  DetailedConversationView,
  EnrollmentReceipt,
  GatewayResponse,
  GroupMember,
  GroupMetadataRow,
  LabyrinthBackupStatus,
  MessageRow,
  MlsClientConfig,
  OptInStatus,
  PdsExchangeParams,
  PdsExchangeResponse,
  PreparedCleanChatRequest,
  ProfileView,
  PublicApiConfig,
  RequestRow,
  SearchResult,
  SignedInAccount,
  SpacesEligibilityStatus,
} from './types'

export type {
  AuthClientConfig,
  ConversationRow,
  CreateGroupParams,
  DetailedConversationView,
  EnrollmentReceipt,
  GatewayResponse,
  GroupMember,
  GroupMetadataRow,
  LabyrinthBackupStatus,
  MessageRow,
  MlsClientConfig,
  OptInStatus,
  PdsExchangeParams,
  PdsExchangeResponse,
  PreparedCleanChatRequest,
  ProfileView,
  PublicApiConfig,
  RequestRow,
  SearchResult,
  SignedInAccount,
  SpacesEligibilityStatus,
}

export type WasmModule = typeof import('catbird-mls-web')

/** Matches `DEFAULT_PUBLIC_PROXY_DID` in `src/lib.rs`. */
export const DEFAULT_PROXY_DID = 'did:web:chat.catbird.blue#atproto_mls'

// ---------------------------------------------------------------------------
// Lazy WASM loader
// ---------------------------------------------------------------------------

let _wasmReady: Promise<WasmModule> | null = null
let _wasmImporter: () => Promise<WasmModule> = () => import('catbird-mls-web')

/**
 * Lazily load the catbird-mls-web WASM binary and return the typed module exports.
 * Safe to call multiple times — only loads once. If loading or initialization
 * fails, the cached promise is cleared so the next call retries cleanly.
 */
export async function getWasm(): Promise<WasmModule> {
  if (!_wasmReady) {
    const pending = _wasmImporter()
      .then(async (mod) => {
        await mod.default()
        return mod
      })
      .catch((err: unknown) => {
        if (_wasmReady === pending) {
          _wasmReady = null
        }
        throw err
      })
    _wasmReady = pending
  }
  return _wasmReady
}

/**
 * Clear the cached WASM module promise. Intended for tests or explicit recovery.
 */
export function resetWasmModule(): void {
  _wasmReady = null
}

/**
 * Override the dynamic importer used by `getWasm()` (or pass `undefined` to
 * restore the default `import('catbird-mls-web')`). Resets cached load state.
 */
export function setWasmImporter(
  importer?: () => Promise<WasmModule>,
): void {
  _wasmImporter = importer ?? (() => import('catbird-mls-web'))
  _wasmReady = null
}

/**
 * Back-compatible alias for `setWasmImporter` accepting `null` to reset the
 * lazy WASM module loader in isolated unit tests.
 */
export function setWasmLoaderForTests(
  loader?: (() => Promise<unknown>) | null,
): void {
  setWasmImporter(
    loader ? () => loader() as Promise<WasmModule> : undefined,
  )
}
// ---------------------------------------------------------------------------
// Module diagnostics & public API helpers
// ---------------------------------------------------------------------------

/**
 * Smoke test — returns `"catbird-mls-web ready"` if WASM loaded successfully.
 */
export async function ping(): Promise<string> {
  const wasm = await getWasm()
  return wasm.catbird_mls_ping()
}

/**
 * Active Catbird Chat local storage data generation stamp.
 */
export async function getChatDataGeneration(): Promise<string> {
  const wasm = await getWasm()
  return wasm.catbird_mls_chat_data_generation()
}

/**
 * Active Catbird Chat MLS cipher suite name.
 */
export async function getCiphersuiteName(): Promise<string> {
  const wasm = await getWasm()
  return wasm.catbird_mls_ciphersuite_name()
}

/**
 * Configure the delivery service base URL and optional `atproto-proxy` DID for
 * standalone public API helpers such as `checkOptInStatus`.
 */
export async function configurePublicApi(
  config: PublicApiConfig,
): Promise<void> {
  const wasm = await getWasm()
  wasm.catbird_mls_configure_public_api(
    config.baseUrl,
    config.proxyDid ?? null,
  )
}

/**
 * Set bearer auth credentials for standalone public API helpers. Optionally
 * configures `baseUrl` and `proxyDid` in the same call.
 */
export async function setAuth(
  did: string,
  token: string,
  config?: PublicApiConfig,
): Promise<void> {
  const wasm = await getWasm()
  if (config) {
    wasm.catbird_mls_configure_public_api(
      config.baseUrl,
      config.proxyDid ?? null,
    )
  }
  wasm.catbird_mls_set_auth(did, token)
}

/**
 * Clear standalone public API auth credentials (both bearer and Petrel OAuth).
 */
export async function clearAuth(): Promise<void> {
  const wasm = await getWasm()
  wasm.catbird_mls_clear_auth()
}

export async function getProfiles(dids: string[]): Promise<ProfileView[]> {
  const wasm = await getWasm()
  return (await wasm.catbird_mls_get_profiles(dids)) as ProfileView[]
}

export async function searchUsers(query: string): Promise<SearchResult[]> {
  const wasm = await getWasm()
  return (await wasm.catbird_mls_search_users(query)) as SearchResult[]
}

export async function checkOptInStatus(
  dids: string[],
): Promise<OptInStatus[]> {
  const wasm = await getWasm()
  return (await wasm.catbird_mls_check_opt_in_status(dids)) as OptInStatus[]
}

export async function parseInviteLinkUrl(
  rawUrlOrFragment: string,
): Promise<unknown> {
  const wasm = await getWasm()
  return wasm.parseInviteLinkUrl(rawUrlOrFragment)
}

export async function parseQrRendezvousPayload(
  qrJson: string,
): Promise<unknown> {
  const wasm = await getWasm()
  return wasm.parseQrRendezvousPayload(qrJson)
}

// ---------------------------------------------------------------------------
// WasmAuthClient typed wrapper
// ---------------------------------------------------------------------------

/**
 * Compute the full scoped OAuth permission string for the given delivery service DID.
 */
export async function getOAuthScope(
  deliveryServiceDid: string,
): Promise<string> {
  const wasm = await getWasm()
  return wasm.WasmAuthClient.oauthScope(deliveryServiceDid)
}

/**
 * Typed wrapper around `WasmAuthClient` (Petrel direct DPoP-bound OAuth).
 */
export class AuthClientBridge {
  readonly raw: WasmAuthClient

  constructor(raw: WasmAuthClient) {
    this.raw = raw
  }

  startLogin(identifier: string): Promise<string> {
    return this.raw.startLogin(identifier)
  }

  async completeLogin(callbackUrl: string): Promise<SignedInAccount> {
    return (await this.raw.completeLogin(callbackUrl)) as SignedInAccount
  }

  async restoreSession(): Promise<SignedInAccount | null> {
    const result = (await this.raw.restoreSession()) as SignedInAccount | null
    return result ?? null
  }

  logout(did: string): Promise<void> {
    return this.raw.logout(did)
  }

  serviceToken(
    did: string,
    audience: string,
    method: string,
  ): Promise<string> {
    return this.raw.serviceToken(did, audience, method)
  }

  async pdsExchange(params: PdsExchangeParams): Promise<PdsExchangeResponse> {
    return (await this.raw.pdsExchange(
      params.did,
      params.method,
      params.path,
      params.headers ?? null,
      params.body ?? null,
      params.contentType ?? null,
    )) as PdsExchangeResponse
  }

  async checkOptInStatus(
    did: string,
    homeDsDid: string,
    homeDsEndpoint: string,
    dids: string[],
  ): Promise<OptInStatus[]> {
    return (await this.raw.checkOptInStatus(
      did,
      homeDsDid,
      homeDsEndpoint,
      dids,
    )) as OptInStatus[]
  }

  free(): void {
    this.raw.free()
  }
}

/**
 * Create a new `AuthClientBridge` backed by `WasmAuthClient`.
 */
export async function createAuthClient(
  config: AuthClientConfig,
): Promise<AuthClientBridge> {
  const wasm = await getWasm()
  const raw = new wasm.WasmAuthClient(
    config.clientId ?? null,
    config.redirectUri ?? null,
    config.cabUrl ?? null,
    config.deliveryServiceDid ?? null,
    config.secretDispatch,
    config.dpopKeyDispatch,
  )
  return new AuthClientBridge(raw)
}

// ---------------------------------------------------------------------------
// WasmMlsClient typed wrapper
// ---------------------------------------------------------------------------

function toOptionalBigInt(value?: number | bigint | null): bigint | null {
  if (value === null || value === undefined) {
    return null
  }
  return typeof value === 'bigint' ? value : BigInt(value)
}

function unwrapAuthClient(
  auth: WasmAuthClient | AuthClientBridge,
): WasmAuthClient {
  return auth instanceof AuthClientBridge ? auth.raw : auth
}

/**
 * Typed wrapper around `WasmMlsClient` (the default OPFS-backed MLS client).
 */
export class MlsClientBridge {
  readonly raw: WasmMlsClient

  constructor(raw: WasmMlsClient) {
    this.raw = raw
  }

  accountDid(): string {
    return this.raw.accountDid()
  }

  accountDidHash(): string {
    return this.raw.accountDidHash()
  }

  deviceId(): string {
    return this.raw.deviceId()
  }

  homeDsDid(): string {
    return this.raw.homeDsDid()
  }

  homeDsEndpoint(): string {
    return this.raw.homeDsEndpoint()
  }

  pdsEndpoint(): string {
    return this.raw.pdsEndpoint()
  }

  localStateWasReset(): boolean {
    return this.raw.localStateWasReset()
  }

  // Auth attachment

  setAuthToken(token?: string | null): void {
    this.raw.setAuthToken(token ?? null)
  }

  setPetrelAuth(auth?: WasmAuthClient | AuthClientBridge | null): void {
    this.raw.setPetrelAuth(auth ? unwrapAuthClient(auth) : null)
  }

  bindPetrelAuth(auth: WasmAuthClient | AuthClientBridge): void {
    this.raw.bindPetrelAuth(unwrapAuthClient(auth))
  }

  clearPetrelAuth(): void {
    this.raw.clearPetrelAuth()
  }

  // Enrollment & devices

  evaluateSpacesEligibility(
    pdsSupportsSpaces: boolean,
    grantedScopes: string[],
  ): SpacesEligibilityStatus {
    return this.raw.evaluateSpacesEligibility(
      pdsSupportsSpaces,
      grantedScopes,
    ) as SpacesEligibilityStatus
  }

  async enrollDevice(
    pdsSupportsSpaces: boolean,
    grantedScopes: string[],
  ): Promise<EnrollmentReceipt> {
    return (await this.raw.enrollDevice(
      pdsSupportsSpaces,
      grantedScopes,
    )) as EnrollmentReceipt
  }

  isDevicePendingApproval(): boolean {
    return this.raw.isDevicePendingApproval()
  }

  isDeviceRecordPending(): boolean {
    return this.raw.isDeviceRecordPending()
  }

  approveDevice(targetDeviceId: string): Promise<void> {
    return this.raw.approveDevice(targetDeviceId)
  }

  listDevices(): Promise<unknown> {
    return this.raw.listDevices()
  }

  revokeDevice(targetDeviceId: string): Promise<unknown> {
    return this.raw.revokeDevice(targetDeviceId)
  }

  retireCurrentDevice(): Promise<void> {
    return this.raw.retireCurrentDevice()
  }

  deleteAccountData(): Promise<void> {
    return this.raw.deleteAccountData()
  }

  replenishKeyPackages(count: number): Promise<number> {
    return this.raw.replenishKeyPackages(count)
  }

  // Conversations, messages, members & metadata

  listConversations(
    beforeUpdatedMs?: number | bigint | null,
    limit: number = 100,
  ): ConversationRow[] {
    return this.raw.listConversations(
      toOptionalBigInt(beforeUpdatedMs),
      limit,
    ) as ConversationRow[]
  }

  listConversationsDetailed(
    beforeUpdatedMs?: number | bigint | null,
    limit: number = 100,
  ): DetailedConversationView[] {
    return this.raw.listConversationsDetailed(
      toOptionalBigInt(beforeUpdatedMs),
      limit,
    ) as DetailedConversationView[]
  }

  listMessages(
    conversationId: string,
    beforeSeq?: number | bigint | null,
    limit: number = 50,
  ): MessageRow[] {
    return this.raw.listMessages(
      conversationId,
      toOptionalBigInt(beforeSeq),
      limit,
    ) as MessageRow[]
  }

  listRequests(consentFilter?: string | null): RequestRow[] {
    return this.raw.listRequests(consentFilter ?? null) as RequestRow[]
  }

  listMembers(conversationId: string): GroupMember[] {
    return this.raw.listMembers(conversationId) as GroupMember[]
  }

  getGroupMetadata(conversationId: string): GroupMetadataRow | null {
    const result = this.raw.getGroupMetadata(
      conversationId,
    ) as GroupMetadataRow | null
    return result ?? null
  }

  async createGroup(params: CreateGroupParams): Promise<ConversationRow> {
    return (await this.raw.createGroup(
      params.conversationId,
      params.sequencerDid,
      params.memberDids ?? [],
      params.title ?? null,
      params.description ?? null,
    )) as ConversationRow
  }

  async addGroupMembers(
    conversationId: string,
    memberDids: string[],
  ): Promise<ConversationRow> {
    return (await this.raw.addGroupMembers(
      conversationId,
      memberDids,
    )) as ConversationRow
  }

  async sendMessage(
    conversationId: string,
    messageId: string,
    text: string,
  ): Promise<MessageRow> {
    return (await this.raw.sendMessage(
      conversationId,
      messageId,
      text,
    )) as MessageRow
  }

  leaveConversation(conversationId: string): Promise<unknown> {
    return this.raw.leaveConversation(conversationId)
  }

  removeGroupMember(
    conversationId: string,
    targetDid: string,
  ): Promise<void> {
    return this.raw.removeGroupMember(false, conversationId, targetDid)
  }

  async updateGroupMetadata(
    conversationId: string,
    title: string,
    description: string,
  ): Promise<GroupMetadataRow> {
    return (await this.raw.updateGroupMetadata(
      conversationId,
      title,
      description,
    )) as GroupMetadataRow
  }

  acceptDirectRequest(requestId: string): Promise<void> {
    return this.raw.acceptDirectRequest(requestId)
  }

  declineDirectRequest(requestId: string): Promise<void> {
    return this.raw.declineDirectRequest(requestId)
  }

  // Sync, live events & read state

  sync(): Promise<number> {
    return this.raw.sync()
  }

  syncForPoll(): Promise<number> {
    return this.raw.syncForPoll()
  }

  syncJoinedConversations(): Promise<number> {
    return this.raw.syncJoinedConversations()
  }

  syncConversation(conversationId: string): Promise<number> {
    return this.raw.syncConversation(conversationId)
  }

  warmSendServiceAuth(): Promise<boolean> {
    return this.raw.warmSendServiceAuth()
  }

  ingestLiveEvent(eventJson: string): Promise<unknown> {
    return this.raw.ingestLiveEvent(eventJson)
  }

  prepareSubscriptionTicket(): Promise<unknown> {
    return this.raw.prepareSubscriptionTicket()
  }

  acknowledgeEntriesUpTo(
    conversationId: string,
    upToSeq: number | bigint,
  ): Promise<void> {
    const seq = typeof upToSeq === 'bigint' ? upToSeq : BigInt(upToSeq)
    return this.raw.acknowledgeEntriesUpTo(conversationId, seq)
  }

  getReadState(conversationId: string): Promise<unknown> {
    return this.raw.getReadState(conversationId)
  }

  advanceReadState(
    conversationId: string,
    candidateSeq: number | bigint,
  ): Promise<unknown> {
    const seq =
      typeof candidateSeq === 'bigint' ? candidateSeq : BigInt(candidateSeq)
    return this.raw.advanceReadState(conversationId, seq)
  }

  listReadStates(): Promise<unknown> {
    return this.raw.listReadStates()
  }

  // Archive / Labyrinth

  labyrinthStatus(): LabyrinthBackupStatus | null {
    const result = this.raw.labyrinthStatus() as LabyrinthBackupStatus | null
    return result ?? null
  }

  flushLabyrinthQueue(): Promise<number> {
    return this.raw.flushLabyrinthQueue()
  }

  enableLabyrinthLive(): Promise<unknown> {
    return this.raw.enableLabyrinthLive()
  }

  createRecoveryCodeLive(): Promise<string> {
    return this.raw.createRecoveryCodeLive()
  }

  restoreWithRecoveryCodeLive(code: string): Promise<unknown> {
    return this.raw.restoreWithRecoveryCodeLive(code)
  }

  setHistoryBackupEnabled(
    conversationId: string,
    enabled: boolean,
  ): Promise<MessageRow> {
    return this.raw.setHistoryBackupEnabled(
      conversationId,
      enabled,
    ) as Promise<MessageRow>
  }

  // Attachments

  uploadConversationAttachment(
    conversationId: string,
    plaintext: Uint8Array,
    mimeType: string,
  ): Promise<unknown> {
    return this.raw.uploadConversationAttachment(
      conversationId,
      plaintext,
      mimeType,
    )
  }

  downloadConversationAttachment(
    locator: string,
    symmetricKey: Uint8Array,
    iv: Uint8Array,
    expectedSha256?: Uint8Array | null,
  ): Promise<Uint8Array> {
    return this.raw.downloadConversationAttachment(
      locator,
      symmetricKey,
      iv,
      expectedSha256 ?? null,
    )
  }

  // Invite links

  createInviteLink(input: unknown): Promise<unknown> {
    return this.raw.createInviteLink(input)
  }

  listInviteLinks(
    conversationId: string,
    includeRevoked: boolean = false,
  ): Promise<unknown> {
    return this.raw.listInviteLinks(conversationId, includeRevoked)
  }

  revokeInviteLink(
    conversationId: string,
    inviteLinkId: string,
  ): Promise<void> {
    return this.raw.revokeInviteLink(conversationId, inviteLinkId)
  }

  previewInviteLink(rawUrlOrFragment: string): Promise<unknown> {
    return this.raw.previewInviteLink(rawUrlOrFragment)
  }

  redeemInviteLink(rawUrlOrFragment: string): Promise<unknown> {
    return this.raw.redeemInviteLink(rawUrlOrFragment)
  }

  // Lifecycle

  close(): void {
    this.raw.close()
  }

  free(): void {
    this.raw.free()
  }
}

/**
 * Open a per-account encrypted OPFS `WasmMlsClient` via `WasmMlsClient.openAsync`
 * and return a typed `MlsClientBridge`. Must be called inside a Dedicated Worker.
 */
export async function openMlsClient(
  config: MlsClientConfig,
): Promise<MlsClientBridge> {
  const wasm = await getWasm()
  const raw = await wasm.WasmMlsClient.openAsync(
    config.accountDid,
    config.deviceId,
    config.homeDsDid,
    config.homeDsEndpoint,
    config.pdsEndpoint,
    config.dbKeyHex,
  )
  return new MlsClientBridge(raw)
}

/**
 * Delete the closed per-account OPFS database (`catbird-mls/<did_hash>.db`).
 */
export async function resetLocalDatabase(accountDid: string): Promise<void> {
  const wasm = await getWasm()
  return wasm.WasmMlsClient.resetLocalDatabase(accountDid)
}

/**
 * Pause the OPFS SAH pool and release the origin-wide Web Lock after closing
 * all databases in this Worker (for clean multi-tab hand-off before termination).
 */
export async function releaseOpfsLock(): Promise<void> {
  const wasm = await getWasm()
  wasm.WasmMlsClient.releaseOpfsLock()
}

/**
 * Best-effort deletion of legacy pre-SQLite `*-credentials` IndexedDB stores.
 */
export async function purgeLegacyCredentialDatabases(
  prefix?: string | null,
): Promise<void> {
  const wasm = await getWasm()
  return wasm.WasmMlsClient.purgeLegacyCredentialDatabases(prefix ?? null)
}

// ---------------------------------------------------------------------------
// Avatar MIME validation & Blob URL helper
// ---------------------------------------------------------------------------

const ALLOWED_RASTER_IMAGE_MIMES = new Set([
  'image/png',
  'image/jpeg',
  'image/webp',
  'image/gif',
  'image/avif',
  'image/heic',
])

function validateRasterImageMime(contentType: string): string {
  if (/[\u0000-\u001f\u007f]/.test(contentType)) {
    throw new Error('Disallowed image MIME type: contains control characters')
  }
  const trimmed = contentType.replace(/^ +| +$/g, '')
  if (!trimmed || trimmed.includes(';')) {
    throw new Error(`Disallowed image MIME type: ${contentType}`)
  }
  const canonical = trimmed.toLowerCase()
  if (!ALLOWED_RASTER_IMAGE_MIMES.has(canonical)) {
    throw new Error(`Disallowed image MIME type: ${trimmed}`)
  }
  return canonical
}

/**
 * Convert base64-encoded avatar bytes into a Blob URL suitable for `<img src>`.
 * Caller is responsible for `URL.revokeObjectURL` when the avatar is no longer
 * displayed (e.g. on conversation header unmount).
 */
export function avatarBytesToObjectUrl(
  avatarBytesBase64: string,
  contentType: string | null | undefined,
): string {
  const safeType =
    contentType === null || contentType === undefined
      ? 'application/octet-stream'
      : validateRasterImageMime(contentType)
  const binary = atob(avatarBytesBase64)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i)
  }
  const blob = new Blob([bytes], { type: safeType })
  return URL.createObjectURL(blob)
}
// ---------------------------------------------------------------------------
// Clean-chat request helpers
// ---------------------------------------------------------------------------

/**
 * Throw unless `key` satisfies the clean-chat signer custody contract: a
 * private, non-extractable, sign-only Ed25519 `CryptoKey`.
 */
export function assertSignerKeyCustody(key: CryptoKey): void {
  if (key.type !== 'private') {
    throw new Error('clean-chat signer key must be a private CryptoKey')
  }
  if (key.extractable) {
    throw new Error(
      'clean-chat signer key must be non-extractable (extractable or raw-imported keys are rejected)',
    )
  }
  if (key.algorithm.name !== 'Ed25519') {
    throw new Error('clean-chat signer key must use the Ed25519 algorithm')
  }
  const usages = Array.from(key.usages)
  if (usages.length !== 1 || usages[0] !== 'sign') {
    throw new Error(
      'clean-chat signer key must be sign-only (usages exactly ["sign"])',
    )
  }
}

/**
 * Maximum response body size accepted by browser bridge clean-chat requests (2 MiB),
 * matching `security_policy::MAX_PUBLIC_API_RESPONSE_BYTES` in Rust.
 */
export const MAX_PUBLIC_API_RESPONSE_BYTES = 2 * 1024 * 1024

function validateCleanChatTransportUrl(baseUrl: string, path: string): string {
  // Keep the request origin-relative and confined to `/xrpc/`. Browsers strip
  // tabs and line breaks and can interpret backslashes as authority separators.
  if (
    typeof path !== 'string' ||
    !path.startsWith('/xrpc/') ||
    path.startsWith('//') ||
    /[\\\x00-\x1f\x7f]/.test(path)
  ) {
    throw new Error(
      'Prepared clean-chat request must use an origin-relative path starting with /xrpc/',
    )
  }

  if (typeof baseUrl !== 'string' || baseUrl.trim().length === 0) {
    throw new Error('Clean-chat baseUrl must be a valid https: URL')
  }
  if (/[\x00-\x1f\x7f\\]/.test(baseUrl)) {
    throw new Error('Clean-chat baseUrl contains invalid characters')
  }
  const trimmedBase = baseUrl.trim()
  let parsedBase: URL
  try {
    parsedBase = new URL(trimmedBase)
  } catch {
    throw new Error('Clean-chat baseUrl must be a valid https: URL')
  }
  if (parsedBase.protocol !== 'https:') {
    throw new Error('Clean-chat baseUrl must use the https: scheme')
  }
  if (parsedBase.username !== '' || parsedBase.password !== '') {
    throw new Error('Clean-chat baseUrl must not contain embedded credentials')
  }
  if (
    parsedBase.search !== '' ||
    parsedBase.hash !== '' ||
    trimmedBase.includes('?') ||
    trimmedBase.includes('#')
  ) {
    throw new Error(
      'Clean-chat baseUrl must not contain query strings or fragments',
    )
  }
  const withoutScheme = trimmedBase.slice('https://'.length)
  const authorityEnd = withoutScheme.indexOf('/')
  const rawAuthority =
    authorityEnd === -1 ? withoutScheme : withoutScheme.slice(0, authorityEnd)
  if (rawAuthority.includes('@')) {
    throw new Error('Clean-chat baseUrl must not contain embedded credentials')
  }

  const normalizedBasePath = parsedBase.pathname.replace(/\/+$/, '')
  const url = `${parsedBase.origin}${normalizedBasePath}${path}`
  const resolved = new URL(url)
  if (
    resolved.origin !== parsedBase.origin ||
    !resolved.pathname.startsWith(`${normalizedBasePath}/xrpc/`)
  ) {
    throw new Error(
      'Prepared clean-chat request must use an origin-relative path starting with /xrpc/',
    )
  }
  return url
}

async function readBoundedResponseText(
  resp: Response,
  maxBytes: number,
): Promise<string> {
  const contentLengthHeader = resp.headers.get('content-length')
  if (contentLengthHeader !== null) {
    const trimmed = contentLengthHeader.trim()
    if (/^\d+$/.test(trimmed)) {
      const declaredLength = Number(trimmed)
      if (declaredLength > maxBytes) {
        await resp.body?.cancel().catch(() => {})
        throw new Error(
          `Clean-chat response exceeded ${maxBytes}-byte ceiling (Content-Length: ${declaredLength})`,
        )
      }
    }
  }

  if (!resp.body) {
    const text = await resp.text()
    if (new TextEncoder().encode(text).byteLength > maxBytes) {
      throw new Error(`Clean-chat response exceeded ${maxBytes}-byte ceiling`)
    }
    return text
  }

  const reader = resp.body.getReader()
  const decoder = new TextDecoder()
  let totalBytes = 0
  let result = ''
  try {
    while (true) {
      const { done, value } = await reader.read()
      if (done) break
      if (value) {
        totalBytes += value.byteLength
        if (totalBytes > maxBytes) {
          await reader.cancel().catch(() => {})
          throw new Error(
            `Clean-chat response exceeded ${maxBytes}-byte streaming ceiling`,
          )
        }
        result += decoder.decode(value, { stream: true })
      }
    }
    result += decoder.decode()
    return result
  } finally {
    reader.releaseLock()
  }
}

/**
 * Submit an exact prepared clean-chat request over the opaque session transport.
 */
export async function submitPreparedCleanChatRequest(
  prepared: PreparedCleanChatRequest,
  token: string,
  proxyDid: string = DEFAULT_PROXY_DID,
  baseUrl: string = 'https://api.catbird.blue',
): Promise<GatewayResponse> {
  const url = validateCleanChatTransportUrl(baseUrl, prepared.path)
  const headers: Record<string, string> = {
    Authorization: `Bearer ${token}`,
    'atproto-proxy': proxyDid,
  }
  if (prepared.body) {
    headers['Content-Type'] = 'application/json'
  }
  const resp = await fetch(url, {
    method: prepared.method,
    headers,
    body: prepared.body,
    redirect: 'error',
    credentials: 'omit',
  })
  if (resp.redirected || (resp.status >= 300 && resp.status < 400)) {
    await resp.body?.cancel().catch(() => {})
    throw new Error('Clean-chat request was redirected; redirects are refused')
  }
  const body = await readBoundedResponseText(resp, MAX_PUBLIC_API_RESPONSE_BYTES)
  const contentType = resp.headers.get('content-type')
  return {
    status: resp.status,
    contentType,
    body,
  }
}
