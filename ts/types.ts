/**
 * catbird-mls-web shared TypeScript types.
 *
 * These mirror the active default `WasmMlsClient`, `WasmAuthClient`, and public
 * helper payloads exported by `catbird-mls-web` (without `legacy-orchestrator`).
 */

export interface MlsClientConfig {
  accountDid: string
  deviceId: string
  homeDsDid: string
  homeDsEndpoint: string
  pdsEndpoint: string
  /** Hex-encoded 256-bit SQLite encryption key (required in Worker mode). */
  dbKeyHex: string
}

export interface PublicApiConfig {
  /** Delivery service base URL (e.g. "https://chat.catbird.blue"). */
  baseUrl: string
  /** Optional ATProto proxy DID (defaults to "did:web:chat.catbird.blue#atproto_mls"). */
  proxyDid?: string
}

export interface AuthClientConfig {
  clientId?: string | null
  redirectUri?: string | null
  cabUrl?: string | null
  deliveryServiceDid?: string | null
  secretDispatch: (...args: unknown[]) => unknown
  dpopKeyDispatch: (...args: unknown[]) => unknown
}

export interface SignedInAccount {
  did: string
  handle: string
  pds: string
  grantedScopes: string[]
}

export interface PdsExchangeParams {
  did: string
  method: string
  path: string
  headers?: Array<[string, string]>
  body?: Uint8Array | null
  contentType?: string | null
}

export interface PdsExchangeResponse {
  status: number
  contentType?: string | null
  headers: Array<[string, string]>
  body: Uint8Array | number[]
}

export interface ConversationRow {
  conversation_id: string
  group_id: number[]
  generation: number
  epoch: number
  last_seq: number
  sequencer_did: string
  space_uri?: string | null
  title?: string | null
  unread_count: number
  updated_at_ms: number
}

export interface DetailedConversationView {
  conversationId: string
  groupIdHex: string
  title?: string | null
  unreadCount: number
  updatedAtMs: number
  members: string[]
  hasMetadata: boolean
  metaTitle?: string | null
  metaDescription?: string | null
  lastMessagePlaintextJson?: string | null
  lastMessageCreatedAtMs?: number | null
}

export interface MessageRow {
  message_id: string
  conversation_id: string
  group_id: number[]
  epoch: number
  seq: number
  sender_did: string
  sender_device_id: string
  plaintext_json: string
  created_at_ms: number
  is_own: boolean
}

export interface RequestRow {
  request_id: string
  conversation_id: string
  sender_did: string
  recipient_did: string
  consent: string
  first_message_id?: string | null
  first_message_archived: boolean
  payload_json: string
  expires_at_ms: number
  updated_at_ms: number
}

export interface GroupMetadataRow {
  conversation_id: string
  metadata_version: number
  epoch: number
  title?: string | null
  description?: string | null
  avatar_setter_did?: string | null
  avatar_blob_cid?: string | null
  avatar_sym_key?: number[] | null
  avatar_sha256?: number[] | null
  avatar_mime_type?: string | null
  metadata_json: string
  updated_at_ms: number
}

export interface GroupMember {
  did: string
  handle: string
  displayName?: string | null
  role: string
}

export interface CreateGroupParams {
  conversationId: string
  sequencerDid: string
  memberDids?: string[]
  title?: string | null
  description?: string | null
}

export interface SpacesEligibilityStatus {
  eligible: boolean
  reason: string
  bluesky_dms_available: boolean
  user_message: string
}

export interface EnrollmentReceipt {
  account_did: string
  account_did_hash: string
  device_id: string
  signature_public_key: number[]
  direct_request_kp_bytes: number[]
  recovery_kp_bytes: number[]
  mailbox_space_uri: string
  labyrinth_backup_enabled: boolean
}

export interface LabyrinthRotationExclusion {
  device_key_hex?: string | null
  reason: string
  recovery_method?: string | null
}

export interface LabyrinthBackupStatus {
  backup_enabled: boolean
  archive_established: boolean
  mailbox_space_uri: string
  has_recovery_code: boolean
  has_passkey_prf: boolean
  recovery_needs_attention: boolean
  recovery_generation: number
  epoch_seq: number
  active_device_ids: string[]
  recovery_method_stale: boolean
  rotation_exclusions: LabyrinthRotationExclusion[]
  pending_directory_epoch?: number | null
  directory_publication_stalled: boolean
  directory_publication_retry_count: number
  directory_publication_error?: string | null
}

export interface LabyrinthArchiveRestoreSummary {
  conversationsDiscovered: number
  conversationsRestored: number
  messagesRestored: number
  errors: string[]
}

export interface ProfileView {
  did: string
  handle: string
  displayName?: string | null
  avatar?: string | null
}

export interface SearchResult {
  did: string
  handle: string
  displayName?: string | null
  avatar?: string | null
}

export interface OptInStatus {
  did: string
  optedIn: boolean
}

export interface PreparedCleanChatRequest {
  operation: string
  method: 'GET' | 'POST'
  path: string
  body?: string
}

export interface GatewayResponse {
  status: number
  contentType?: string | null
  body: string
}
