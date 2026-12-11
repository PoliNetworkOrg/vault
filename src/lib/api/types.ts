// Shapes of the Bitwarden client API responses this client reads, after `camelizeKeys`. Encrypted values are
// EncStrings; everything not listed is ignored.

export interface PreloginResponse {
  kdf: number
  kdfIterations: number
  kdfMemory?: number | null
  kdfParallelism?: number | null
}

export interface TokenResponse {
  access_token: string
  expires_in: number
  refresh_token?: string
  /** The user key, encrypted with the master key. Absent for an account created by single sign-on without a password. */
  key?: string | null
  privateKey?: string | null
  kdf: number
  kdfIterations: number
  kdfMemory?: number | null
  kdfParallelism?: number | null
  masterPasswordPolicy?: MasterPasswordPolicy | null
  userDecryptionOptions?: { hasMasterPassword?: boolean } | null
}

/** The rules an organization sets for master passwords (`SSO_MASTER_PASSWORD_POLICY` on Vaultwarden). */
export interface MasterPasswordPolicy {
  minComplexity?: number | null
  minLength?: number | null
  requireLower?: boolean | null
  requireUpper?: boolean | null
  requireNumbers?: boolean | null
  requireSpecial?: boolean | null
}

export interface ServerConfigResponse {
  environment?: { vault?: string | null; identity?: string | null } | null
}

export interface TokenErrorResponse {
  error?: string
  error_description?: string
  twoFactorProviders?: (number | string)[] | null
  errorModel?: { message?: string } | null
}

export interface SyncResponse {
  profile: Profile
  folders: Folder[]
  collections: Collection[]
  ciphers: Cipher[]
  /** Policies of the organizations the account is a confirmed member of. Older servers may leave it out. */
  policies?: Policy[] | null
}

export interface Profile {
  id: string
  name: string | null
  email: string
  key: string
  privateKey: string | null
  organizations: Organization[]
}

export interface Organization {
  id: string
  name: string
  key: string
  enabled?: boolean
  /** The member's role (`OrganizationUserType`); Vaultwarden reports its managers as custom (4). */
  type?: number
  status?: number
}

/** Bitwarden's `OrganizationUserType`. */
export const OrganizationRole = { Owner: 0, Admin: 1, User: 2, Manager: 3, Custom: 4 } as const

export interface Policy {
  id: string
  organizationId: string
  type: number
  enabled: boolean
  data?: unknown
}

/** Bitwarden's `PolicyType`, as far as this client reads it. */
export const PolicyType = { PersonalOwnership: 5 } as const

export interface Folder {
  id: string
  name: string
}

export interface Collection {
  id: string
  organizationId: string
  name: string
  /** This member may read the collection's items but not add, change or remove them. */
  readOnly?: boolean
  /** Passwords and hidden fields of the collection's items are withheld from this member. */
  hidePasswords?: boolean
  /** This member may manage the collection (its items' collections, among others). */
  manage?: boolean
}

export const CipherType = { Login: 1, SecureNote: 2, Card: 3, Identity: 4, SshKey: 5 } as const
export type CipherType = (typeof CipherType)[keyof typeof CipherType]

/** Whether the server's `type` is one this client models: newer servers have more (bank accounts, passports…). */
export function isCipherType(type: unknown): type is CipherType {
  return (Object.values(CipherType) as unknown[]).includes(type)
}

export const FieldType = { Text: 0, Hidden: 1, Boolean: 2, Linked: 3 } as const

/**
 * Objects from the server may carry fields this client doesn't model: newer servers add them (passkeys, URI match
 * settings, linked fields, archive dates…). Edits start from the object as received, so those fields round-trip
 * instead of being dropped (`src/lib/vault/payload.ts`).
 */
type Open<T> = T & { [field: string]: unknown }

export type CipherLoginUri = Open<{ uri: string | null; match?: number | null; uriChecksum?: string | null }>

export type CipherField = Open<{ name: string | null; value: string | null; type: number; linkedId?: number | null }>

export type CipherPasswordHistory = Open<{ password: string; lastUsedDate: string }>

/**
 * An attachment as listed on its item. `fileName` is encrypted with the item's key; `key` is the attachment's own
 * 64-byte key, encrypted with the item's key, and encrypts the contents. `url` carries a short-lived download token.
 */
export type CipherAttachment = Open<{
  id: string
  /** Null only in a damaged record. */
  fileName: string | null
  size?: string | number | null
  /** Null for attachments from before attachment keys. */
  key?: string | null
  url?: string | null
}>

export type CipherLogin = Open<{
  username: string | null
  password: string | null
  totp: string | null
  uris?: CipherLoginUri[] | null
  passwordRevisionDate?: string | null
}>

export type CipherCard = Open<{
  cardholderName: string | null
  brand: string | null
  number: string | null
  expMonth: string | null
  expYear: string | null
  code: string | null
}>

export type CipherIdentity = Open<Partial<Record<IdentityField, string | null>>>

export type CipherSshKey = Open<{ privateKey: string | null; publicKey: string | null; keyFingerprint: string | null }>

export type Cipher = Open<{
  id: string
  type: CipherType
  organizationId: string | null
  folderId: string | null
  collectionIds?: string[] | null
  name: string
  notes: string | null
  favorite: boolean
  reprompt: number
  key?: string | null
  edit?: boolean
  viewPassword?: boolean
  permissions?: { delete?: boolean; restore?: boolean } | null
  revisionDate: string
  deletedDate: string | null
  login?: CipherLogin | null
  secureNote?: Open<{ type?: number | null }> | null
  card?: CipherCard | null
  identity?: CipherIdentity | null
  sshKey?: CipherSshKey | null
  fields?: CipherField[] | null
  passwordHistory?: CipherPasswordHistory[] | null
  attachments?: CipherAttachment[] | null
}>

export const identityFields = [
  "title",
  "firstName",
  "middleName",
  "lastName",
  "username",
  "company",
  "email",
  "phone",
  "address1",
  "address2",
  "address3",
  "city",
  "state",
  "postalCode",
  "country",
  "ssn",
  "passportNumber",
  "licenseNumber",
] as const

export type IdentityField = (typeof identityFields)[number]
