// Adds a shared organization to the local test server, after `pnpm seed`: "PoliNetwork" owned by the test account,
// nested collections, items in them, and a second account confirmed into it with read-only, hide-passwords and
// writable collections. Encrypts the way a Bitwarden client does. For development only: never point it at a real
// server.
//
//   node scripts/seed-org.mjs [server URL]   (default http://127.0.0.1:8099)
//   VAULT_SEED_EMAIL and VAULT_SEED_MEMBER_EMAIL name the accounts (defaults tester@ and member@example.org).
import * as crypto from "node:crypto"

const server = process.argv[2] ?? "http://127.0.0.1:8099"
const password = "correct horse battery staple"
const owner = { email: process.env.VAULT_SEED_EMAIL || "tester@example.org", password }
export const member = { email: process.env.VAULT_SEED_MEMBER_EMAIL || "member@example.org", password, name: "Member" }
const kdf = { kdf: 1, kdfIterations: 3, kdfMemory: 64, kdfParallelism: 4 }

const b64 = (bytes) => Buffer.from(bytes).toString("base64")

function encrypt(plaintext, key) {
  const iv = crypto.randomBytes(16)
  const cipher = crypto.createCipheriv("aes-256-cbc", key.subarray(0, 32), iv)
  const data = Buffer.concat([cipher.update(plaintext), cipher.final()])
  const mac = crypto.createHmac("sha256", key.subarray(32)).update(iv).update(data).digest()
  return `2.${b64(iv)}|${b64(data)}|${b64(mac)}`
}

function decrypt(value, key) {
  const [iv, data, mac] = value
    .slice(2)
    .split("|")
    .map((part) => Buffer.from(part, "base64"))
  const expected = crypto.createHmac("sha256", key.subarray(32)).update(iv).update(data).digest()
  if (!crypto.timingSafeEqual(mac, expected)) throw new Error("MAC mismatch")
  const decipher = crypto.createDecipheriv("aes-256-cbc", key.subarray(0, 32), iv)
  return Buffer.concat([decipher.update(data), decipher.final()])
}

/** An organization key wrapped to an account's public key: RSA-OAEP with SHA-1, as Bitwarden clients do (type 4). */
const wrap = (key, publicKey) => `4.${b64(crypto.publicEncrypt({ key: publicKey, oaepHash: "sha1" }, key))}`

async function call(path, init = {}) {
  const response = await fetch(server + path, init)
  const text = await response.text()
  if (!response.ok) throw new Error(`${init.method ?? "GET"} ${path}: ${response.status} ${text.slice(0, 300)}`)
  return text ? JSON.parse(text) : null
}

const json = (body, method = "POST") => ({
  method,
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify(body),
})

function masterKeys(email, secret) {
  const masterKey = crypto.argon2Sync("argon2id", {
    message: secret,
    nonce: crypto.createHash("sha256").update(email).digest(),
    passes: kdf.kdfIterations,
    memory: kdf.kdfMemory * 1024,
    parallelism: kdf.kdfParallelism,
    tagLength: 32,
  })
  const expand = (info) =>
    crypto
      .createHmac("sha256", masterKey)
      .update(info)
      .update(Buffer.from([1]))
      .digest()
  return {
    passwordHash: crypto.pbkdf2Sync(masterKey, secret, 1, 32, "sha256").toString("base64"),
    stretchedKey: Buffer.concat([expand("enc"), expand("mac")]),
  }
}

async function register({ email, password: secret, name }) {
  const { passwordHash, stretchedKey } = masterKeys(email, secret)
  const userKey = crypto.randomBytes(64)
  const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 })
  // Without SMTP configured, Vaultwarden answers the verification request with the registration token itself.
  const response = await fetch(
    `${server}/identity/accounts/register/send-verification-email`,
    json({ email, name, receiveMarketingEmails: false })
  )
  const emailVerificationToken = await response.text()
  if (!response.ok) throw new Error(`register ${email}: ${response.status} ${emailVerificationToken.slice(0, 200)}`)
  await call(
    "/identity/accounts/register/finish",
    json({
      email,
      emailVerificationToken,
      masterPasswordHash: passwordHash,
      masterPasswordHint: null,
      userSymmetricKey: encrypt(userKey, stretchedKey),
      userAsymmetricKeys: {
        publicKey: b64(publicKey.export({ type: "spki", format: "der" })),
        encryptedPrivateKey: encrypt(privateKey.export({ type: "pkcs8", format: "der" }), userKey),
      },
      ...kdf,
    })
  )
}

/** Signs in and opens the account's keys, as the web client would. */
async function signIn({ email, password: secret }) {
  const { passwordHash, stretchedKey } = masterKeys(email, secret)
  const token = await call("/identity/connect/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "password",
      username: email,
      password: passwordHash,
      scope: "api offline_access",
      client_id: "web",
      deviceType: "14",
      deviceIdentifier: crypto.randomUUID(),
      deviceName: "seed",
    }),
  })
  const userKey = decrypt(token.Key ?? token.key, stretchedKey)
  const privateKey = crypto.createPrivateKey({
    key: decrypt(token.PrivateKey ?? token.privateKey, userKey),
    format: "der",
    type: "pkcs8",
  })
  const userId = JSON.parse(Buffer.from(token.access_token.split(".")[1], "base64url")).sub
  const authed = (body, method = "POST") => {
    const init = body === undefined ? { method } : json(body, method)
    return { ...init, headers: { ...init.headers, Authorization: `Bearer ${token.access_token}` } }
  }
  return { userId, userKey, privateKey, publicKey: crypto.createPublicKey(privateKey), authed }
}

await register(member).catch((error) => {
  throw new Error(`Couldn't register ${member.email} (run against a fresh server, after \`pnpm seed\`): ${error}`)
})
const tester = await signIn(owner)

// The organization, owned by the test account, with its own key pair.
const orgKey = crypto.randomBytes(64)
const orgPair = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 })
const org = await call(
  "/api/organizations",
  tester.authed({
    name: "PoliNetwork",
    billingEmail: owner.email,
    collectionName: encrypt("General", orgKey),
    key: wrap(orgKey, tester.publicKey),
    keys: {
      publicKey: b64(orgPair.publicKey.export({ type: "spki", format: "der" })),
      encryptedPrivateKey: encrypt(orgPair.privateKey.export({ type: "pkcs8", format: "der" }), orgKey),
    },
    planType: 0,
  })
)
const orgId = org.id ?? org.Id

const collectionNames = [
  "Admins",
  "Admins/Servers",
  "Social",
  "Social/Instagram",
  "Social/Telegram",
  "Board",
  "Treasury",
  "Events",
]
const collections = {}
for (const name of collectionNames) {
  const created = await call(
    `/api/organizations/${orgId}/collections`,
    tester.authed({ name: encrypt(name, orgKey), groups: [], users: [], externalId: null })
  )
  collections[name] = created.id ?? created.Id
}

// The second account: a plain user, writing to Social and Events, reading Board, using Treasury's passwords without
// seeing them. Without SMTP, an existing account is accepted at once; the owner confirms it with the key.
const access = (name, readOnly = false, hidePasswords = false) => ({
  id: collections[name],
  readOnly,
  hidePasswords,
  manage: false,
})
await call(
  `/api/organizations/${orgId}/users/invite`,
  tester.authed({
    emails: [member.email],
    groups: [],
    type: 2,
    collections: [
      access("Social"),
      access("Social/Instagram"),
      access("Social/Telegram"),
      access("Events"),
      access("Board", true),
      access("Treasury", false, true),
    ],
    permissions: {},
  })
)
const users = await call(`/api/organizations/${orgId}/users`, tester.authed(undefined, "GET"))
const membership = (users.data ?? users.Data).find((entry) => (entry.email ?? entry.Email) === member.email)
const memberUserId = membership.userId ?? membership.UserId
const { publicKey: memberPublicKey } = await call(
  `/api/users/${memberUserId}/public-key`,
  tester.authed(undefined, "GET")
)
await call(
  `/api/organizations/${orgId}/users/${membership.id ?? membership.Id}/confirm`,
  tester.authed({
    key: wrap(
      orgKey,
      crypto.createPublicKey({ key: Buffer.from(memberPublicKey, "base64"), format: "der", type: "spki" })
    ),
  })
)

const e = (text) => encrypt(text, orgKey)
const login = (name, username, secret, uri) => ({
  type: 1,
  name: e(name),
  login: {
    username: e(username),
    password: e(secret),
    totp: null,
    // With its checksum, as Bitwarden clients write it: the client shows icons only for verified websites.
    uris: [{ uri: e(uri), match: null, uriChecksum: e(crypto.createHash("sha256").update(uri).digest("base64")) }],
  },
})
const note = (name, text) => ({ type: 2, name: e(name), notes: e(text), secureNote: { type: 0 } })

async function createInOrg(account, item, collectionNames) {
  const cipher = {
    encryptedFor: account.userId,
    organizationId: orgId,
    folderId: null,
    notes: null,
    favorite: false,
    reprompt: 0,
    ...item,
  }
  return call(
    "/api/ciphers/create",
    account.authed({ cipher, collectionIds: collectionNames.map((name) => collections[name]) })
  )
}

const shared = [
  [login("Proxmox", "root", "not-a-real-root-password", "https://proxmox.example.org"), ["Admins/Servers"]],
  [login("Cloudflare", "admin@example.org", "fake-cloudflare-password", "https://dash.cloudflare.com"), ["Admins"]],
  [login("Instagram", "polinetwork", "fake-instagram-password", "https://instagram.com"), ["Social/Instagram"]],
  [login("Telegram bot", "@example_bot", "123456:fake-token", "https://t.me/example_bot"), ["Social/Telegram"]],
  [login("Mailing list", "news@example.org", "fake-mailing-password", "https://lists.example.org"), ["Social"]],
  [note("Board minutes", "Meeting every first Monday.\nMinutes go here."), ["Board"]],
  [login("Bank", "polinetwork-treasurer", "fake-bank-password", "https://bank.example.org"), ["Treasury"]],
  [login("Event tickets", "events@example.org", "fake-tickets-password", "https://tickets.example.org"), ["Events"]],
]
for (const [item, names] of shared) await createInOrg(tester, item, names)

// The member adds an item of their own to a collection they can write to, and keeps one personal item.
const memberSession = await signIn(member)
await createInOrg(memberSession, login("Discord", "polinetwork-mod", "fake-discord-password", "https://discord.com"), [
  "Social",
])
await call(
  "/api/ciphers",
  memberSession.authed({
    encryptedFor: memberSession.userId,
    type: 2,
    name: encrypt("My own note", memberSession.userKey),
    notes: encrypt("Written before the organization removed personal vaults.", memberSession.userKey),
    secureNote: { type: 0 },
    favorite: false,
    reprompt: 0,
    folderId: null,
    organizationId: null,
  })
)

// "Remove individual vault": members (not owners or admins) keep every item in the organization.
await call(`/api/organizations/${orgId}/policies/5`, tester.authed({ policy: { enabled: true, data: null } }, "PUT"))

console.log(
  `Seeded the PoliNetwork organization with ${collectionNames.length + 1} collections and ${shared.length + 1} items. ` +
    `Sign in as ${member.email} (same password) to see it as a member.`
)
