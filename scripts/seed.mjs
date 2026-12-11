// Creates a test account on a local Vaultwarden (see compose.yaml) and fills it with sample items, encrypting them
// the way a Bitwarden client does. For development only: never point it at a real server.
//
//   node scripts/seed.mjs [server URL]   (default http://127.0.0.1:8099)
//   VAULT_SEED_EMAIL=… names the account (default tester@example.org): `pnpm test:integration` seeds fresh ones.
import * as crypto from "node:crypto"

const server = process.argv[2] ?? "http://127.0.0.1:8099"
export const email = process.env.VAULT_SEED_EMAIL || "tester@example.org"
export const password = "correct horse battery staple"
const kdf = { kdf: 1, kdfIterations: 3, kdfMemory: 64, kdfParallelism: 4 }

const b64 = (bytes) => Buffer.from(bytes).toString("base64")

function encrypt(plaintext, key) {
  const iv = crypto.randomBytes(16)
  const cipher = crypto.createCipheriv("aes-256-cbc", key.subarray(0, 32), iv)
  const data = Buffer.concat([cipher.update(plaintext), cipher.final()])
  const mac = crypto.createHmac("sha256", key.subarray(32)).update(iv).update(data).digest()
  return `2.${b64(iv)}|${b64(data)}|${b64(mac)}`
}

async function call(path, init = {}) {
  const response = await fetch(server + path, init)
  const text = await response.text()
  if (!response.ok) throw new Error(`${init.method ?? "GET"} ${path}: ${response.status} ${text.slice(0, 200)}`)
  return text
}

const json = (body) => ({ method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) })

const masterKey = crypto.argon2Sync("argon2id", {
  message: password,
  nonce: crypto.createHash("sha256").update(email).digest(),
  passes: kdf.kdfIterations,
  memory: kdf.kdfMemory * 1024,
  parallelism: kdf.kdfParallelism,
  tagLength: 32,
})
const passwordHash = crypto.pbkdf2Sync(masterKey, password, 1, 32, "sha256").toString("base64")
const expand = (info) =>
  crypto
    .createHmac("sha256", masterKey)
    .update(info)
    .update(Buffer.from([1]))
    .digest()
const stretchedKey = Buffer.concat([expand("enc"), expand("mac")])
const userKey = crypto.randomBytes(64)
const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 })

// Without SMTP configured, Vaultwarden answers the verification request with the registration token itself.
const emailVerificationToken = await call(
  "/identity/accounts/register/send-verification-email",
  json({ email, name: "Tester", receiveMarketingEmails: false })
)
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

const token = JSON.parse(
  await call("/identity/connect/token", {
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
)
const userId = JSON.parse(Buffer.from(token.access_token.split(".")[1], "base64url")).sub
const authed = (body) => ({
  ...json(body),
  headers: { ...json(body).headers, Authorization: `Bearer ${token.access_token}` },
})
const e = (text) => encrypt(text, userKey)
// A website with its checksum, as Bitwarden clients write it: the client shows icons only for verified websites.
const website = (uri) => ({
  uri: e(uri),
  match: null,
  uriChecksum: e(crypto.createHash("sha256").update(uri).digest("base64")),
})

const folder = JSON.parse(await call("/api/folders", authed({ name: e("Università") })))

const items = [
  {
    type: 1,
    name: e("PoliMi Webmail"),
    folderId: folder.id,
    favorite: true,
    login: {
      username: e("10712345@polimi.it"),
      password: e("S3cure-but-fake!"),
      totp: e("otpauth://totp/PoliMi?secret=JBSWY3DPEHPK3PXP&issuer=PoliMi"),
      uris: [website("https://www.polimi.it")],
    },
    fields: [
      { name: e("Recovery PIN"), value: e("4821"), type: 1 },
      { name: e("Matricola"), value: e("10712345"), type: 0 },
    ],
  },
  {
    type: 1,
    name: e("GitHub"),
    login: {
      username: e("polinetwork-bot"),
      password: e("gh-fake-password"),
      totp: null,
      uris: [website("https://github.com/login")],
    },
  },
  {
    type: 3,
    name: e("Prepaid card"),
    card: {
      cardholderName: e("Mario Rossi"),
      brand: e("Visa"),
      number: e("4111111111111111"),
      expMonth: e("7"),
      expYear: e("2029"),
      code: e("123"),
    },
  },
  {
    type: 4,
    name: e("Documents"),
    folderId: folder.id,
    identity: {
      firstName: e("Mario"),
      lastName: e("Rossi"),
      email: e("mario.rossi@example.org"),
      phone: e("+39 02 1234567"),
      address1: e("Piazza Leonardo da Vinci 32"),
      city: e("Milano"),
      postalCode: e("20133"),
      country: e("IT"),
    },
  },
  {
    type: 2,
    name: e("Association Wi-Fi"),
    notes: e("SSID: example\nPassword: not-a-real-one"),
    secureNote: { type: 0 },
    reprompt: 1,
  },
]

for (const item of items) {
  await call(
    "/api/ciphers",
    // Vaultwarden refuses items that don't say which account they were encrypted for.
    authed({
      encryptedFor: userId,
      notes: null,
      favorite: false,
      reprompt: 0,
      folderId: null,
      organizationId: null,
      ...item,
    })
  )
}

console.log(`Seeded ${items.length} items. Sign in as ${email} with the password "${password}".`)
