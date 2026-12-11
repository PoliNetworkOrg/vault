// Runs the integration tests against a local Vaultwarden with accounts of their own: each run registers a fresh owner
// and member (`seed.mjs`, `seed-org.mjs`), so no run depends on what an earlier one left on the server. For a local
// server only (compose.yaml): never point it at a real one.
//
//   pnpm test:integration                                      against http://127.0.0.1:8099
//   VAULT_TEST_SERVER=http://127.0.0.1:8181 pnpm test:integration
//   VAULT_TEST_EMAIL=… VAULT_TEST_MEMBER_EMAIL=… pnpm test:integration   against accounts already seeded
import { execFileSync } from "node:child_process"
import { randomBytes } from "node:crypto"

const server = process.env.VAULT_TEST_SERVER || "http://127.0.0.1:8099"
const password = "correct horse battery staple"
let owner = process.env.VAULT_TEST_EMAIL
let member = process.env.VAULT_TEST_MEMBER_EMAIL

if (!owner || !member) {
  const run = randomBytes(4).toString("hex")
  owner = `tester-${run}@example.org`
  member = `member-${run}@example.org`
  const env = { ...process.env, VAULT_SEED_EMAIL: owner, VAULT_SEED_MEMBER_EMAIL: member }
  console.log(`Seeding ${owner} and ${member} on ${server}…`)
  execFileSync("node", ["scripts/seed.mjs", server], { stdio: "inherit", env })
  execFileSync("node", ["scripts/seed-org.mjs", server], { stdio: "inherit", env })
}

execFileSync("pnpm", ["exec", "vp", "test", "run", "src/lib/integration.test.ts", "src/lib/org.integration.test.ts"], {
  stdio: "inherit",
  env: {
    ...process.env,
    VAULT_TEST_SERVER: server,
    VAULT_TEST_EMAIL: owner,
    VAULT_TEST_MEMBER_EMAIL: member,
    VAULT_TEST_PASSWORD: password,
  },
})
