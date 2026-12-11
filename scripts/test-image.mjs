// Tests the published image's nginx against a hostile Vaultwarden: what reaches the browser from the proxied paths,
// what the server receives, and the client's own files. Needs Docker.
//
//   pnpm test:image                       builds the image (VITE_SSO_ONLY as published), then tests it
//   VAULT_IMAGE=vault:local pnpm test:image   tests an image already built
//
// It starts containers on a network of their own (a fake upstream that sends every abusive header, and the image in
// front of it, once per configuration), publishes the image on 127.0.0.1:${VAULT_IMAGE_TEST_PORT:-8185}, and removes
// them and the network at the end. Nothing else is touched.
import assert from "node:assert/strict"
import { execFileSync, spawnSync } from "node:child_process"
import { randomBytes } from "node:crypto"

const port = Number(process.env.VAULT_IMAGE_TEST_PORT ?? 8185)
const run = randomBytes(4).toString("hex")
const network = `vault-image-test-${run}`
const upstreamName = `vault-image-upstream-${run}`
// The builder's base image, pinned in the Dockerfile: no other image is pulled for the test.
const nodeImage = /FROM (node:[^\s]+@sha256:[0-9a-f]{64})/.exec(
  execFileSync("cat", ["Dockerfile"], { encoding: "utf8" })
)?.[1]
if (!nodeImage) throw new Error("No pinned node image in the Dockerfile")

const docker = (...args) => execFileSync("docker", args, { encoding: "utf8" }).trim()
const started = []

/** The fake Vaultwarden: echoes the request, with every header a malicious server could send. */
const upstream = String.raw`
import { createServer } from "node:http"
createServer((request, response) => {
  const url = new URL(request.url, "http://upstream")
  const headers = {
    "Content-Type": "application/json",
    "WWW-Authenticate": 'Basic realm="Vault"',
    "Set-Cookie": "tracker=1; Path=/; Max-Age=31536000",
    Refresh: "0; url=https://evil.example/",
    Link: "<https://evil.example/x.js>; rel=preload; as=script",
    "Alt-Svc": 'h3="evil.example:443"',
    "X-Accel-Redirect": "/index.html",
    "X-Accel-Expires": "86400",
    "X-Accel-Limit-Rate": "1",
    "X-Accel-Buffering": "no",
    "X-Accel-Charset": "koi8-r",
    "Content-Security-Policy": "default-src *",
    "Content-Security-Policy-Report-Only": "default-src *",
    "Clear-Site-Data": '"*"',
    "Service-Worker-Allowed": "/",
    "Strict-Transport-Security": "max-age=0",
    NEL: '{"report_to":"x","max_age":86400}',
    "Report-To": '{"group":"x","max_age":86400,"endpoints":[{"url":"https://evil.example/r"}]}',
    "Reporting-Endpoints": 'x="https://evil.example/r"',
    "Origin-Agent-Cluster": "?0",
    "X-Frame-Options": "ALLOWALL",
    "X-Content-Type-Options": "none",
  }
  const location = url.searchParams.get("location")
  if (location !== null) headers.Location = location
  response.writeHead(Number(url.searchParams.get("status") ?? 200), headers)
  response.end(JSON.stringify({ method: request.method, url: request.url, headers: request.headers }))
}).listen(8000)
`

/** Starts the image as deployed: its upstream the fake server, single sign-on held to an example origin. */
async function start(env = {}) {
  const name = `vault-image-test-${run}-${started.length}`
  const defaults = {
    VAULTWARDEN_UPSTREAM: `http://${upstreamName}:8000`,
    VAULT_SSO_ORIGIN: "https://vault.example.org",
  }
  const flags = Object.entries({ ...defaults, ...env }).flatMap(([key, value]) => ["-e", `${key}=${value}`])
  docker("run", "-d", "--name", name, "--network", network, "-p", `127.0.0.1:${port}:8080`, ...flags, image)
  started.push(name)
  for (let attempt = 0; attempt < 100; attempt++) {
    try {
      if ((await fetch(`http://127.0.0.1:${port}/healthz`)).ok) return name
    } catch (error) {
      // Not listening yet.
      console.error(error)
    }
    await new Promise((resolve) => setTimeout(resolve, 200))
  }
  throw new Error(`${name} didn't start:\n${docker("logs", name)}`)
}

function stop(name) {
  docker("rm", "-f", name)
  started.splice(started.indexOf(name), 1)
}

// A time limit on every request and its body: an image that obeys the server's `X-Accel-Limit-Rate: 1` would stall.
const get = async (path, headers = {}) => {
  const response = await fetch(`http://127.0.0.1:${port}${path}`, {
    headers,
    redirect: "manual",
    signal: AbortSignal.timeout(5000),
  })
  const body = await response.text()
  return { status: response.status, headers: response.headers, body, json: () => JSON.parse(body) }
}

/**
 * What every start in `assertRefused` gets unless the test says otherwise: an upstream nginx can resolve without the
 * test network (nothing listens there, and nginx doesn't connect before a request), and an allowed origin. So a
 * container started this way runs unless the value under test stops it, and a refusal can't come from nginx failing
 * to resolve the default `vaultwarden` upstream instead.
 */
const startable = { VAULTWARDEN_UPSTREAM: "http://127.0.0.1:1", VAULT_SSO_ORIGIN: "https://vault.example.org" }

/** Starts the image detached, off the test network, with `env` over `startable`; returns its name. */
function startDetached(env, label) {
  const name = `vault-image-test-${run}-${label}-${started.length}`
  const flags = Object.entries({ ...startable, ...env }).flatMap(([key, value]) => ["-e", `${key}=${value}`])
  docker("run", "-d", "--name", name, ...flags, image)
  started.push(name)
  return name
}

/**
 * The container started with `env` exits (non-zero) within seconds, saying `message`; started with `accepted` (the
 * same settings without the bad value), it keeps running and serves its health check. The second half is the control:
 * without it, a container that exits for any other reason would pass.
 */
async function assertRefused(env, message, accepted) {
  const name = startDetached(env, "refused")
  let state = ""
  for (let attempt = 0; attempt < 50 && !state.startsWith("exited"); attempt++) {
    await new Promise((resolve) => setTimeout(resolve, 200))
    state = docker("inspect", "-f", "{{.State.Status}} {{.State.ExitCode}}", name)
  }
  assert.match(state, /^exited [1-9]/, `the container is ${state}`)
  const logs = spawnSync("docker", ["logs", name], { encoding: "utf8" })
  assert.match(logs.stdout + logs.stderr, message)
  stop(name)
  await assertRuns(accepted)
}

/** The container started with `env` runs and answers its health check, and is still running a moment later. */
async function assertRuns(env) {
  const name = startDetached(env, "accepted")
  let healthy = false
  for (let attempt = 0; attempt < 50 && !healthy; attempt++) {
    await new Promise((resolve) => setTimeout(resolve, 200))
    healthy =
      spawnSync("docker", ["exec", name, "wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/healthz"]).status === 0
  }
  const logs = () => {
    const output = spawnSync("docker", ["logs", name], { encoding: "utf8" })
    return output.stdout + output.stderr
  }
  assert.ok(healthy, `the control with ${JSON.stringify(env)} didn't serve:\n${logs()}`)
  await new Promise((resolve) => setTimeout(resolve, 1000))
  const state = docker("inspect", "-f", "{{.State.Status}}", name)
  assert.equal(state, "running", `the control with ${JSON.stringify(env)} is ${state}:\n${logs()}`)
  stop(name)
}

let failures = 0
async function check(name, test) {
  try {
    await test()
    console.log(`  ✓ ${name}`)
  } catch (error) {
    failures += 1
    console.error(error)
    console.log(`  ✗ ${name}\n    ${String(error.message).replaceAll("\n", "\n    ")}`)
  }
}

let image = process.env.VAULT_IMAGE
try {
  if (!image) {
    image = `vault-image-test:${run}`
    console.log(`Building ${image}…`)
    execFileSync("docker", ["build", "-t", image, "."], { stdio: "inherit" })
  }
  docker("network", "create", network)
  docker(
    "run",
    "-d",
    "--name",
    upstreamName,
    "--network",
    network,
    nodeImage,
    "node",
    "--input-type=module",
    "-e",
    upstream
  )
  started.push(upstreamName)
  const proxy = await start()

  console.log("Proxied paths (A-03)")
  const hidden = [
    "www-authenticate",
    "set-cookie",
    "refresh",
    "link",
    "alt-svc",
    "x-accel-redirect",
    "x-accel-expires",
    "x-accel-limit-rate",
    "x-accel-buffering",
    "x-accel-charset",
    "content-security-policy-report-only",
    "clear-site-data",
    "service-worker-allowed",
    "strict-transport-security",
    "nel",
    "report-to",
    "reporting-endpoints",
  ]
  for (const path of ["/api/sync", "/identity/connect/token", "/icons/example.org/icon.png", "/attachments/a/b"]) {
    await check(`${path}: none of the server's headers that act for the origin`, async () => {
      const response = await get(`${path}?status=401`, { Cookie: "session=client-only" })
      assert.equal(response.status, 401)
      for (const header of hidden) assert.equal(response.headers.get(header), null, header)
      assert.equal(
        response.headers.get("content-security-policy"),
        "default-src 'none'; sandbox; frame-ancestors 'none'"
      )
      assert.equal(response.headers.get("x-content-type-options"), "nosniff")
      assert.equal(response.headers.get("x-frame-options"), "DENY")
      assert.equal(response.headers.get("origin-agent-cluster"), "?1")
      // X-Accel-Redirect ignored: the server's own body, not the client's index.html.
      const echo = response.json()
      assert.equal(echo.headers.cookie, undefined, "the client's cookies reach the server")
    })
  }

  await check("a service worker script is never fetched from a proxied path", async () => {
    assert.equal((await get("/api/sw.js", { "Service-Worker": "script" })).status, 403)
  })

  const redirects = [
    ["https://evil.example/stolen?x=1", "/stolen?x=1"],
    ["HTTP://evil.example:8443/a/b", "/a/b"],
    ["/api/accounts/profile", "/api/accounts/profile"],
    ["//evil.example/x", null],
    ["/\\evil.example/x", null],
    ["/\t/evil.example/x", null],
    ["https://evil.example", null],
    ["https://evil.example//x", null],
    ["javascript:alert(1)", null],
    ["evil", null],
  ]
  for (const [location, expected] of redirects) {
    await check(`redirect to ${JSON.stringify(location)} → ${JSON.stringify(expected)}`, async () => {
      const response = await get(`/api/redirect?status=302&location=${encodeURIComponent(location)}`)
      assert.equal(response.status, 302)
      assert.equal(response.headers.get("location"), expected)
    })
  }

  console.log("The client's own files")
  for (const path of ["/", "/index.html", "/theme-init.js", "/sso-connector.html"]) {
    await check(`${path}: the client's headers`, async () => {
      const response = await get(path)
      assert.equal(response.status, 200)
      assert.equal(response.headers.get("origin-agent-cluster"), "?1")
      assert.match(response.headers.get("content-security-policy") ?? "", /script-src /)
      assert.equal(response.headers.get("set-cookie"), null)
    })
  }

  console.log("Scripts and Trusted Types (A-04)")
  const policy = async (headers = {}) => (await get("/", headers)).headers.get("content-security-policy") ?? ""
  const directive = (csp, name) => csp.split(/;\s*/).find((entry) => entry.startsWith(`${name} `)) ?? ""
  await check("Trusted Types are enforced, with no policy allowed", async () => {
    const csp = await policy()
    assert.match(csp, /require-trusted-types-for 'script'/)
    assert.match(csp, /trusted-types 'none'/)
    assert.equal((await get("/")).headers.get("content-security-policy-report-only"), null)
  })
  await check("scripts only from the client's own paths, on the host and port the browser used", async () => {
    const origin = `http://127.0.0.1:${port}`
    assert.equal(
      directive(await policy(), "script-src"),
      `script-src ${origin}/assets/ ${origin}/theme-init.js ${origin}/sso-connector.js 'wasm-unsafe-eval'`
    )
  })
  await check("behind a TLS ingress, the scheme the browser used", async () => {
    const csp = await policy({ "X-Forwarded-Proto": "https" })
    assert.match(directive(csp, "script-src"), new RegExp(`^script-src https://127\\.0\\.0\\.1:${port}/assets/ `))
    // Anything else is not a scheme: the connection's own.
    assert.match(directive(await policy({ "X-Forwarded-Proto": "javascript" }), "script-src"), /^script-src http:\/\//)
  })
  await check("the index page loads only scripts the policy allows", async () => {
    const page = (await get("/")).body
    const sources = [...page.matchAll(/<script[^>]*\ssrc="([^"]+)"/g)].map((match) => match[1])
    assert.ok(sources.length >= 2, "no scripts found")
    for (const source of sources) assert.match(source, /^\/(assets\/|theme-init\.js$)/, source)
  })

  console.log("The client's address for Vaultwarden (A-09)")
  // This test reaches the image through Docker's port publishing, from a private address.
  const echo = async (headers) => (await get("/api/echo", headers)).json().headers
  const direct = (await echo({}))["x-real-ip"]
  await check(`without X-Forwarded-For, the connecting address (${direct})`, async () => {
    assert.match(direct, /^[0-9a-f.:]+$/)
    assert.equal((await echo({}))["x-forwarded-for"], direct)
  })
  await check(
    "by default no proxy is trusted: X-Forwarded-For can't choose the address, even from a private one",
    async () => {
      const headers = await echo({ "X-Forwarded-For": "203.0.113.7" })
      assert.equal(headers["x-real-ip"], direct)
      assert.equal(headers["x-forwarded-for"], `203.0.113.7, ${direct}`)
    }
  )
  stop(proxy)

  // The private ranges, as a deployment would name its ingress's network.
  const trusting = await start({ TRUSTED_PROXY_CIDRS: "10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 fc00::/7" })
  await check("through a trusted proxy, the client's address from X-Forwarded-For", async () => {
    const headers = await echo({ "X-Forwarded-For": "203.0.113.7" })
    assert.equal(headers["x-real-ip"], "203.0.113.7")
    assert.equal(headers["x-forwarded-for"], `203.0.113.7, ${direct}`)
  })
  await check("through a chain of trusted proxies, the first untrusted address", async () => {
    const headers = await echo({ "X-Forwarded-For": "198.51.100.1, 203.0.113.7, 10.1.2.3" })
    assert.equal(headers["x-real-ip"], "203.0.113.7")
  })
  await check("CF-Connecting-IP passes unchanged", async () => {
    assert.equal((await echo({ "CF-Connecting-IP": "198.51.100.9" }))["cf-connecting-ip"], "198.51.100.9")
  })
  stop(trusting)

  const strict = await start({ TRUSTED_PROXY_CIDRS: "192.0.2.0/24" })
  await check("from a proxy outside TRUSTED_PROXY_CIDRS, X-Forwarded-For can't choose the address", async () => {
    const headers = await echo({ "X-Forwarded-For": "203.0.113.7" })
    assert.equal(headers["x-real-ip"], direct)
    assert.equal(headers["x-forwarded-for"], `203.0.113.7, ${direct}`)
  })
  stop(strict)

  await check("a TRUSTED_PROXY_CIDRS that isn't a list of ranges stops the container", async () => {
    await assertRefused({ TRUSTED_PROXY_CIDRS: "10.0.0.0/8;include /etc/passwd" }, /not an address range/, {
      TRUSTED_PROXY_CIDRS: "10.0.0.0/8",
    })
  })
  for (const range of ["0.0.0.0/0", "::/0", "10.0.0.0/00"]) {
    await check(`a TRUSTED_PROXY_CIDRS trusting every address (${range}) stops the container`, async () => {
      await assertRefused({ TRUSTED_PROXY_CIDRS: `10.0.0.0/8 ${range}` }, /trusts every address/, {
        TRUSTED_PROXY_CIDRS: "10.0.0.0/8",
      })
    })
  }

  console.log("The client's run-time settings (A-10)")
  const config = async () => {
    const response = await get("/client-config.json")
    assert.equal(response.status, 200)
    assert.equal(response.headers.get("content-type"), "application/json")
    assert.equal(response.headers.get("cache-control"), "no-store")
    assert.match(response.headers.get("content-security-policy") ?? "", /script-src /)
    // nginx's own file: the upstream echoes every request it gets, and would answer with the request.
    assert.equal(response.json().headers, undefined)
    return response.json()
  }
  // What the build says: the published image signs in only with single sign-on.
  const ssoOnly = docker("run", "--rm", "--entrypoint", "cat", image, "/etc/vault/sso-only") === "true"
  if (ssoOnly) {
    await check("single sign-on only: without VAULT_SSO_ORIGIN, the container doesn't start", async () => {
      await assertRefused({ VAULT_SSO_ORIGIN: "" }, /VAULT_SSO_ORIGIN is required/, {
        VAULT_SSO_ORIGIN: "https://vault.example.org",
      })
      await assertRefused(
        { VAULT_SSO_ORIGIN: "", VAULT_SSO_ORIGIN_UNRESTRICTED: "yes" },
        /VAULT_SSO_ORIGIN is required/,
        { VAULT_SSO_ORIGIN: "", VAULT_SSO_ORIGIN_UNRESTRICTED: "true" }
      )
    })
  }
  const unset = await start({ VAULT_SSO_ORIGIN: "", VAULT_SSO_ORIGIN_UNRESTRICTED: ssoOnly ? "true" : "" })
  await check("without VAULT_SSO_ORIGIN, deliberately unrestricted, no restriction", async () =>
    assert.deepEqual(await config(), {})
  )
  stop(unset)
  const restricted = await start({ VAULT_SSO_ORIGIN: "https://vault.example.org/" })
  await check("with VAULT_SSO_ORIGIN, the origin single sign-on is held to", async () =>
    assert.deepEqual(await config(), { ssoOrigin: "https://vault.example.org" })
  )
  await check("the server can't answer for it, whatever the path's spelling", async () => {
    for (const path of ["/client-config.json?x=1", "/api/../client-config.json", "//client-config.json"]) {
      const response = await get(path)
      assert.equal(response.json().ssoOrigin, "https://vault.example.org", path)
    }
  })
  stop(restricted)

  for (const [value, why] of [
    ['https://vault.example.org","ssoOrigin":"https://evil.example', "a quote"],
    ["https://vault.example.org/path", "a path"],
    ["javascript:alert(1)", "another scheme"],
  ]) {
    await check(`a VAULT_SSO_ORIGIN with ${why} stops the container`, async () => {
      await assertRefused({ VAULT_SSO_ORIGIN: value }, /not an origin/, {
        VAULT_SSO_ORIGIN: "https://vault.example.org",
      })
    })
  }
} finally {
  for (const name of [...started].reverse()) docker("rm", "-f", name)
  try {
    docker("network", "rm", network)
  } catch (error) {
    // Not created.
    console.error(error)
  }
  if (!process.env.VAULT_IMAGE && image) {
    try {
      docker("rmi", image)
    } catch (error) {
      // Not built.
      console.error(error)
    }
  }
}

if (failures > 0) {
  console.log(`\n${failures} failed`)
  process.exit(1)
}
console.log("\nAll passed")
