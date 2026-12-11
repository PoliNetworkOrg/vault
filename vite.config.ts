import tailwindcss from "@tailwindcss/vite"
import { tanstackRouter } from "@tanstack/router-plugin/vite"
import viteReact from "@vitejs/plugin-react"
import { defineConfig, lazyPlugins, loadEnv } from "vite-plus"

const ignorePatterns = ["dist/**", "src/routeTree.gen.ts"]

// The Vaultwarden paths the client calls. In development they are proxied to VAULT_PROXY_TARGET; in production the
// client is served by Vaultwarden itself (WEB_VAULT_FOLDER), so they are same-origin. `/attachments` serves attachment
// downloads (the version history file).
const serverPaths = ["/api", "/identity", "/icons", "/notifications", "/attachments"]

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), "")
  const target = env.VAULT_PROXY_TARGET

  return {
    fmt: { ignorePatterns, printWidth: 120, semi: false, sortImports: true, trailingComma: "es5" },
    lint: {
      ignorePatterns,
      jsPlugins: [{ name: "vite-plus", specifier: "vite-plus/oxlint-plugin" }],
      rules: { "vite-plus/prefer-vite-plus-imports": "error" },
      options: { typeAware: true, typeCheck: true },
    },
    resolve: { tsconfigPaths: true },
    plugins: lazyPlugins(() => [
      tanstackRouter({ target: "react", autoCodeSplitting: true }),
      viteReact(),
      tailwindcss(),
    ]),
    server: {
      port: Number(env.PORT) || 5173,
      proxy: target
        ? Object.fromEntries(
            serverPaths.map((path) => [
              path,
              {
                target,
                changeOrigin: true,
                ws: path === "/notifications",
                // Vaultwarden sees the request as coming from its own origin, as it will in production.
                headers: { origin: new URL(target).origin },
              },
            ])
          )
        : undefined,
    },
    build: { target: "es2022", sourcemap: true },
    test: { environment: "node", include: ["src/**/*.test.ts"] },
  }
})
