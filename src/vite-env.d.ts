/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** "true" builds a client with single sign-on as the only way in (`src/lib/build-config.ts`). */
  readonly VITE_SSO_ONLY?: string
  readonly VITE_REQUIRE_ITEM_KEYS?: string
}

interface ImportMeta {
  readonly env: ImportMetaEnv
}
