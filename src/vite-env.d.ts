/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** "true" builds a client with single sign-on as the only way in (`src/lib/build-config.ts`). */
  readonly VITE_SSO_ONLY?: string
}

interface ImportMeta {
  readonly env: ImportMetaEnv
}
