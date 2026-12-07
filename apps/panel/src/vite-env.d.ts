/// <reference types="vite/client" />

interface ImportMetaEnv {
  readonly VITE_VERAX_ISSUER?: string;
  readonly VITE_VERAX_BUILD?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}

declare module "*?raw" {
  const text: string;
  export default text;
}
