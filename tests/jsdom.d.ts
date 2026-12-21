declare module "jsdom" {
  export class JSDOM {
    constructor(html?: string, options?: Record<string, unknown>);
    window: Window &
      typeof globalThis & {
        eval: (code: string) => unknown;
        close: () => void;
        PublicKeyCredential: unknown;
      };
  }
}
