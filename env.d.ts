import type { AuthProxyEnv } from './alchemy.run.ts'

declare global {
  // oxlint-disable-next-line typescript/no-namespace -- @cloudflare/workers-types declares Cloudflare.Env inside a global namespace.
  namespace Cloudflare {
    // oxlint-disable-next-line typescript/no-empty-interface, typescript/no-empty-object-type -- Augment Cloudflare.Env with Alchemy-inferred AuthProxyEnv bindings.
    interface Env extends AuthProxyEnv {}
  }
}
