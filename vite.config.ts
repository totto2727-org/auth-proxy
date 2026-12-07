import cloudflare from '@alchemy.run/cloudflare-runtime/vite'
import { generateIgnorePatterns } from '@totto2727/gitignore-patterns'
import applicationPreset from '@totto2727/oxlint/preset/application'
import { purePlugin } from 'alchemy/Bundle/PurePlugin'
import { Array, Predicate, String } from 'effect'
import { defineConfig } from 'vite-plus'

const ignorePatterns = await generateIgnorePatterns(import.meta.dirname)

const entry = 'virtual:auth-proxy/worker'
const resolvedEntry = `\0${entry}`

// oxlint-disable-next-line node/no-process-env -- Vite config inspects host-injected Alchemy runtime flag.
const alchemyInjected = process.env['ALCHEMY_CLOUDFLARE_VITE_INJECTED'] === '1'
// oxlint-disable-next-line node/no-process-env -- Vite config inspects Vitest runtime flag.
const isVitest = Predicate.isNotNullish(process.env['VITEST'])
const isManagedRuntime = alchemyInjected || isVitest

// oxlint-disable-next-line import/no-default-export -- Vite+ loads the module default.
export default defineConfig({
  build: {
    rolldownOptions: {
      external: (id) => String.startsWith('cloudflare:')(id),
      input: { index: entry },
    },
    ssr: true,
    target: 'esnext',
  },
  fmt: {
    arrowParens: 'always',
    experimentalSortImports: {
      ignoreCase: true,
      newlinesBetween: true,
      order: 'asc',
    },
    experimentalSortPackageJson: true,
    ignorePatterns,
    jsxSingleQuote: true,
    printWidth: 120,
    proseWrap: 'preserve',
    semi: false,
    singleQuote: true,
  },
  lint: {
    ...applicationPreset,
    ignorePatterns,
    options: { ...applicationPreset.options, typeCheck: true },
  },
  plugins: [
    ...(isVitest ? [] : [purePlugin()]),
    // Alchemy injects its own host, and Vitest tests own their Miniflare runtime.
    ...(isManagedRuntime
      ? []
      : [cloudflare({ compatibilityDate: '2026-09-25', compatibilityFlags: ['nodejs_compat'] })]),
    {
      config: () => ({
        define: { 'globalThis.__ALCHEMY_RUNTIME__': 'true' },
        resolve: { dedupe: ['effect'] },
      }),
      load: (id): string | undefined =>
        id === resolvedEntry
          ? Array.join(
              [
                'import { env, WorkerEntrypoint } from "cloudflare:workers";',
                'import { makeWorkerBridge } from "@alchemy.run/cloudflare/Bridge";',
                'import entrypoint from "/src/entry.workers.ts";',
                'import { makeGatewayMiddleware } from "/src/gateway-middleware.ts";',
                'const stack = { name: env.ALCHEMY_STACK_NAME, stage: env.ALCHEMY_STAGE };',
                'if (!stack.name || !stack.stage) throw new Error("Start the Worker with alchemy dev.");',
                'export const GatewayMiddleware = makeGatewayMiddleware(WorkerEntrypoint);',
                'export default makeWorkerBridge(WorkerEntrypoint, { entrypoint, stack });',
              ],
              '\n',
            )
          : undefined,
      name: 'auth-proxy:alchemy-worker',
      resolveId: (id): string | undefined => (id === entry ? resolvedEntry : undefined),
    },
  ],
  run: {
    tasks: {
      build: {
        cache: {
          input: [{ auto: true }, '!dist/**'],
          output: ['dist/**'],
        },
        command: 'vp build',
      },
      check: 'vp check',
      ci: { command: '', dependsOn: ['check', 'test'] },
      dev: { cache: false, command: 'alchemy dev --config alchemy.run.ts --no-input' },
      fix: 'vp check --fix',
      test: { command: 'vp test run', dependsOn: ['build'] },
    },
  },
  ssr: { noExternal: true },
  test: {
    include: ['src/**/*.test.ts', 'tests/**/*.test.ts'],
    testTimeout: 30_000,
  },
})
