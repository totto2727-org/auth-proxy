import { generateIgnorePatterns } from '@totto2727/gitignore-patterns'
import applicationPreset from '@totto2727/oxlint/preset/application'
import { defineConfig } from 'vite-plus'

const ignorePatterns = await generateIgnorePatterns(import.meta.dirname)

// oxlint-disable-next-line import/no-default-export -- Vite+ loads the module default.
export default defineConfig({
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
  run: {
    tasks: {
      check: 'vp check',
      ci: { command: '', dependsOn: ['check', 'test'] },
      deploy: { cache: false, command: 'ALCHEMY_STAGE=production alchemy deploy --stage production --yes --no-input' },
      'deploy:plan': { cache: false, command: 'ALCHEMY_STAGE=production alchemy plan --stage production --no-input' },
      dev: { cache: false, command: 'alchemy dev --config alchemy.run.ts --no-input' },
      fix: 'vp check --fix',
      test: 'vp test run',
    },
  },
  test: {
    dir: 'src',
    testTimeout: 30_000,
  },
})
