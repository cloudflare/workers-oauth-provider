import cloudflare from '@cloudflare/oxlint-config/vite-plus';
import { defineConfig } from 'vite-plus';

export default defineConfig({
  pack: {
    entry: ['src/oauth-provider.ts'],
    format: ['esm'],
    dts: true,
    clean: true,
    outDir: 'dist',
    deps: { neverBundle: ['cloudflare:workers'] },
    fixedExtension: false,
  },
  run: {
    tasks: {
      // `npm run build` runs this. The output comes from the cache when no input changed.
      pack: { command: 'vp pack' },
    },
  },
  test: {
    globals: true,
    environment: 'node',
    setupFiles: ['./tests/setup.ts'],
  },
  fmt: {
    trailingComma: 'es5',
    tabWidth: 2,
    semi: true,
    singleQuote: true,
    printWidth: 120,
    sortPackageJson: false,
    // `changeset version` writes code blocks that Oxfmt formats differently.
    // `changeset` writes its files with double quotes.
    ignorePatterns: ['**/CHANGELOG.md', '.changeset/*.md'],
  },
  lint: {
    extends: [cloudflare],
    env: cloudflare.env,
    jsPlugins: [...(cloudflare.jsPlugins ?? []), { name: 'vite-plus', specifier: 'vite-plus/oxlint-plugin' }],
    ignorePatterns: cloudflare.ignorePatterns,
    rules: {
      'vite-plus/prefer-vite-plus-imports': 'error',

      // Style only. Enabling these rewrites hundreds of lines and conflicts with open pull requests.
      'eslint/curly': 'off',
      'eslint/object-shorthand': 'off',
      'import/consistent-type-specifier-style': 'off',
      'typescript/array-type': 'off',
      'unicorn/catch-error-name': 'off',
      'unicorn/no-hex-escape': 'off',
      'unicorn/numeric-separators-style': 'off',
      'unicorn/prefer-at': 'off',
      'unicorn/prefer-number-properties': 'off',
      'unicorn/prefer-optional-catch-binding': 'off',
      'unicorn/prefer-string-replace-all': 'off',
      'unicorn/prefer-string-slice': 'off',

      // KV records, props and request bodies are typed `any` or asserted today. Typing them needs its own review.
      'quality/no-chained-type-assertions': 'off',
      'quality/no-unsafe-dictionary-type': 'off',
      'typescript/ban-ts-comment': 'off',
      'typescript/no-empty-object-type': 'off',
      'typescript/no-explicit-any': 'off',
      'typescript/no-non-null-assertion': 'off',
      'typescript/no-unnecessary-type-assertion': 'off',
      'typescript/no-unsafe-argument': 'off',
      'typescript/no-unsafe-assignment': 'off',
      'typescript/no-unsafe-call': 'off',
      'typescript/no-unsafe-member-access': 'off',
      'typescript/no-unsafe-type-assertion': 'off',

      // Existing patterns in security-sensitive code: fail-closed initial values, strict input regexes,
      // errors that deliberately omit their cause, and `instanceof` checks on error and handler classes.
      '@nkzw/no-instanceof': 'off',
      'eslint/no-control-regex': 'off',
      'eslint/no-useless-assignment': 'off',
      'eslint/no-useless-escape': 'off',
      'eslint/preserve-caught-error': 'off',

      // Existing structure.
      'eslint/prefer-object-has-own': 'off', // `Object.hasOwn` is ES2022; the library targets ES2021.
      'import/no-namespace': 'off',
      'quality/no-array-filter-map': 'off',
      'quality/no-conditional-empty-object-spread': 'off',
      'unicorn/consistent-function-scoping': 'off',
    },
    overrides: [
      {
        // Enforced in `src`; the test suites rely on loosely typed mocks.
        files: ['tests/**', 'conformance/**', 'examples/**'],
        rules: {
          'eslint/no-promise-executor-return': 'off',
          'eslint/no-unsafe-optional-chaining': 'off',
          'quality/no-unknown-returns': 'off',
          'typescript/no-misused-promises': 'off',
          'typescript/no-unsafe-return': 'off',
          'typescript/require-array-sort-compare': 'off',
          'typescript/unbound-method': 'off',
          'typescript/use-unknown-in-catch-callback-variable': 'off',
          'unicorn/no-useless-spread': 'off',
          'unicorn/prefer-string-raw': 'off',
        },
      },
    ],
  },
});
