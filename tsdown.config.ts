import { defineConfig } from 'tsdown'

export default defineConfig({
  entry: ['src/index.ts'],
  format: 'esm',
  sourcemap: true,
  clean: true,
  dts: false,
  // The Action runs from the committed dist with no node_modules, so dependencies must be inlined.
  deps: { alwaysBundle: [/^@actions\//], onlyBundle: false },
})
