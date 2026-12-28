import eslint from "@eslint/js";
import tseslint from "typescript-eslint";

export default tseslint.config(
  {
    ignores: [
      ".chaos/**",
      ".claude/**",
      ".chronolog/**",
      "coverage/**",
      "artifacts/**",
      "proofs/**/target/**",
      "proofs/**/artifacts/**",
      "bench/**",
      "dist/**",
      "node_modules/**",
      "packages/sqlite-cas/wasm/**",
      "packages/materializer/wasm/**",
      "packages/sqlite-cas/vendor/**",
      // Historical pre-refactor prototype spikes (graduated into packages/; previously // @ts-nocheck)
      "spikes/shown/host/**",
      // A measurement, run by its own scripts: nothing builds or ships it
      "spikes/root-program/**",
    ],
  },
  eslint.configs.recommended,
  {
    files: ["**/*.{ts,tsx,mts,cts}"],
    extends: [...tseslint.configs.recommendedTypeChecked],
    languageOptions: {
      parserOptions: {
        projectService: true,
        tsconfigRootDir: import.meta.dirname,
      },
    },
    rules: {
      "@typescript-eslint/consistent-type-imports": [
        "error",
        { fixStyle: "separate-type-imports", prefer: "type-imports" },
      ],
      "@typescript-eslint/no-import-type-side-effects": "error",
      "@typescript-eslint/no-this-alias": "off",
      "@typescript-eslint/prefer-promise-reject-errors": "off",
      "@typescript-eslint/require-await": "off",
      "@typescript-eslint/no-unused-vars": [
        "error",
        {
          argsIgnorePattern: "^_",
          caughtErrorsIgnorePattern: "^_",
          destructuredArrayIgnorePattern: "^_",
          ignoreRestSiblings: true,
          varsIgnorePattern: "^_",
        },
      ],
      eqeqeq: ["error", "always", { null: "ignore" }],
    },
  },
  {
    // Compiling and instantiating WebAssembly goes through @chronolog/canonical's wasm-compile.ts
    // (counted; large modules compile asynchronously off a session thread's critical path)
    files: ["**/*.{ts,tsx,mts,cts}"],
    ignores: [
      "**/*.test.ts",
      "**/*.fixture.ts",
      "packages/canonical/src/wasm-compile.ts",
      "packages/materializer/src/wasm-continuation-prototype.ts",
      "tools/**",
      "examples/**",
      "spikes/**",
    ],
    rules: {
      "no-restricted-syntax": [
        "error",
        {
          selector: "NewExpression[callee.object.name='WebAssembly'][callee.property.name=/^(Module|Instance)$/]",
          message: "Use compileWasm / compileWasmSync / instantiateWasm from @chronolog/canonical (wasm-compile.ts).",
        },
        {
          selector: "CallExpression[callee.object.name='WebAssembly'][callee.property.name=/^(compile|instantiate|compileStreaming|instantiateStreaming)$/]",
          message: "Use compileWasm / instantiateWasmAsync from @chronolog/canonical (wasm-compile.ts).",
        },
      ],
    },
  },
  {
    files: ["**/*.test.ts", "**/*.test.tsx", "test/**/*.ts"],
    rules: {
      "@typescript-eslint/no-unsafe-argument": "off",
      "@typescript-eslint/no-unsafe-assignment": "off",
      "@typescript-eslint/no-unsafe-call": "off",
      "@typescript-eslint/no-unsafe-member-access": "off",
      "@typescript-eslint/no-unsafe-return": "off",
      "@typescript-eslint/require-await": "off",
      "require-yield": "off",
    },
  },
  {
    // Standard programs and QuickJS fixtures: plain ES modules run on the log by every replica (see std/programs/manifest.ts).
    files: [
      "packages/materializer/src/std/programs/**/*.mjs",
      "packages/materializer/src/fixtures/*.mjs",
      "tools/lib/log-bench-kv.mjs",
      "tools/lib/log-rtc-messages.mjs",
    ],
    languageOptions: { sourceType: "module", globals: {} },
    rules: {
      "no-unused-vars": ["error", { argsIgnorePattern: "^_", varsIgnorePattern: "^_", caughtErrorsIgnorePattern: "^_", ignoreRestSiblings: true }],
      eqeqeq: ["error", "always", { null: "ignore" }],
    },
  },
);
