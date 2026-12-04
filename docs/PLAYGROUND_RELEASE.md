# Playground release and package verification

## npm handoff

The tutorial needs only `@chronolog/peer-session`. The optional Iroh example installs the upstream `@number0/iroh` binding. The session archive bundles the Chronolog code it needs. The packer, portable authority verifier and signals-only package can have their own releases when people need those entry points.

The published Pages archive has SHA-256 `85f18aa9fcf906474c7196a4da17800ac67edaebbfa630eada98a9533add3482`. Download and verify the bytes before publishing:

```sh
curl -fLO https://werg.github.io/chronolog/downloads/chronolog-peer-session-fc33752e.tgz
echo '85f18aa9fcf906474c7196a4da17800ac67edaebbfa630eada98a9533add3482  chronolog-peer-session-fc33752e.tgz' | sha256sum -c -
npm publish --dry-run ./chronolog-peer-session-fc33752e.tgz --access public --tag next
```

The registry release of this archive is `@chronolog/peer-session@0.1.0-gfc33752e`. Keep the Pages download available for existing links. To inspect the current registry tags, run `npm view @chronolog/peer-session dist-tags --json`.

## Subsequent candidates from GitHub Actions

Configure the npm trusted publisher for GitHub owner `werg`, repository `chronolog`, workflow filename `release.yml`, with **Allow npm publish** enabled and the environment field empty. GitHub authenticates with OIDC. [npm trusted publishing](https://docs.npmjs.com/trusted-publishers/)

To release, change `version` in `packages/peer-session/package.json` to the intended npm version and push the commit to `main`. An agent can make the same edit in a pull request. Merging the bump triggers publication automatically. Stable versions use `latest`; prereleases such as `0.2.0-rc.1` use `next`.

From a clean `main` checkout, these commands release the next patch version.

```sh
(cd packages/peer-session && npm version patch --no-git-tag-version)
git add packages/peer-session/package.json
git commit -m "Release peer-session patch"
git push origin main
```

The workflow compares the package version before and after the entire push. On a change, it builds the universal archive with the manifest version, runs the platform and installed-package checks, and publishes the tested Linux archive with GitHub OIDC. A separate job installs that exact version from npm, checks its integrity and runs the counter, durable Iroh demo and admission trace. Tag pushes and manual runs can still build release evidence. Ordinary development archives retain their Git suffix.

## Maintaining the Pages deployment

The public site is served from the root of the dedicated `gh-pages` branch. Generate the site with `pnpm demo:build`. The build emits the HTML, browser JS and WASM, demo recording and transcript, benchmark observations, starter source, and third-party notices. To re-record the film, run the playground locally and pass its URL to `node examples/playground/record.mjs` (requires Chromium from Playwright and ffmpeg with libx264).

In a fresh worktree of the current remote Pages branch, copy the contents of `artifacts/playground/` into the root and retain `.nojekyll` and versioned files under `downloads/`. Inspect the staged paths and fast-forward the Pages branch. Keep each download immutable. The initial download is the clean peer-session archive from source `fc33752ed861426f156f10765b92053f03ade035`. After deploying, open the live page, test delivery both ways, and run the tutorial against its public archive URL.

The browser matrix also runs against a deployed project subpath with `CHRONOLOG_PLAYGROUND_URL=https://werg.github.io/chronolog/ pnpm demo:test`. It covers both timestamp winners and delivery orders, policy switching before and after delivery, identical operation IDs, equal timestamps, reset, and a narrow viewport.
