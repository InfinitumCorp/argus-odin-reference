# Vendored upstream

## third_party/inf512-v1

- Source repo: `InfinitumCorp/infinitum-crypto`, branch `feat/inf512-v1`
- Upstream commit: `6d7b7751354059ee594cf3635e9cdf07780da371`
- Vendored: `src/format.ts`, `src/node.ts`, `src/web.ts`, `vectors/inf512-v1.json`,
  `README.md`, `SECURITY-ENCRYPTION.md`
- Modification: none to the frozen logic. The only change is the import specifier in
  `node.ts` and `web.ts` (`./format.js` -> `./format.ts`) because this repo executes
  TypeScript directly with Node 26 native type stripping, which does not rewrite
  `.js` specifiers. The envelope format code itself is byte-identical.
- The frozen envelope (`INF5|1|alg|kdf|flags|...`) is the contract; the shared vectors
  in `vectors/inf512-v1.json` must keep passing on every platform.
