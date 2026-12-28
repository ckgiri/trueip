# Contributing to trueip

`npm install`, then `npm run check` for lint, formatting, types, tests and package checks.

- `src/address.ts` reads and writes addresses and ranges. `src/index.ts` decides which header entry to believe.
- The tests compare random addresses with Node.js, and random requests with proxy-addr.

A release needs a new version in `package.json`, a section in `CHANGELOG.md`, and a tag such as `v1.0.1`. The release workflow publishes to npm.
