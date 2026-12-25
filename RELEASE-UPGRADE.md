# Study sync and AI upgrade: release notes

These changes are local until both repositories are reviewed and released. They
create new MongoDB collections when used; they do not rewrite the existing
collections. Take a restorable database backup and verify the restore procedure
before release. Do not put secrets in Git, logs, or this document.

## Before release

- Confirm the Render service uses Node 20.3 or newer (the backend uses
  `AbortSignal.any`). Keep the existing MongoDB connection, authentication, and
  Gemini settings, including `ALLOW_SERVER_GEMINI_KEY=true` if server-side
  Gemini is intended. Runtime environment settings take precedence over `.env`.
- `TRUST_PROXY_HOPS` defaults to `0`, so all users behind a proxy may share an
  IP limit. Determine the actual trusted Render proxy chain and whether direct
  access can bypass it before selecting a value from 0 through 5. A wrong value
  can allow spoofed client IPs; do not guess or use unconditional proxy trust.
- Defaults: 100 authentication attempts/IP/minute, 30/account/15 minutes,
  12 AI requests/account/minute, 600 AI requests/IP/minute, and 8 concurrent AI
  requests shared by MongoDB. Adjust the documented environment variables in
  `lib/requestLimits.js` and `lib/aiConcurrencyLease.js` only after checking
  expected traffic. MongoDB availability is required for authentication,
  study sync, and production AI limits; failure returns an error, not an
  in-memory production fallback.
- Confirm the MongoDB user has access to create and use the new collections
  and indexes. The snapshot and original browser data are retained, but the
  automatic import associates old shared browser data with the **next account
  that signs in**. On a shared browser, sign in with the intended account
  first. Each browser's original `cgl_state` remains locally available; legacy
  API-key cleanup is an existing exception. Browsers without Web Locks cannot
  automatically claim old data and will fail safely.
- Sync accepts snapshots up to 4 MiB and retains at most 20 immutable backup
  snapshots per account. Conflicts require choosing a copy; the other is backed
  up before replacement. A full backup quota prevents another conflict
  resolution until an administrative retention solution is designed. Some
  overlapping legacy goal/topic values remain in the downloadable backup
  rather than the active merged view. Local drafts and exports are readable by
  other users of the same browser profile; protect that profile and exports.
- Lease timing uses each application server's clock. Keep clocks synchronized;
  event-loop stalls, clock skew and provider cancellation delays limit the
  strength of the concurrency bound under failures or partitions.

## Release and verification

1. Run `npm test` in each repository and `npm run build` in the frontend. The
   build script replaces its output directory: use a separate `BUILD_PATH` for
   a local check if the existing build needs to be preserved.
2. Review both Git diffs, including new files, and release the backend first to
   its Render-connected `main` branch. Wait for deployment and confirm database
   connectivity and authentication before releasing the frontend. Existing
   environment values are configured on Render, never in the repository.
3. Release the frontend to its Netlify-connected `main` branch. Netlify runs
   `npm run build` and publishes `build`; `netlify.toml` supplies CSP and
   Permissions-Policy. Confirm its allowed backend origin matches the service.
4. In a designated test account and browser, export existing data first. Sign
   in and confirm the intended account receives the existing browser data.
   Test history, bookmarks, goals and chats on a second device; make competing
   edits on both devices and confirm conflict resolution and backup download.
   Check sign-out/account isolation and offline retry. Do not use real accounts
   or data for destructive conflict tests.
5. Test AI, quizzes, keyboard navigation, and narrow mobile screens. Check
   browser console for CSP failures and verify response timing. Test safe 429
   and unavailable behavior in a non-production environment. Monitor Render
   and Netlify without logging credentials, tokens, prompts or private data.

If deployment fails, roll back the frontend and backend releases separately
using the hosting providers' prior builds. Do not delete the new MongoDB
collections or browser data during rollback; assess any newer sync data before
using an older frontend, which does not understand the new sync model.
