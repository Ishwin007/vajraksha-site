# VajrAksha website

Public website for the VajrAksha Android app (a free scam-link checker), served by GitHub Pages:

- `site/privacy-policy.html`: the app's privacy policy.
- `malware-links/v1/<3 hex>.txt`: built daily by `.github/workflows/publish.yml` from [URLhaus](https://urlhaus.abuse.ch/) (abuse.ch).
  - Each line is the SHA-256 fingerprint of one known malware link. No readable links are published.
  - The app fingerprints a link on the phone, downloads only the one small piece for its first 3 characters, and compares on the phone. The link itself is never sent.

The app's source code is kept separately.
