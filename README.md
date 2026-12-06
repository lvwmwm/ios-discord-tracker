1. `scripts/track.py` asks ipatool for the latest Discord version.
2. If the version differs from `state.json` (or the workflow is run
   manually with *force*), it downloads the IPA (with retries, Apple's CDN
   occasionally resets large downloads; ipatool resumes from its `.tmp`).
3. It reads `CFBundleVersion` (the build number) from the downloaded IPA.
   If that build is already tracked, it stops.
4. It decrypts with the vendored FairPlay decryptor in `decryptor/`
   (from [EthanArbuckle/fairplay-decrypt](https://github.com/EthanArbuckle/fairplay-decrypt), GPL-3.0).
5. It creates a release tagged `discord-v<version>-b<build>` with both IPAs,
   then commits the updated `state.json` back to the repo.
