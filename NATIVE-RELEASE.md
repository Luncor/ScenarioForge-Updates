# Native release pipeline

Current published native release: [0.8.12](https://github.com/Luncor/ScenarioForge-Updates/releases/tag/native-v0.8.12). Native automatic checksum distribution (0.8.2 onward) uses exact private application/editor revisions, source-pinned runtime, Windows validation, package checks and SHA-256 verification. Trust is GitHub HTTPS/account/workflow, not independent publisher signature or Authenticode.

Use `.github/workflows/native-automatic-release.yml` with exact source/version pins and prior immutable manifest digest. Publication requires the explicit `[native-publish-approved]` commit marker and successful checks. Never upload private source, credentials or user data. Versioned release assets remain immutable; stable manifest is updated after verification. Existing native installations use in-app updates; WPF migration uses the native Installer.

After the native checksum version and stable manifest have been verified, the publisher promotes the versioned native release to GitHub Latest and verifies the label. Feed-only releases never receive Latest. WPF 0.7.24 is historical; its legacy Latest-based updater is retired. Preserve the separate historical signed channel and Classic. Do not silently downgrade signed clients. No new signing credentials required for checksum channel.

[Historical signing and release orchestration notes](docs/archive/2026-12-20/NATIVE-RELEASE.md).
