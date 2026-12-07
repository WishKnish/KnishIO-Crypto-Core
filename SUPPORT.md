# Support

## Questions and bug reports

- Bugs and questions: open an issue in this repository on GitHub.
- Security problems: never in a public issue. Follow [SECURITY.md](SECURITY.md).

## Commercial support

WishKnish Corp. offers commercial support for Knish.IO Crypto Core under a support agreement. Write to info@wishknish.com.

## Support policy

- Versions follow [Semantic Versioning](https://semver.org/).
- Before 1.0.0, a minor release may change the API. Every such change is listed in [CHANGELOG.md](CHANGELOG.md).
- Bug fixes and security fixes go to the latest minor release.
- Security fixes also go to the previous minor release, for 12 months after its successor ships.
- We give at least 6 months' notice before we remove a public function, a target platform or a toolchain floor. The notice is a "Deprecated" entry in CHANGELOG.md and a note in the release notes.

## Supported platforms

The supported platforms are the release package targets of Knish.IO Crypto Core:

- `linux-x64-gnu` (glibc 2.17 or later)
- `linux-arm64-gnu` (glibc 2.17 or later)
- `linux-x64-musl`
- `linux-arm64-musl`
- `darwin-universal` (macOS 11.0 or later, arm64 and x86_64)
- `windows-x64` (Windows 10 or later)
- `android-arm64-v8a` (API 31 or later)
- `wasm32` (WASI preview 1)
