# Contributing to Knish.IO Crypto Core

Thank you for helping. Security problems are not reported through issues or pull requests: follow [SECURITY.md](SECURITY.md).

## Build and test

```bash
git submodule update --init
cmake -S . -B build -DKCORE_BUILD_TESTS=ON
cmake --build build -j
ctest --test-dir build --output-on-failure   # selftest, loadtest, exports (+ selftest_noavx2 on x86_64)
cmake --build build --target lint             # clang-tidy, when found
```

`./run-selftest.sh` runs the same build and tests. To build a release package for one target and run its test bundle:

```bash
scripts/build-dist.sh <target> <version> <outdir>
scripts/run-dist-tests.sh <tests-dir>
packaging/check-release-package.sh <stage> <version>
```

The targets and their toolchains are listed in README.md. CI (`.github/workflows/ci.yml` and `build.yml`) also runs `.github/scripts/check-version.sh`, which checks that the declared versions agree.

## Commits and changelog

- Commit subjects follow [Conventional Commits](https://www.conventionalcommits.org/): `type(scope): subject`, for example `fix(mlkem): reject a short ciphertext`.
- Any change a consumer can see (API, behaviour, packaging, platforms, toolchain floors) gets an entry under `## [Unreleased]` in `CHANGELOG.md`.
- Every change must keep the selftest and its vector tests (`ctest`) green.

## Licensing and the Contributor Licence Agreement

This project is dual-licensed: under GPL-3.0-or-later (see `LICENSE`), or under a commercial licence from WishKnish Corp. (see `NOTICE`).

To keep that possible, every contributor signs the WishKnish Contributor Licence Agreement before we merge a pull request. If you contribute as part of your job, your employer signs too. Open an issue or a draft pull request and we will send you the agreement. You keep the copyright in your contribution; the agreement gives WishKnish a licence to it.
