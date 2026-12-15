# Guide for contributors and coding agents

Much of meshbox's code is written with the help of coding agents. These rules exist so
that mistakes are caught by automation and review, not by users. Read this file fully before
any change. It applies equally to humans and agents.

## 1. Roles and decisions

- The **project lead** owns the architecture and all decisions. Other contributors (and their
  agents) implement within the accepted architecture; they do not change it on their own.
- **Binding decisions** live in two places:
  1. `docs/adr/` — accepted Architecture Decision Records. A decision changes only through a
     new ADR, never by silently editing an old one.
  2. GitHub issues labelled `decision` or `requirement`, written by the project lead. They are
     binding from the moment they are posted, until they are folded into an ADR or spec.
- **Before starting any task** read the open `decision` / `requirement` issues and the ADR
  index (`docs/adr/README.md`). Newer decisions override older ones and override anything an
  agent "remembers" from earlier sessions.
- **When something is unclear or seems wrong**, do not guess and do not redesign: open (or
  comment on) an issue labelled `question` and wait for the project lead's answer. Proposals
  are welcome as issues or draft ADRs; they take effect only after the project lead accepts them.

## 2. Language

Everything in the repository is English: code, identifiers, comments, commit messages,
documentation, issues and pull requests.

## 3. Sources of truth (in this order)

1. `docs/adr/` and `decision` / `requirement` issues — accepted decisions.
2. `docs/ENGINE.md`, `README.md`, and the parity matrix `PARITY.md` (once it exists).
3. The GitHub issue you are working on: scope and acceptance criteria.

## 4. Workflow

1. Work on a GitHub issue. If there is none, open one first and get it accepted.
2. **Conformance before code.** For a protocol or transport feature, write the conformance test
   (against the pinned Xray and meshbox ↔ meshbox) before the implementation.
3. Implement in small packages with narrow interfaces.
4. Run the tests of the packages you touched; run `make check` before opening a pull request.
5. Commit with the convention from `CONTRIBUTING.md` (`<scope>: <summary>`, `Refs: #<issue>`).
   One commit = one logical step.
6. Open a pull request that references the issue. The project lead reviews and merges.

## 5. Hard rules

- **Never commit private data**: server addresses, credentials, keys, hosting details,
  personal data. Examples use documentation ranges (192.0.2.0/24, 198.51.100.0/24,
  2001:db8::/32) and obviously fake keys. The pre-commit hook and `make secrets` scan for
  secrets.
- **Module boundary.** meshbox never imports MeshVPN control-plane code; the API used by the
  node daemon (`meshbox/server.go`) is the integration surface — changing it needs the project
  lead's approval (ADR-0029).
- **Patches.** Changes to the vendored sing-box-lx / sing-quic are kept as a patch series in
  `patches/`, applied by `third_party/fetch.sh`, one concern per patch with a README, so
  upstream ports stay reproducible. Prefer new packages registered through sing-box registries
  over patches. Do not copy Xray source code (MPL-2.0); reimplement from protocol behaviour.
- No new dependencies without a reason written in the commit body. Prefer the standard library.
- Never run tests or tools against servers you do not own or operate.

## 6. Verification

Every feature needs: interoperability tests against the pinned Xray in both directions
(`make test-xray`), meshbox ↔ meshbox tests, `-race` clean runs, and fuzz targets for new
wire-format parsers.

## 7. Useful commands

```sh
make check            # everything CI runs
make check-quick      # the same with -short
make test-xray        # conformance tests against the pinned Xray
make test-profiles    # build and test every build profile
make hooks            # enable the git hooks once per clone
```
