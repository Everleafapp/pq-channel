# Security

Please report vulnerabilities to **leaf@everleaf-app.xyz**. Do not open a public issue for a vulnerability.

Status: **beta, not audited.** The primitives come from the `@noble` libraries (independently audited; see their own
notes for which versions an audit covers). The protocol in [docs/PROTOCOL.md](docs/PROTOCOL.md) and this code are
new.

What matters most when you use it:

- A secret key is a 32-byte seed. Store it in the platform keystore (Keychain, Android Keystore, or a
  non-extractable store in the browser). Anyone with the seed can open every box sent to that key.
- Use `context` (and `binding` for notes, `cardId` for cards) every time, so a box can't be shown as something else.
- In pairing, only accept after the user has compared the 6-digit check numbers on both screens.
- A sealed box does not say who sent it. Use a signed box when that matters.
- Dependencies are pinned to exact versions. Review any upgrade of `@noble/*` before you take it.
