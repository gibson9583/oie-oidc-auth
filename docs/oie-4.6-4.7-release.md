# 1.1.0 release notes

- Plugin version: 1.0.3 → 1.1.0.
- Browser SSO requires OIE web administrator 1.4.0 or newer (Web Support 1.4.0 or newer for the embedded copy). An `oidc:` credential is accepted only under the engine username its token maps to, and `/callback` returns that username. Web administrator 1.3.0 and older submit a placeholder and are refused.
- Upgrade order: update the web administrator (or Web Support) first, then this extension. Web administrator 1.4.0 also signs in against 1.0.3.
- Direct JWT sign-in is off by default. Enable it for RFC 9068 bearer access tokens with an explicit access-token type and a client identifier. See [JWT access tokens](../README.md#jwt-access-tokens) for the provider and engine settings.
- Replay protection checks expiry while recording first use. After restart, direct JWTs must have an issue time strictly later than plugin startup plus 60 seconds, even if clock tolerance changed. With synchronized clocks, obtain a fresh direct token after the first minute. Browser tickets work immediately.
- Numeric policy settings accept surrounding whitespace in operator overrides, including `jwt.max-lifetime-seconds` when direct sign-in is off.
- Engine support is unchanged: OIE 4.6.0 and 4.7.0.

On stock OIE 4.6.0 and 4.7.0, upgrading a Derby-backed 1.0.3 installation preserved the policy and the engine user. Both engines completed the Keycloak 26.5.7 authorization-code flow, redeemed a browser ticket, and signed in the same user with a direct access token after opt-in.

For upgrades from an unreleased build that accepted direct JWTs with more than 60 seconds of future issue-time tolerance, switch to a new dedicated audience or keep direct sign-in off until all grants accepted by that build have expired beyond the verifier's 60-second expiration tolerance. Released 1.0.3 supported browser tickets only.

Publish Web Administrator 1.4.0 and the matching embedded Web Support release first. Verify browser SSO through both published clients before releasing this extension.

# 1.0.3 release preparation

- Plugin version: 1.0.2 → 1.0.3.
- Declared engine support is limited to OIE 4.6.0 and 4.7.0, in every supplied engine descriptor.
- Compile-time engine baseline: 4.6.0. Compilation and declared runtime support are separate.
- Catalog engine bounds: 4.6.0 through 4.7.0, inclusive. Publishing workflows retain both bounds from the tagged manifest.
- Maven, engine descriptor, catalog, and Web Administrator package versions are synchronized where supplied. Web Administrator API requirements are independent of engine release numbers and remain unchanged.

This is release preparation. Runtime compatibility on the final OIE 4.7.0 tag is pending. Before publishing, build one ZIP and test that exact ZIP on each declared engine: installation, restart/loading, functionality, permissions/error paths, and upgrade from 1.0.2. Include Swing/Web Administrator and source/destination surfaces where supplied. Retain existing database and cluster upgrade instructions.
