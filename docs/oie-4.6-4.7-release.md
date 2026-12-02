# 1.1.0 release notes

- Plugin version: 1.0.3 → 1.1.0.
- Browser SSO requires OIE web administrator 1.4.0 or newer (Web Support 1.4.0 or newer for the embedded copy). An `oidc:` credential is accepted only under the engine username its token maps to, and `/callback` returns that username. Web administrator 1.3.0 and older submit a placeholder and are refused.
- Upgrade order: update the web administrator (or Web Support) first, then this extension. Web administrator 1.4.0 also signs in against 1.0.3.
- New, off by default: JWT authorization grants (`oidc:jwt:<jwt>`), configured with `jwt.enabled`, `jwt.audience`, `jwt.max-lifetime-seconds` and `jwt.allowed-clients`. See *JWT grants* in the README.
- Replay protection refuses a token presented after its acceptance window, including two logins that race past it.
- Engine support is unchanged: OIE 4.6.0 and 4.7.0.

Runtime compatibility on the final OIE 4.7.0 tag is pending. Before publishing, test the exact ZIP on each declared engine, including upgrade from 1.0.3 and browser SSO with web administrator 1.4.0.

# 1.0.3 release preparation

- Plugin version: 1.0.2 → 1.0.3.
- Declared engine support is limited to OIE 4.6.0 and 4.7.0, in every supplied engine descriptor.
- Compile-time engine baseline: 4.6.0. Compilation and declared runtime support are separate.
- Catalog engine bounds: 4.6.0 through 4.7.0, inclusive. Publishing workflows retain both bounds from the tagged manifest.
- Maven, engine descriptor, catalog, and Web Administrator package versions are synchronized where supplied. Web Administrator API requirements are independent of engine release numbers and remain unchanged.

This is release preparation. Runtime compatibility on the final OIE 4.7.0 tag is pending. Before publishing, build one ZIP and test that exact ZIP on each declared engine: installation, restart/loading, functionality, permissions/error paths, and upgrade from 1.0.2. Include Swing/Web Administrator and source/destination surfaces where supplied. Retain existing database and cluster upgrade instructions.
