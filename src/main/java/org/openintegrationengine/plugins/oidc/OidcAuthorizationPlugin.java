/*
 * OIE OIDC Authentication — engine-side OIDC login plugin.
 *
 * Published under the terms of the Mozilla Public License 2.0.
 */

package org.openintegrationengine.plugins.oidc;

import java.io.IOException;
import java.util.HashMap;
import java.util.Map;
import java.util.Properties;
import java.util.function.Supplier;

import org.apache.ibatis.session.SqlSession;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import com.mirth.connect.client.core.ControllerException;
import com.mirth.connect.client.core.api.util.OperationUtil;
import com.mirth.connect.model.ExtensionPermission;
import com.mirth.connect.model.LoginStatus;
import com.mirth.connect.model.LoginStatus.Status;
import com.mirth.connect.model.User;
import com.mirth.connect.plugins.AuthorizationPlugin;
import com.mirth.connect.plugins.ServicePlugin;
import com.mirth.connect.server.controllers.ConfigurationController;
import com.mirth.connect.server.controllers.UserController;
import com.mirth.connect.server.util.SqlConfig;
import com.mirth.connect.server.util.StatementLock;
import com.nimbusds.jwt.JWTClaimsSet;

/**
 * The engine half of the web administrator's OpenID Connect sign-in. The
 * engine runs the browser-facing flow itself ({@link OidcFlow}); its callback
 * validates the ID token, nonce included, and issues a one-time ticket along
 * with the engine username the token maps to. The web client redeems the
 * ticket through the engine's ordinary login as
 * {@code username=<that username>, password=oidc:ticket:<id>}. This plugin
 * turns the ticket back into the validated token, maps claims to an engine
 * identity, refuses unless the submitted username is exactly that identity,
 * JIT-provisions when configured, syncs the RBAC role, and answers with the
 * derived username so the session — and every audited event — belongs to the
 * real named user.
 * A JWT access token (RFC 9068) the same provider issued for this engine may
 * also be presented directly as {@code password=oidc:jwt:<jwt>}, but only
 * when {@code jwt.enabled} is true. The engine then acts as the token's
 * resource server: the token is checked for the discovery issuer and JWKS
 * like an ID token, but its audience must be {@code jwt.audience}, this
 * engine alone and never the client id, it must carry a {@code jti}, which is
 * spent once, it may live at most {@code jwt.max-lifetime-seconds}, and its
 * {@code client_id} must be listed when {@code jwt.allowed-clients} is set.
 * Only explicitly typed bearer access tokens can use this password interface.
 * It then follows the same account path. Anything else presented as an
 * {@code oidc:} password, including a raw ID token and a {@code jwt:}
 * credential while the flag is off, is refused unread.
 *
 * <p>Contract: an {@code oidc:}-prefixed password NEVER returns null — a
 * failed SSO assertion must not degrade into a password guess. It succeeds
 * only when the submitted username equals the mapped username exactly, for
 * both {@code ticket:} and {@code jwt:}. The engine's HTTP Basic login runs
 * the request as the username it was SENT, not the one this plugin returns,
 * so a ticket presented under another account's name would otherwise act as
 * that account. A placeholder such as {@code oidc} gets no exception: an
 * engine user can carry that name too. An UNPREFIXED password returns null (local auth
 * decides, with the engine's own lockout) unless the account is SSO-managed —
 * bound to a provider subject, not listed in {@code linked-accounts}, while
 * SSO is active — in which case it is refused: that account signs in through
 * the provider only, so removing it there removes its access here.</p>
 *
 * <p>Storage follows the engine's plugin-properties contract: the engine seeds
 * {@link #getDefaultProperties()}, pushes the stored policy into
 * {@link #init(Properties)} and {@link #update(Properties)}, and a save writes
 * the slot and applies in the same step, so nothing reads the database on a
 * request thread. The client secret is sealed with the engine's key before it
 * is stored ({@link SecretCipher}), so the slot's raw views show ciphertext.</p>
 */
public final class OidcAuthorizationPlugin implements AuthorizationPlugin, ServicePlugin {

    public static final String PLUGIN_POINT = "OIDC Authentication";
    static final String CREDENTIAL_PREFIX = "oidc:";
    static final String TICKET_PREFIX = "ticket:";
    static final String JWT_PREFIX = "jwt:";
    static final String SSO_MANAGED_MESSAGE = "This account signs in through SSO.";

    private static final Logger log = LogManager.getLogger(OidcAuthorizationPlugin.class);

    /** Where a save goes: the engine's per-plugin properties slot. */
    interface PolicySlot {
        void save(Properties policy) throws Exception;
    }

    /** The engine's lock against a Configuration table compress running during a write. */
    private static final String CONFIGURATION_LOCK = "Configuration.vacuumConfigurationTable";

    /** The live instance, so the admin servlet can apply a saved policy. */
    static volatile OidcAuthorizationPlugin instance;

    private final Supplier<SecretCipher> cipherSupplier;
    private final PolicySlot slot;
    private volatile SecretCipher cipher;
    /** One publication for settings, token validation, identity mapping and provisioning. */
    record Policy(Properties stored, OidcConfig config, OidcTokenValidator validator, String error) {
        static final Policy EMPTY = new Policy(new Properties(), null, null, null);

        String cachedIssuer() {
            return validator == null ? null : validator.cachedIssuer();
        }
    }

    private volatile Policy policy = Policy.EMPTY;
    private final ReplayCache replays;
    private long startedAt = System.currentTimeMillis();
    /** Validated tokens waiting to be redeemed through the engine's own login. */
    private final LoginTicketStore tickets = new LoginTicketStore();
    private final ClaimsMapper mapper = new ClaimsMapper();
    private final RbacRoleAssigner roles = new RbacRoleAssigner();
    /** The engine's user directory; replaceable so tests need no running engine. */
    private volatile Supplier<UserController> users = UserController::getInstance;

    public OidcAuthorizationPlugin() {
        // Both resolved on use, not here: the engine constructs plugins before
        // its controllers are necessarily ready.
        this(() -> SecretCipher.Engine.of(ConfigurationController.getInstance()), OidcAuthorizationPlugin::saveToEngine);
    }

    /**
     * Writes the policy on the engine's write database in one transaction.
     * The engine's setPluginProperties commits each key on its own and logs a
     * failed write without throwing, so a failed save could keep some new keys.
     */
    private static void saveToEngine(Properties policy) {
        StatementLock lock = StatementLock.getInstance(CONFIGURATION_LOCK);
        lock.readLock();
        try {
            SqlSession session = SqlConfig.getInstance().getSqlSessionManager().openSession(false);
            try {
                replaceGroup(session, policy);
            } finally {
                session.close();
            }
        } finally {
            lock.readUnlock();
        }
    }

    /** Replaces the plugin's property group and commits. A failure leaves the session uncommitted. */
    static void replaceGroup(SqlSession session, Properties policy) {
        Map<String, Object> group = new HashMap<>();
        group.put("category", PLUGIN_POINT);
        session.delete("Configuration.deleteProperty", group);
        for (String name : policy.stringPropertyNames()) {
            Map<String, Object> row = new HashMap<>();
            row.put("category", PLUGIN_POINT);
            row.put("name", name);
            row.put("value", policy.getProperty(name));
            session.insert("Configuration.insertProperty", row);
        }
        session.commit();
    }

    /** Test seam: a cipher and a slot that need no engine. */
    OidcAuthorizationPlugin(Supplier<SecretCipher> cipher, PolicySlot slot) {
        this(cipher, slot, new ReplayCache());
    }

    OidcAuthorizationPlugin(Supplier<SecretCipher> cipher, PolicySlot slot, ReplayCache replays) {
        this.replays = replays;
        this.cipherSupplier = cipher;
        this.slot = slot;
    }

    private SecretCipher cipher() {
        SecretCipher current = cipher;
        if (current == null) {
            current = cipherSupplier.get();
            cipher = current;
        }
        return current;
    }

    @Override
    public String getPluginPointName() {
        return PLUGIN_POINT;
    }

    @Override
    public void init(Properties stored) {
        apply(stored);
    }

    @Override
    public void update(Properties stored) {
        apply(stored);
    }

    @Override
    public void start() {
        // Configuration arrived via init(); nothing to re-read.
    }

    @Override
    public void stop() {
        tickets.clear();
    }

    static Policy currentPolicy() {
        OidcAuthorizationPlugin current = instance;
        return current == null ? Policy.EMPTY : current.policy;
    }

    Policy policy() {
        return policy;
    }

    @Override
    public Properties getDefaultProperties() {
        // The engine seeds these into the property store on first install and
        // merges newly added keys on upgrade — the native settings lifecycle.
        return OidcConfigLoader.defaults();
    }

    @Override
    public ExtensionPermission[] getExtensionPermissions() {
        return new ExtensionPermission[] { new ExtensionPermission(PLUGIN_POINT,
                OidcAdminServletInterface.PERMISSION_MANAGE,
                "Allows viewing, testing, and changing OIDC authentication policy.",
                OperationUtil.getOperationNamesForPermission(OidcAdminServletInterface.PERMISSION_MANAGE,
                        OidcAdminServletInterface.class),
                new String[] { "settings_OIDC Authentication/doSave" }) };
    }

    /**
     * Persists the policy and applies it in one step. Secrets are sealed with
     * the engine's key first, so what reaches the slot — and every raw view of
     * it — is ciphertext; the sealed properties themselves become the active
     * configuration only after the write commits.
     */
    synchronized void persistAndApply(Properties changes) throws IOException {
        Properties sealed;
        try {
            sealed = cipher().sealAll(changes);
        } catch (Exception e) {
            throw new IOException("Could not encrypt the client secret with the engine's key: " + e.getMessage(), e);
        }
        // Prepare exactly the effective policy we will publish. Pins can satisfy
        // a required setting, and a sealed secret may fail to decrypt.
        Policy candidate = prepare(sealed);
        try {
            slot.save(sealed);
        } catch (Exception e) {
            throw new IOException("Could not save the OIDC policy to the engine database: " + e.getMessage(), e);
        }
        publish(candidate);
    }

    /** Capture the latest stored values and merge the PUT while holding the writer lock. */
    synchronized void saveConfiguration(String body) throws Exception {
        persistAndApply(OidcAdminServlet.merge(policy.stored(), body));
    }

    private Policy prepare(Properties stored) {
        Properties effective = OidcConfigLoader.withOverrides(stored);
        OidcConfig config = OidcConfig.from(cipher().openAll(effective, OidcConfigLoader.pinned()));
        OidcTokenValidator validator = config.enabled() ? new OidcTokenValidator(config, new DiscoveryClient()) : null;
        return new Policy(stored, config, validator, null);
    }

    /** Engine-pushed settings already exist in the store. Invalid settings fail closed. */
    private synchronized void apply(Properties stored) {
        Properties snapshot = new Properties();
        if (stored != null) {
            snapshot.putAll(stored);
        }
        Policy next;
        try {
            next = prepare(snapshot);
        } catch (Exception e) {
            next = new Policy(snapshot, null, null, e.getMessage() != null ? e.getMessage() : e.toString());
        }
        publish(next);
        instance = this;
    }

    private void publish(Policy next) {
        policy = next;
        OidcConfig config = next.config();
        if (next.error() != null) {
            log.warn("OIDC authentication is not configured: {}", next.error());
        } else if (killSwitchActive()) {
            log.warn("OIDC authentication is switched off by the operator override");
        } else if (!config.enabled()) {
            log.debug("OIDC authentication is disabled");
        } else {
            log.debug("OIDC authentication is active for {} (client {}). JIT provisioning {}; role sync {}.",
                    config.discoveryUrl(), config.clientId(), config.jitEnabled(), config.rolesSync());
            if (config.jitEnabled() && !RbacRoleAssigner.isInstalled()) {
                log.warn("OIDC JIT provisioning is on without RBAC. Every user this plugin provisions will have administrative access.");
            }
        }
    }

    /**
     * Whether the emergency switch is on. Static so the servlet can report it:
     * the switch is checked per login, but a login screen that keeps offering
     * SSO while every attempt is refused is the wrong way to find that out.
     */
    static boolean killSwitchActive() {
        return Boolean.getBoolean("org.openintegrationengine.oidc.disabled")
                || "true".equalsIgnoreCase(System.getenv("OIE_OIDC_DISABLED"));
    }

    /** Test seam: inject a policy without touching the slot. */
    void configure(OidcConfig config, OidcTokenValidator validator) {
        policy = new Policy(policy.stored(), config, validator, null);
    }

    /** Test seam: a policy plus a user directory, so no engine is needed. */
    void configure(OidcConfig config, OidcTokenValidator validator, UserController users) {
        configure(config, validator);
        this.users = () -> users;
    }

    /** Test seam: the store the callback issues tickets into. */
    LoginTicketStore tickets() {
        return tickets;
    }

    /** Test seam: when this instance's replay memory began. */
    void startedAt(long millis) {
        this.startedAt = millis;
    }

    private boolean couldHaveBeenSpentBeforeStartup(JWTClaimsSet claims) {
        long cutoff = Math.addExact(startedAt, OidcTokenValidator.MAX_DIRECT_ISSUE_TIME_LEAD.toMillis());
        return claims.getIssueTime().getTime() <= cutoff;
    }

    private boolean disabled() {
        return killSwitchActive();
    }

    @Override
    public LoginStatus authorizeUser(String username, String password) throws ControllerException {
        Policy snapshot = policy;
        OidcConfig config = snapshot.config();
        if (password == null || !password.startsWith(CREDENTIAL_PREFIX)) {
            // Not ours — local auth decides, with its own lockout — unless the
            // account belongs to the provider.
            return ssoManaged(username, config) ? fail(SSO_MANAGED_MESSAGE) : null;
        }
        if (disabled() || config == null || !config.enabled()) {
            return fail("SSO is disabled on this engine.");
        }
        try {
            String credential = password.substring(CREDENTIAL_PREFIX.length());
            String token;
            boolean direct = credential.startsWith(JWT_PREFIX);
            if (direct) {
                // Off unless the policy opts in. Refused unread, same as a bare
                // ID token: this presentation never went through /start and has
                // no nonce, so it is not a default.
                if (!config.jwtEnabled()) {
                    return fail("SSO sign-in was rejected.");
                }
                // A JWT access token the configured provider issued for this engine.
                token = credential.substring(JWT_PREFIX.length());
                if (token.isEmpty()) {
                    return fail("SSO sign-in was rejected.");
                }
            } else if (credential.startsWith(TICKET_PREFIX)) {
                LoginTicketStore.Ticket ticket =
                        tickets.redeem(credential.substring(TICKET_PREFIX.length()), System.currentTimeMillis());
                if (ticket == null) {
                    return fail("SSO sign-in expired or was already used. Try again.");
                }
                // The token behind the ticket passed validation, nonce included, in
                // the callback that issued it. Checking it again costs one cached
                // signature verification and catches a token that expired during
                // the minute a ticket may wait.
                token = ticket.token();
            } else {
                // A bare ID token — out of a provider's debug log, from another
                // application sharing the client — carries no nonce for an attempt
                // this engine made. Refused unread, so there is nothing here for
                // a guess to exercise. The jwt: prefix is the explicit presentation.
                return fail("SSO sign-in was rejected.");
            }
            OidcTokenValidator validator = snapshot.validator();
            JWTClaimsSet claims = direct ? validator.validateAccessToken(token) : validator.validate(token);
            // A previous instance could accept a fast provider's iat up to and including
            // this limit, even if this instance has a smaller configured tolerance.
            if (direct && couldHaveBeenSpentBeforeStartup(claims)) {
                log.debug("OIDC login rejected: the jwt: token could have been used before this instance started");
                return fail("SSO sign-in was rejected.");
            }
            // Recorded only after validation, so garbage cannot fill the cache.
            // An access token by its jti; an ID token by its signed content.
            long acceptedUntil = OidcTokenValidator.acceptedUntilMillis(claims, config);
            boolean firstUse = direct
                    ? replays.claimId(claims.getIssuer(), claims.getJWTID(), acceptedUntil,
                            OidcTokenValidator.replayRetentionUntilMillis(claims))
                    : replays.claim(token, acceptedUntil);
            if (!firstUse) {
                return fail("SSO assertion was already used.");
            }

            ClaimsMapper.Identity identity = mapper.map(claims, config);
            // The engine's HTTP Basic path runs the request as the SUBMITTED
            // name, not the one returned below (see the class javadoc), so it
            // must be the token's user, exactly. Checked before provisioning.
            if (!identity.username().equals(username)) {
                log.warn("OIDC login rejected: the submitted username does not match the token's user '{}'",
                        identity.username());
                return fail("SSO sign-in was rejected.");
            }
            UserProvisioner.Result provisioned = new UserProvisioner(users.get()).provision(identity, config);
            roles.assign(provisioned.user().getId(), provisioned.created(), identity, config);
            // The engine's own event log records every login; this is for a
            // debugger, not an operator's log.
            log.debug("OIDC login accepted for user '{}'", identity.username());
            return new LoginStatus(Status.SUCCESS, null, identity.username());
        } catch (Throwable e) {
            // Throwable, not Exception. The contract above is that an oidc:
            // assertion NEVER falls out of this method — it fails closed, with a
            // status. An Error does not respect `catch (Exception)`: a
            // LinkageError from a half-installed dependency, raised while
            // resolving the user controller, would propagate into the engine's
            // login path instead of being refused here. Fail closed on anything.
            log.warn("OIDC login rejected: {}", e.toString());
            return fail("SSO sign-in was rejected.");
        }
    }

    /**
     * Whether a local-password sign-in for this username must be refused
     * because the account belongs to the identity provider: bound to a subject
     * on an earlier SSO sign-in and not named in {@code linked-accounts}. Only
     * while SSO is active — with it off, or the emergency switch thrown,
     * the local password is the only way in and must keep working; that is
     * what the switch is for. Accounts in {@code linked-accounts} keep both
     * routes by the operator's explicit decision. Without this, anyone who
     * could set an engine password for a JIT-created account — the user
     * themselves, through their own profile — kept a way in after the
     * provider removed them. A lookup that fails answers "not managed": a
     * database hiccup inside an authorization plugin must not lock the
     * administrator out of the engine.
     */
    private boolean ssoManaged(String username, OidcConfig active) {
        if (username == null || disabled() || active == null || !active.enabled()
                || active.linkedAccounts().containsKey(username)) {
            return false;
        }
        try {
            UserController directory = users.get();
            User user = directory.getUser(null, username);
            if (user == null) {
                return false;
            }
            String bound = directory.getUserPreference(user.getId(), UserProvisioner.BINDING);
            return bound != null && !bound.isBlank();
        } catch (Throwable e) {
            log.warn("OIDC could not check whether '{}' is an SSO-managed account; local sign-in proceeds: {}",
                    username, e.toString());
            return false;
        }
    }

    private LoginStatus fail(String message) {
        return new LoginStatus(Status.FAIL, message);
    }

}
