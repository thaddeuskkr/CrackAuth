package dev.tkkr.crackauth.velocity.web;

import com.yubico.webauthn.*;
import com.yubico.webauthn.data.*;
import com.yubico.webauthn.exception.AssertionFailedException;
import com.yubico.webauthn.exception.RegistrationFailedException;
import dev.tkkr.crackauth.velocity.security.InviteTokens;
import dev.tkkr.crackauth.velocity.storage.*;
import dev.tkkr.crackauth.velocity.web.WebAccounts.Outcome;

import java.io.IOException;
import java.net.URI;
import java.util.*;
import java.util.stream.Collectors;

/** Server-side WebAuthn challenges. Never accept an origin or a relying party ID supplied by a client. */
final class Passkeys {
    private static final long TIMEOUT = 120_000;
    private final Map<String, Challenge> pending = new HashMap<>();
    private final AccountStore store;

    private record Challenge(String origin, long expires, long session, long owner, long version, String label,
                             PublicKeyCredentialCreationOptions registration, AssertionRequest assertion) {}

    Passkeys(AccountStore store) {
        this.store = store;
    }

    static boolean supported(String origin) {
        try {
            URI uri = URI.create(origin);
            String host = uri.getHost();
            return host != null && !host.contains(":") && !host.matches("[0-9.]+")
                    && ("https".equals(uri.getScheme()) || ("http".equals(uri.getScheme()) && host.equalsIgnoreCase("localhost")))
                    && uri.getRawUserInfo() == null && uri.getRawPath().isEmpty()
                    && uri.getRawQuery() == null && uri.getRawFragment() == null;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    // Browsers lowercase hostnames and omit default ports from clientDataJSON.
    static String browserOrigin(String origin) {
        URI uri = URI.create(origin);
        int port = uri.getPort();
        int standard = uri.getScheme().equals("https") ? 443 : 80;
        return uri.getScheme() + "://" + uri.getHost().toLowerCase(Locale.ROOT)
                + (port < 0 || port == standard ? "" : ":" + port);
    }

    private static RelyingParty party(String origin, List<Credentials.Key> keys) {
        return RelyingParty.builder().identity(RelyingPartyIdentity.builder()
                        .id(URI.create(origin).getHost().toLowerCase(Locale.ROOT)).name("CrackAuth").build())
                .credentialRepository(new Repository(keys)).origins(Set.of(browserOrigin(origin))).build();
    }

    // Registration sees the owner's keys only. For a discoverable assertion we load just the returned ID.
    // The database enforces global uniqueness, including concurrent registrations by different owners.
    private record Repository(List<Credentials.Key> keys) implements CredentialRepository {
        public Set<PublicKeyCredentialDescriptor> getCredentialIdsForUsername(String username) {
            return keys.stream().map(k -> PublicKeyCredentialDescriptor.builder().id(new ByteArray(k.id())).build())
                    .collect(Collectors.toSet());
        }

        public Optional<ByteArray> getUserHandleForUsername(String name) {
            return keys.stream().filter(k -> Long.toString(k.accountId()).equals(name))
                    .map(k -> new ByteArray(k.handle())).findFirst();
        }

        public Optional<String> getUsernameForUserHandle(ByteArray handle) {
            return keys.stream().filter(k -> handle.equals(new ByteArray(k.handle())))
                    .map(k -> Long.toString(k.accountId())).findFirst();
        }

        public Optional<RegisteredCredential> lookup(ByteArray id, ByteArray handle) {
            return lookupAll(id).stream().filter(k -> k.getUserHandle().equals(handle)).findFirst();
        }

        public Set<RegisteredCredential> lookupAll(ByteArray id) {
            return keys.stream().filter(k -> id.equals(new ByteArray(k.id())))
                    .map(k -> RegisteredCredential.builder().credentialId(id).userHandle(new ByteArray(k.handle()))
                            .publicKeyCose(new ByteArray(k.cose())).signatureCount(k.counter()).build())
                    .collect(Collectors.toSet());
        }
    }

    private synchronized Outcome save(Challenge challenge, String json, long now) {
        pending.values().removeIf(entry -> entry.expires <= now);
        if (pending.size() >= 2048) return Outcome.error(429, "Too many pending requests. Try again shortly.");
        String id = InviteTokens.generate();
        pending.put(id, challenge);
        return Outcome.ok("Continue with your passkey.", Map.of("request", id, "options", json));
    }

    private synchronized Challenge take(String id, String origin, long now) {
        Challenge entry = pending.remove(id);
        return entry != null && entry.expires > now && entry.origin.equals(origin) ? entry : null;
    }

    Outcome enroll(WebSession session, String label, String origin, long now) throws StoreException {
        if (!supported(origin)) return Outcome.error("Passkeys need a secure website.");
        if (label == null || label.isBlank() || label.length() > 64) return Outcome.error("Give the passkey a short name.");
        Account account = session.account();
        List<Credentials.Key> keys = store.credentials().keys(account.id());
        if (keys.size() >= 10) return Outcome.error("Remove a passkey before adding another.");
        byte[] handle = keys.isEmpty() ? Base64.getUrlDecoder().decode(InviteTokens.generate()) : keys.getFirst().handle();
        var request = party(origin, keys).startRegistration(StartRegistrationOptions.builder()
                .user(UserIdentity.builder().name(account.username()).displayName(account.username())
                        .id(new ByteArray(handle)).build())
                .authenticatorSelection(AuthenticatorSelectionCriteria.builder().residentKey(ResidentKeyRequirement.REQUIRED)
                        .userVerification(UserVerificationRequirement.REQUIRED).build()).timeout(TIMEOUT).build());
        try {
            return save(new Challenge(origin, now + TIMEOUT, session.id(), account.id(), account.authVersion(),
                    label.strip(), request, null), request.toCredentialsCreateJson(), now);
        } catch (IOException e) {
            return Outcome.error(503, "Could not start passkey registration.");
        }
    }

    Outcome register(WebSession session, String id, String json, String origin, long now) throws StoreException {
        Challenge c = take(id, origin, now);
        if (session == null || c == null || c.registration == null || session.id() != c.session
                || session.account().id() != c.owner || session.account().authVersion() != c.version) {
            return Outcome.error(409, "Start passkey registration again.");
        }
        try {
            var response = PublicKeyCredential.parseRegistrationResponseJson(json);
            var result = party(origin, store.credentials().keys(c.owner)).finishRegistration(
                    FinishRegistrationOptions.builder().request(c.registration).response(response).build());
            var key = new Credentials.Key(c.owner, result.getKeyId().getId().getBytes(),
                    c.registration.getUser().getId().getBytes(), result.getPublicKeyCose().getBytes(),
                    result.getSignatureCount(), c.label, now, null);
            return store.credentials().add(session, key) ? Outcome.ok("Passkey added.", Map.of())
                    : Outcome.error(409, "Could not add this passkey. Check your session and existing passkeys.");
        } catch (RegistrationFailedException | IOException | RuntimeException e) {
            return Outcome.error("Couldn't verify that passkey. Start again.");
        }
    }

    Outcome begin(String origin, long now) {
        if (!supported(origin)) return Outcome.error("Passkeys need a secure website.");
        var request = party(origin, List.of()).startAssertion(StartAssertionOptions.builder()
                .userVerification(UserVerificationRequirement.REQUIRED).timeout(TIMEOUT).build());
        try {
            return save(new Challenge(origin, now + TIMEOUT, 0, 0, 0, null, null, request),
                    request.toCredentialsGetJson(), now);
        } catch (IOException e) {
            return Outcome.error(503, "Could not start passkey sign-in.");
        }
    }

    Optional<Credentials.Use> verify(String id, String json, String origin, long now) throws StoreException {
        Challenge c = take(id, origin, now);
        if (c == null || c.assertion == null) return Optional.empty();
        try {
            var response = PublicKeyCredential.parseAssertionResponseJson(json);
            var key = store.credentials().find(response.getId().getBytes());
            if (key.isEmpty()) return Optional.empty();
            var result = party(origin, List.of(key.get())).finishAssertion(
                    FinishAssertionOptions.builder().request(c.assertion).response(response).build());
            if (result.isSuccess()) return Optional.of(new Credentials.Use(key.get(), result.getSignatureCount()));
        } catch (AssertionFailedException | IOException | RuntimeException invalid) {
            // Never log client data or credential material.
        }
        return Optional.empty();
    }
}
