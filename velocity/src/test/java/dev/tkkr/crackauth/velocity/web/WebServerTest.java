package dev.tkkr.crackauth.velocity.web;

import dev.tkkr.crackauth.velocity.TestSupport;
import dev.tkkr.crackauth.velocity.config.Settings;
import dev.tkkr.crackauth.velocity.mojang.NameGuard;
import dev.tkkr.crackauth.velocity.security.AddressRange;
import dev.tkkr.crackauth.velocity.security.InviteTokens;
import dev.tkkr.crackauth.velocity.security.Lockouts;
import dev.tkkr.crackauth.velocity.security.PasswordHasher;
import dev.tkkr.crackauth.velocity.storage.SqlAccountStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.slf4j.helpers.NOPLogger;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static dev.tkkr.crackauth.velocity.TestSupport.section;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class WebServerTest {
    private final SqlAccountStore store = TestSupport.store();
    private final PasswordHasher hasher = new PasswordHasher(8192, 1, 1);
    private final HttpClient client = HttpClient.newHttpClient();
    private Settings settings;
    private WebServer server;
    private String base;

    @BeforeEach
    void start() throws Exception {
        startServer(store);
    }

    private void startServer(SqlAccountStore database) throws Exception {
        settings = TestSupport.settings(config -> section(config, "web").put("requests-per-minute", 50));
        server = new WebServer(() -> settings, new WebAccounts(() -> settings, database, hasher,
                new NameGuard(database, new TestSupport.FakePremium()), new Lockouts(5, Duration.ofMinutes(15)),
                Connections.NONE), NOPLogger.NOP_LOGGER);
        int port = server.start(new InetSocketAddress("127.0.0.1", 0));
        base = "http://127.0.0.1:" + port;
    }

    @Test
    void doctorVerifiesThisListenerAndRejectsWrongRoutes() throws Exception {
        settings = TestSupport.settings(config -> section(config, "web").put("public-url", base));
        assertEquals(WebServer.Probe.DIRECT, server.probe().get());
        settings = TestSupport.settings(config -> section(config, "web").put("public-url", base + "/wrong"));
        assertEquals(WebServer.Probe.FAILED, server.probe().get());
        assertEquals(401, get("/api/pending").statusCode());
        assertEquals(401, get("/api/credentials").statusCode());
    }

    @Test
    void accountApiWaitsForMigrationAndRecoversWithoutRestart() throws Exception {
        server.stop();
        var source = new org.h2.jdbcx.JdbcDataSource();
        source.setURL("jdbc:h2:mem:waiting;MODE=MariaDB;DATABASE_TO_LOWER=TRUE");
        try (var waiting = new SqlAccountStore(source, source.getConnection(), "ca_")) {
            startServer(waiting);
            assertEquals(200, get("/api/config").statusCode());
            assertEquals(503, get("/api/session").statusCode());
            assertEquals(503, post("signup", Map.of()).statusCode());
            waiting.migrate();
            assertEquals(401, get("/api/session").statusCode());
        }
    }

    @Test
    void missingAssetNamesAreNotRetained() throws Exception {
        var field = WebServer.class.getDeclaredField("files");
        field.setAccessible(true);
        var files = (Map<?, ?>) field.get(server);
        int cached = files.size();
        for (int i = 0; i < 10; i++) {
            assertEquals(404, get("/assets/missing-" + i + ".js").statusCode());
        }
        assertEquals(cached, files.size());
    }

    @AfterEach
    void stop() {
        server.stop();
    }

    private HttpResponse<String> get(String path) throws Exception {
        return client.send(HttpRequest.newBuilder(URI.create(base + path)).GET().build(),
                HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> post(String endpoint, Map<String, String> body) throws Exception {
        return post(endpoint, body, null);
    }

    private HttpResponse<String> post(String endpoint, Map<String, String> body, String cookie) throws Exception {
        JsonObject json = new JsonObject();
        body.forEach((key, value) -> {
            if (value.equals("true") || value.equals("false")) {
                json.addProperty(key, Boolean.parseBoolean(value));
            } else {
                json.addProperty(key, value);
            }
        });
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(base + "/api/" + endpoint))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(json.toString()));
        if (cookie != null) {
            request.header("Cookie", cookie);
        }
        return client.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> getWithCookie(String path, String cookie) throws Exception {
        return client.send(HttpRequest.newBuilder(URI.create(base + path)).header("Cookie", cookie).GET().build(),
                HttpResponse.BodyHandlers.ofString());
    }

    /** The session cookie a response sets, as name=value. */
    private static String sessionCookie(HttpResponse<String> response) {
        String header = response.headers().firstValue("Set-Cookie").orElseThrow();
        return header.substring(0, header.indexOf(';'));
    }

    private static JsonObject json(HttpResponse<String> response) {
        return JsonParser.parseString(response.body()).getAsJsonObject();
    }

    @Test
    void servesThePageWithStrictHeaders() throws Exception {
        for (String path : List.of("/", "/play", "/invite", "/reset", "/password", "/approve")) {
            HttpResponse<String> response = get(path);
            assertEquals(200, response.statusCode(), path);
            assertTrue(response.body().contains("<div id=\"root\">"), path);
            assertEquals("DENY", response.headers().firstValue("X-Frame-Options").orElse(null));
            String policy = response.headers().firstValue("Content-Security-Policy").orElse("");
            assertTrue(policy.contains("default-src 'none'") && policy.contains("script-src 'self'"), policy);
            assertEquals("no-store", response.headers().firstValue("Cache-Control").orElse(null));
        }
        assertEquals(404, get("/admin").statusCode());
        assertEquals(404, get("/assets/missing.js").statusCode());
        assertEquals(404, get("/assets/../config.yml").statusCode());
        assertEquals(200, get("/favicon.svg").statusCode());
    }

    @Test
    void servesBuiltAssetsForAYear() throws Exception {
        String index = get("/").body();
        int start = index.indexOf("/assets/");
        assertTrue(start > 0, "the page references its assets");
        String asset = index.substring(start, index.indexOf('"', start));
        HttpResponse<String> response = get(asset);
        assertEquals(200, response.statusCode(), asset);
        assertTrue(response.headers().firstValue("Cache-Control").orElse("").contains("immutable"));
    }

    @Test
    void describesTheSiteAndThePasswordPolicy() throws Exception {
        HttpResponse<String> response = get("/api/config");
        assertEquals(200, response.statusCode());
        JsonObject data = json(response).getAsJsonObject("data");
        assertEquals("127.0.0.1", data.get("address").getAsString());
        assertTrue(data.get("requireWebGrant").getAsBoolean());
        assertEquals(10, data.getAsJsonObject("policy").get("minLength").getAsInt());
        assertTrue(data.getAsJsonObject("policy").getAsJsonArray("rules").size() >= 1);
    }

    @Test
    void signsUpWithAnInviteStaysSignedInAndAuthorizesAJoin() throws Exception {
        String token = TestSupport.invite(store, 1, null);

        HttpResponse<String> check = post("invite", Map.of("token", token));
        assertEquals(200, check.statusCode(), check.body());
        assertEquals(1, json(check).getAsJsonObject("data").get("usesLeft").getAsInt());

        HttpResponse<String> signup = post("signup", Map.of("token", token, "username", "Steve",
                "password", "correct horse battery", "remember", "true"));
        assertEquals(200, signup.statusCode(), signup.body());
        String setCookie = signup.headers().firstValue("Set-Cookie").orElseThrow();
        // public-url is https, so the cookie is Secure and __Host- prefixed: no subdomain can set or read it.
        assertTrue(setCookie.startsWith("__Host-crackauth="), setCookie);
        assertTrue(setCookie.contains("; Path=/; HttpOnly; SameSite=Strict; Secure"), setCookie);
        assertTrue(setCookie.contains("Max-Age=2592000") || setCookie.contains("Max-Age=2591999"), setCookie);
        assertFalse(signup.body().contains(setCookie.substring(17, 60)), "the token never appears in the body");
        assertEquals(404, post("invite", Map.of("token", token)).statusCode());

        String cookie = sessionCookie(signup);
        HttpResponse<String> me = getWithCookie("/api/session", cookie);
        assertEquals(200, me.statusCode());
        assertEquals("Steve", json(me).getAsJsonObject("data").get("username").getAsString());

        assertEquals(401, post("play", Map.of()).statusCode());
        HttpResponse<String> play = post("play", Map.of(), cookie);
        assertEquals(200, play.statusCode(), play.body());
        assertEquals("127.0.0.1", json(play).getAsJsonObject("data").get("address").getAsString());

        HttpResponse<String> signOut = post("signout", Map.of(), cookie);
        assertTrue(signOut.headers().firstValue("Set-Cookie").orElseThrow().contains("Max-Age=0"));
        HttpResponse<String> after = getWithCookie("/api/session", cookie);
        assertEquals(401, after.statusCode());
        // The dead cookie is cleared.
        assertTrue(after.headers().firstValue("Set-Cookie").orElseThrow().contains("Max-Age=0"));
    }

    @Test
    void resetLinksArePrivateSingleUseAndDoNotStartASession() throws Exception {
        String old = "correct horse battery";
        String next = "new password for testing";
        long id = TestSupport.account(store, "Steve", hasher.hash(old),
                dev.tkkr.crackauth.velocity.storage.Account.Status.ACTIVE);
        var login = Map.of("username", "Steve", "password", old);
        String cookie = sessionCookie(post("signin", login));
        String token = InviteTokens.generate();
        store.issueReset("steve", InviteTokens.hash(token), Long.MAX_VALUE);
        assertEquals(405, get("/api/reset-password").statusCode());
        assertEquals(410, post("reset-link", Map.of("token", "invalid")).statusCode());
        assertEquals(410, post("reset-link", Map.of("token", TestSupport.invite(store, 1, null))).statusCode());
        var preview = post("reset-link", Map.of("token", token));
        assertEquals("Steve", json(preview).getAsJsonObject("data").get("username").getAsString());
        assertFalse(preview.body().contains(token));
        assertEquals(400, post("reset-password", Map.of("token", token, "password", "short")).statusCode());
        assertEquals(200, getWithCookie("/api/session", cookie).statusCode());
        var request = Map.of("token", token, "password", next);
        var done = post("reset-password", request);
        assertEquals(200, done.statusCode());
        assertTrue(done.headers().firstValue("Set-Cookie").isEmpty());
        assertEquals(401, getWithCookie("/api/session", cookie).statusCode());
        assertEquals(410, post("reset-password", request).statusCode());
        assertEquals(410, post("reset-link", Map.of("token", token)).statusCode());
        assertEquals(401, post("signin", login).statusCode());
        assertEquals(200, post("signin", Map.of("username", "Steve", "password", next)).statusCode());
        var events = store.audit(id, 0, Long.MAX_VALUE, 20);
        assertEquals(1, events.stream().filter(e -> e.action().equals("password-reset")).count());
        assertFalse(events.toString().contains(token));
        assertFalse(events.toString().contains(next));
    }

    @Test
    void sessionsAndHistoryOnlyBelongToTheSignedInAccount() throws Exception {
        assertEquals(401, get("/api/sessions").statusCode());
        assertEquals(401, get("/api/history").statusCode());
        assertEquals(401, post("revoke", Map.of("kind", "browser", "id", "1")).statusCode());
        String password = "correct horse battery";
        String hash = hasher.hash(password);
        var active = dev.tkkr.crackauth.velocity.storage.Account.Status.ACTIVE;
        long id = TestSupport.account(store, "Steve", hash, active);
        TestSupport.account(store, "Alex", hash, active);
        Map<String, String> login = Map.of("username", "Steve", "password", password);
        String first = sessionCookie(post("signin", login));
        String other = sessionCookie(post("signin", login));
        String alex = sessionCookie(post("signin", Map.of("username", "Alex", "password", password)));
        assertEquals(401, post("signin", Map.of("username", "Steve", "password", "mistyped")).statusCode());

        var listing = getWithCookie("/api/sessions", first);
        assertEquals(200, listing.statusCode());
        assertFalse(listing.body().contains("token"));
        assertFalse(listing.body().contains("userAgent"));
        var entries = json(listing).getAsJsonObject("data").getAsJsonArray("entries");
        assertEquals(2, entries.size());
        assertTrue(entries.get(1).getAsJsonObject().get("current").getAsBoolean());
        String target = entries.get(0).getAsJsonObject().get("id").getAsString();
        var revoke = Map.of("kind", "browser", "id", target);
        assertEquals(404, post("revoke", revoke, alex).statusCode());
        assertEquals(200, getWithCookie("/api/session", other).statusCode());
        assertEquals(200, post("revoke", revoke, first).statusCode());
        assertEquals(401, getWithCookie("/api/session", other).statusCode());
        assertEquals(404, post("revoke", revoke, first).statusCode());
        assertEquals(400, post("revoke", Map.of("kind", "browser", "id", "-1"), first).statusCode());
        assertEquals(400, getWithCookie("/api/history?before=0", first).statusCode());

        var events = store.audit(id, 0, Long.MAX_VALUE, 50);
        assertTrue(events.stream().anyMatch(event -> event.action().equals("signin") && event.status() == 401));
        assertTrue(events.stream().anyMatch(event -> event.action().equals("revoke-browser") && event.status() == 200));
        assertFalse(events.toString().contains("mistyped"));
        assertFalse(events.toString().contains(password));
        assertFalse(events.toString().contains(first.split("=")[1]));
        assertTrue(events.stream().noneMatch(event -> event.subject().equals("Alex")));
        String history = getWithCookie("/api/history", first).body();
        assertFalse(history.contains("actor"));
        assertFalse(history.contains("subject"));
        assertTrue(history.contains("revoke-browser"));
        var self = post("revoke", Map.of("kind", "browser", "id",
                entries.get(1).getAsJsonObject().get("id").getAsString()), first);
        assertTrue(self.headers().firstValue("Set-Cookie").orElseThrow().contains("Max-Age=0"));
        assertEquals(401, getWithCookie("/api/history", first).statusCode());
        assertEquals(200, getWithCookie("/api/sessions", alex).statusCode());
    }

    @Test
    void signsInWithoutRememberingTheBrowser() throws Exception {
        TestSupport.account(store, "Steve", hasher.hash("correct horse battery"),
                dev.tkkr.crackauth.velocity.storage.Account.Status.ACTIVE);

        HttpResponse<String> wrong = post("signin", Map.of("username", "Steve", "password", "nope"));
        assertEquals(401, wrong.statusCode());
        assertEquals("Wrong name or password.", json(wrong).get("message").getAsString());
        assertTrue(wrong.headers().firstValue("Set-Cookie").isEmpty());

        HttpResponse<String> signIn = post("signin", Map.of("username", "Steve",
                "password", "correct horse battery", "remember", "false"));
        assertEquals(200, signIn.statusCode());
        // A browser-session cookie: no Max-Age, so it ends when the browser closes.
        assertFalse(signIn.headers().firstValue("Set-Cookie").orElseThrow().contains("Max-Age"));
        assertEquals(200, getWithCookie("/api/session", sessionCookie(signIn)).statusCode());
        assertEquals(401, getWithCookie("/api/session", "__Host-crackauth=" + "A".repeat(43)).statusCode());
    }

    @Test
    void usesAPlainCookieNameOnHttp() {
        Settings plain = TestSupport.settings(config -> section(config, "web").put("public-url", "http://127.0.0.1"));
        assertEquals("crackauth", WebServer.cookieName(plain.web()));
        assertEquals("__Host-crackauth", WebServer.cookieName(settings.web()));
    }

    @Test
    void approvingNeedsASignedInBrowser() throws Exception {
        assertEquals(401, post("approval", Map.of("code", "BCDF-GHJK")).statusCode());
        assertEquals(401, post("approve", Map.of("code", "BCDF-GHJK", "approve", "true")).statusCode());
    }

    @Test
    void missingOrMalformedDecisionIsNotADenial() throws Exception {
        String token = TestSupport.invite(store, 1, null);
        String cookie = sessionCookie(post("signup", Map.of("token", token, "username", "Steve",
                "password", "correct horse battery")));
        assertEquals(400, post("approve", Map.of("code", "BCDF-GHJK"), cookie).statusCode());
        assertEquals(400, post("approve", Map.of("code", "BCDF-GHJK", "approve", "typo"), cookie).statusCode());
        assertEquals(404, post("approve", Map.of("code", "BCDF-GHJK", "approve", "false"), cookie).statusCode());
        assertFalse(store.audit(null, 0, Long.MAX_VALUE, 10).stream()
                .anyMatch(event -> event.action().equals("deny") && event.status() == 400));
    }

    @Test
    void refusesCrossSiteAndMalformedRequests() throws Exception {
        HttpResponse<String> form = client.send(HttpRequest.newBuilder(URI.create(base + "/api/signin"))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString("username=Steve&password=x")).build(),
                HttpResponse.BodyHandlers.ofString());
        assertEquals(403, form.statusCode());

        HttpResponse<String> lookalike = client.send(HttpRequest.newBuilder(URI.create(base + "/api/signin"))
                .header("Content-Type", "application/jsonp")
                .POST(HttpRequest.BodyPublishers.ofString("{}")).build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(403, lookalike.statusCode());

        HttpResponse<String> foreign = client.send(HttpRequest.newBuilder(URI.create(base + "/api/signin"))
                .header("Content-Type", "application/json")
                .header("Origin", "https://evil.example.com")
                .POST(HttpRequest.BodyPublishers.ofString("{}")).build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(403, foreign.statusCode());

        HttpResponse<String> notObject = client.send(HttpRequest.newBuilder(URI.create(base + "/api/signin"))
                .header("Content-Type", "application/json; charset=UTF-8")
                .POST(HttpRequest.BodyPublishers.ofString("[1]")).build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(400, notObject.statusCode());

        assertEquals(400, post("signin", Map.of("username", "x".repeat(9000), "password", "y")).statusCode());
        assertEquals(405, get("/api/play").statusCode());
        assertEquals(404, get("/api/nothing").statusCode());
    }

    @Test
    void rateLimitsSubmissions() throws Exception {
        settings = TestSupport.settings(config -> {
            section(config, "web").put("port", URI.create(base).getPort());
            section(config, "web").put("requests-per-minute", 2);
        });
        server.reconfigure();

        post("signin", Map.of("username", "Steve", "password", "x"));
        post("signin", Map.of("username", "Steve", "password", "x"));
        assertEquals(429, post("signin", Map.of("username", "Steve", "password", "x")).statusCode());
        assertEquals(200, get("/api/config").statusCode());
    }

    @Test
    void forwardedAddressesAreOnlyTrustedFromTheProxy() throws Exception {
        InetAddress proxy = InetAddress.getByName("127.0.0.1");
        InetAddress stranger = InetAddress.getByName("198.51.100.1");
        List<AddressRange> trusted = List.of(AddressRange.parse("127.0.0.1"));

        assertEquals(stranger, WebServer.clientAddress(stranger, List.of("203.0.113.7"), trusted));
        assertEquals(InetAddress.getByName("203.0.113.7"),
                WebServer.clientAddress(proxy, List.of("203.0.113.7"), trusted));
        assertEquals(InetAddress.getByName("203.0.113.7"),
                WebServer.clientAddress(proxy, List.of("10.9.9.9, 203.0.113.7, 127.0.0.1"), trusted));
        assertEquals(proxy, WebServer.clientAddress(proxy, List.of("evil.example.com"), trusted));
        assertEquals(proxy, WebServer.clientAddress(proxy, null, trusted));
        assertEquals(InetAddress.getByName("2001:db8::1"),
                WebServer.clientAddress(proxy, List.of("[2001:db8::1]"), trusted));
    }

    @Test
    void theAddressHeaderCanBeChanged() throws Exception {
        InetAddress proxy = InetAddress.getByName("127.0.0.1");
        InetAddress stranger = InetAddress.getByName("198.51.100.1");
        List<AddressRange> trusted = List.of(AddressRange.parse("127.0.0.1"));
        InetAddress visitor = InetAddress.getByName("203.0.113.7");

        assertEquals(visitor, WebServer.clientAddress(proxy, "CF-Connecting-IP", List.of("203.0.113.7"), trusted));
        assertEquals(stranger,
                WebServer.clientAddress(stranger, "CF-Connecting-IP", List.of("203.0.113.7"), trusted));

        // The standard Forwarded header, with ports, quotes, other parameters and IPv6.
        assertEquals(visitor, WebServer.clientAddress(proxy, "Forwarded",
                List.of("for=10.9.9.9, for=203.0.113.7;proto=https;by=127.0.0.1, for=127.0.0.1"), trusted));
        assertEquals(visitor, WebServer.clientAddress(proxy, "forwarded",
                List.of("For=\"203.0.113.7:4711\""), trusted));
        assertEquals(InetAddress.getByName("2001:db8::1"),
                WebServer.clientAddress(proxy, "Forwarded", List.of("for=\"[2001:db8::1]:4711\""), trusted));
        // Obfuscated, unknown or missing addresses fall back to the proxy's own.
        assertEquals(proxy, WebServer.clientAddress(proxy, "Forwarded", List.of("for=_hidden"), trusted));
        assertEquals(proxy, WebServer.clientAddress(proxy, "Forwarded", List.of("for=unknown"), trusted));
        assertEquals(proxy, WebServer.clientAddress(proxy, "Forwarded", List.of("proto=https"), trusted));
        assertEquals(proxy, WebServer.clientAddress(proxy, "Forwarded",
                List.of("for=203.0.113.7, for=evil.example.com"), trusted));
    }

    @Test
    void trustedProxiesCanBeRanges() throws Exception {
        List<AddressRange> cloudflare = List.of(AddressRange.parse("173.245.48.0/20"),
                AddressRange.parse("2400:cb00::/32"));
        InetAddress visitor = InetAddress.getByName("203.0.113.7");

        assertEquals(visitor, WebServer.clientAddress(InetAddress.getByName("173.245.63.254"), "CF-Connecting-IP",
                List.of("203.0.113.7"), cloudflare));
        assertEquals(visitor, WebServer.clientAddress(InetAddress.getByName("2400:cb00:1234::1"),
                "CF-Connecting-IP", List.of("203.0.113.7"), cloudflare));
        // An IPv4-mapped IPv6 source is the IPv4 address it carries.
        assertEquals(visitor, WebServer.clientAddress(InetAddress.getByName("::ffff:173.245.48.1"),
                "CF-Connecting-IP", List.of("203.0.113.7"), cloudflare));
        InetAddress outside = InetAddress.getByName("173.245.64.1");
        assertEquals(outside, WebServer.clientAddress(outside, "CF-Connecting-IP", List.of("203.0.113.7"),
                cloudflare));
        // Hops inside a trusted range are skipped, like single trusted addresses.
        assertEquals(visitor, WebServer.clientAddress(InetAddress.getByName("173.245.48.1"),
                List.of("203.0.113.7, 173.245.50.9"), cloudflare));
    }

    @Test
    void literalsNeverResolveHostnames() {
        assertNull(WebServer.literal("localhost"));
        assertNull(WebServer.literal("example.com"));
        assertNull(WebServer.literal(""));
    }
}
