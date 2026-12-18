package dev.tkkr.crackauth.velocity.web;

import com.google.gson.Gson;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.google.gson.JsonParser;
import com.google.gson.JsonPrimitive;
import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import dev.tkkr.crackauth.velocity.config.PasswordPolicy;
import dev.tkkr.crackauth.velocity.config.Settings;
import dev.tkkr.crackauth.velocity.security.AddressPrefix;
import dev.tkkr.crackauth.velocity.security.AddressRange;
import dev.tkkr.crackauth.velocity.security.RateLimiter;
import dev.tkkr.crackauth.velocity.storage.Audit.Action;
import dev.tkkr.crackauth.velocity.storage.StoreException;
import dev.tkkr.crackauth.velocity.storage.WebSession;
import org.slf4j.Logger;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/**
 * The website: the page built from {@code web/} and bundled in the jar, and the JSON API it calls. Served over plain
 * HTTP for an HTTPS reverse proxy to front.
 *
 * <p>A signed-in browser carries one cookie: HttpOnly, SameSite=Strict, and with a public-url on https, Secure and
 * {@code __Host-} prefixed so no subdomain can set or read it. Every POST must also be JSON from this site's origin.
 */
public final class WebServer {
    private static final int MAX_BODY_BYTES = 8 * 1024;
    private static final int THREADS = 4;
    private static final String RESOURCES = "/web";
    private static final Pattern ASSET = Pattern.compile("/assets/[A-Za-z0-9_.-]{1,128}");
    private static final Set<String> FILES = Set.of("/favicon.svg");
    /** Paths the page itself shows; anything else gets the page with a 404 status, which shows "no page here". */
    private static final Set<String> PAGES = Set.of("/", "/play", "/reset", "/invite", "/password", "/approve", "/rename", "/sessions", "/history", "/security", "/recover");
    /** Preview requests have no audit event. Password recovery logs the link owner in WebAccounts. */
    private enum Post {
        PASSKEY_ENROLL(null), PASSKEY_ADD(Action.PASSKEY_ADD), PASSKEY_REMOVE(Action.PASSKEY_REMOVE),
        PASSKEY_BEGIN(null), PASSKEY_SIGNIN(Action.PASSKEY_SIGNIN),
        RECOVERY_GENERATE(Action.RECOVERY_GENERATE), RECOVERY_DISABLE(Action.RECOVERY_DISABLE), RECOVER(null),
        INVITE(null), SIGNUP(Action.SIGNUP), SIGNIN(Action.SIGNIN), SIGNOUT(Action.SIGNOUT),
        SIGNOUT_ALL(Action.SIGNOUT_ALL), PLAY(Action.PLAY), PASSWORD(Action.PASSWORD), RENAME(Action.RENAME),
        RESET_LINK(null), RESET_PASSWORD(null), APPROVAL(null), APPROVE(Action.APPROVE), REVOKE(Action.REVOKE);

        private final Action action;
        private final String path = name().toLowerCase(Locale.ROOT).replace('_', '-');

        Post(Action action) {
            this.action = action;
        }

        Action auditAction(JsonObject body, boolean ok) {
            if (this == APPROVE && !bool(body, "approve")) {
                return Action.DENY;
            }
            if (this == REVOKE && ok) {
                return switch (string(body, "kind")) {
                    case "game" -> Action.REVOKE_GAME;
                    case "browser" -> Action.REVOKE_BROWSER;
                    case "grant" -> Action.REVOKE_GRANT;
                    case "network" -> Action.REVOKE_NETWORK;
                    case null, default -> Action.REVOKE;
                };
            }
            return action;
        }
    }

    private static final Map<String, Post> POSTS = Arrays.stream(Post.values())
            .collect(java.util.stream.Collectors.toUnmodifiableMap(post -> post.path, post -> post));
    private static final Map<String, String> TYPES = Map.of(
            "js", "text/javascript; charset=utf-8",
            "css", "text/css; charset=utf-8",
            "svg", "image/svg+xml",
            "woff2", "font/woff2",
            "png", "image/png",
            "html", "text/html; charset=utf-8");
    private static final String CONTENT_SECURITY_POLICY = "default-src 'none'; script-src 'self'; style-src 'self'; "
            + "img-src 'self'; font-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; "
            + "base-uri 'none'";
    private static final Gson GSON = new Gson().newBuilder().serializeNulls().disableHtmlEscaping().create();

    private final Supplier<Settings> settings;
    private final WebAccounts accounts;
    private final RateLimiter limiter;
    private final Logger logger;
    private final Map<String, byte[]> files = new ConcurrentHashMap<>();
    private HttpServer server;
    private ExecutorService executor;

    public WebServer(Supplier<Settings> settings, WebAccounts accounts, Logger logger) {
        this.settings = settings;
        this.accounts = accounts;
        this.limiter = new RateLimiter(settings.get().web().requestsPerMinute());
        this.logger = logger;
    }

    public enum Probe { FORWARDED, DIRECT, FAILED }
    private static final HttpClient CLIENT = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3)).build();
    private final Map<String, String> probes = new ConcurrentHashMap<>();

    /** A one-use marker proves the configured URL reached this instance, even behind a caching proxy. */
    public CompletableFuture<Probe> probe() {
        String query = "doctor=" + java.util.UUID.randomUUID();
        String proof = java.util.UUID.randomUUID().toString();
        try {
            URI url = URI.create(settings.get().web().publicUrl() + "/api/config?" + query);
            if (url.getUserInfo() != null || !query.equals(url.getRawQuery())) {
                return CompletableFuture.completedFuture(Probe.FAILED);
            }
            var request = HttpRequest.newBuilder(url).timeout(Duration.ofSeconds(3))
                    .method("HEAD", HttpRequest.BodyPublishers.noBody()).build();
            probes.put(query, proof);
            return CLIENT.sendAsync(request, HttpResponse.BodyHandlers.discarding())
                    .orTimeout(3, TimeUnit.SECONDS).handle((response, failure) -> {
                        probes.remove(query);
                        if (failure != null || response.statusCode() != 200) return Probe.FAILED;
                        String value = response.headers().firstValue("X-CrackAuth-Probe").orElse("");
                        if (value.equals(proof + "-forwarded")) return Probe.FORWARDED;
                        return value.equals(proof) ? Probe.DIRECT : Probe.FAILED;
                    });
        } catch (RuntimeException e) {
            probes.remove(query);
            return CompletableFuture.completedFuture(Probe.FAILED);
        }
    }

    public void start() throws IOException {
        Settings.Web web = settings.get().web();
        start(new InetSocketAddress(web.bind(), web.port()));
    }

    /** Bind directly, including when tests ask the OS to assign an available loopback port. */
    int start(InetSocketAddress address) throws IOException {
        if (resource("/index.html").isEmpty()) {
            logger.warn("This CrackAuth jar was built without its website; only the API will answer");
        }
        server = HttpServer.create(address, 32);
        AtomicInteger threads = new AtomicInteger();
        executor = Executors.newFixedThreadPool(THREADS, runnable -> {
            Thread thread = new Thread(runnable, "CrackAuth web " + threads.incrementAndGet());
            thread.setDaemon(true);
            return thread;
        });
        server.setExecutor(executor);
        server.createContext("/", this::handle);
        server.start();
        int boundPort = server.getAddress().getPort();
        logger.info("CrackAuth website listening on {}:{}", address.getHostString(), boundPort);
        return boundPort;
    }

    public void stop() {
        if (server != null) {
            server.stop(1);
        }
        if (executor != null) {
            executor.shutdown();
            try {
                executor.awaitTermination(5, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }

    public void reconfigure() {
        limiter.reconfigure(settings.get().web().requestsPerMinute());
    }

    private void handle(HttpExchange exchange) throws IOException {
        try {
            String path = exchange.getRequestURI().getPath();
            String method = exchange.getRequestMethod().toUpperCase(Locale.ROOT);
            if (path.startsWith("/api/")) {
                api(exchange, path.substring(5), method);
            } else if (method.equals("GET") || method.equals("HEAD")) {
                page(exchange, path);
            } else {
                exchange.getResponseHeaders().set("Allow", "GET, HEAD");
                send(exchange, 405, "text/plain; charset=utf-8", bytes("Method not allowed\n"), false);
            }
        } catch (StoreException e) {
            logger.error("CrackAuth website could not reach the database", e);
            json(exchange, 503, "Something went wrong on the server. Try again shortly.", Map.of());
        } catch (RuntimeException e) {
            logger.error("CrackAuth website request failed", e);
            json(exchange, 500, "Something went wrong on the server. Try again shortly.", Map.of());
        } finally {
            exchange.close();
        }
    }

    private void page(HttpExchange exchange, String path) throws IOException {
        if (ASSET.matcher(path).matches() || FILES.contains(path)) {
            Optional<byte[]> file = resource(path);
            if (file.isPresent()) {
                String extension = path.substring(path.lastIndexOf('.') + 1);
                // Built assets have content hashes in their names, so they never change.
                exchange.getResponseHeaders().set("Cache-Control", path.startsWith("/assets/")
                        ? "public, max-age=31536000, immutable" : "public, max-age=3600");
                send(exchange, 200, TYPES.getOrDefault(extension, "application/octet-stream"), file.get(), true);
                return;
            }
        }
        Optional<byte[]> index = resource("/index.html");
        if (index.isEmpty()) {
            send(exchange, 503, "text/plain; charset=utf-8",
                    bytes("This CrackAuth jar was built without its website.\n"), false);
            return;
        }
        String normalized = path.length() > 1 && path.endsWith("/") ? path.substring(0, path.length() - 1) : path;
        send(exchange, PAGES.contains(normalized) ? 200 : 404, "text/html; charset=utf-8", index.get(), false);
    }

    private void api(HttpExchange exchange, String endpoint, String method) throws IOException, StoreException {
        InetAddress client = clientAddress(exchange);
        long now = System.currentTimeMillis();
        boolean read = method.equals("GET") || method.equals("HEAD");
        if (endpoint.equals("config") && read) {
            String query = exchange.getRequestURI().getRawQuery();
            String proof = query == null ? null : probes.remove(query);
            if (proof != null) {
                boolean forwarded = !client.equals(exchange.getRemoteAddress().getAddress());
                exchange.getResponseHeaders().set("X-CrackAuth-Probe", proof + (forwarded ? "-forwarded" : ""));
            }
            json(exchange, 200, "OK", config(client));
            return;
        }
        if (!accounts.ready()) {
            json(exchange, 503, "The account database isn't ready. Try again shortly.", Map.of());
            return;
        }
        if (read && (endpoint.equals("pending") || endpoint.equals("credentials"))) {
            WebSession session = session(exchange, now);
            reply(exchange, endpoint.equals("pending") ? accounts.pending(session, client) : accounts.credentials(session), false);
            return;
        }
        if (endpoint.equals("session") && read) {
            WebSession session = session(exchange, now);
            reply(exchange, accounts.current(session, now), session == null && cookie(exchange) != null);
            return;
        }
        if (read && (endpoint.equals("sessions") || endpoint.equals("history"))) {
            WebSession session = session(exchange, now);
            String query = exchange.getRequestURI().getRawQuery();
            String before = query != null && query.startsWith("before=") ? query.substring(7) : null;
            reply(exchange, endpoint.equals("sessions") ? accounts.sessions(session, now)
                    : accounts.history(session, before, now), false);
            return;
        }
        Post post = POSTS.get(endpoint);
        if (post == null) {
            json(exchange, 404, "There's no such API endpoint.", Map.of());
            return;
        }
        if (!method.equals("POST")) {
            exchange.getResponseHeaders().set("Allow", "POST");
            json(exchange, 405, "Use POST.", Map.of());
            return;
        }
        if (!sameOrigin(exchange)) {
            json(exchange, 403, "Requests must come from this site.", Map.of());
            return;
        }
        Settings.Join join = settings.get().join();
        String network = join.prefix().key(AddressPrefix.canonical(client));
        if (!limiter.tryAcquire(network, now)) {
            json(exchange, 429, "Too many attempts. Wait a minute and try again.", Map.of());
            return;
        }
        boolean credential = post == Post.PASSKEY_ADD || post == Post.PASSKEY_SIGNIN;
        JsonObject body = readJson(exchange, credential ? 64 * 1024 : MAX_BODY_BYTES);
        // An absent decision must never consume the connection's one-use code as a denial.
        if (body == null || (post == Post.APPROVE
                && !(body.get("approve") instanceof JsonPrimitive value && value.isBoolean()))) {
            json(exchange, 400, "That request wasn't understood.", Map.of());
            return;
        }
        String agent = exchange.getRequestHeaders().getFirst("User-Agent");
        WebSession session = session(exchange, now);
        WebAccounts.Outcome outcome = switch (post) {
            case PASSKEY_BEGIN -> accounts.passkeys.begin(settings.get().web().publicUrl(), now);
            case PASSKEY_ENROLL -> accounts.edit(session, WebAccounts.Edit.ENROLL, string(body, "password"),
                    string(body, "label"), client, now);
            case PASSKEY_ADD -> accounts.passkeys.register(session, string(body, "request"), string(body, "credential"),
                    settings.get().web().publicUrl(), now);
            case PASSKEY_SIGNIN -> accounts.passkeyLogin(string(body, "request"), string(body, "credential"),
                    bool(body, "remember"), client, agent, now);
            case PASSKEY_REMOVE -> accounts.edit(session, WebAccounts.Edit.REMOVE, string(body, "password"),
                    string(body, "id"), client, now);
            case RECOVERY_GENERATE, RECOVERY_DISABLE -> accounts.edit(session,
                    post == Post.RECOVERY_GENERATE ? WebAccounts.Edit.GENERATE : WebAccounts.Edit.DISABLE,
                    string(body, "password"), null, client, now);
            case RECOVER -> accounts.reset(session, string(body, "code"), string(body, "password"), client, now, true);
            case RESET_LINK -> accounts.resetLink(string(body, "token"), now);
            case RESET_PASSWORD -> accounts.resetPassword(session, string(body, "token"),
                    string(body, "password"), client, now);
            case INVITE -> accounts.invite(string(body, "token"), now);
            case SIGNUP -> accounts.signup(string(body, "token"), string(body, "username"),
                    string(body, "password"), bool(body, "remember"), client, agent, now);
            case SIGNIN -> accounts.signIn(string(body, "username"), string(body, "password"),
                    bool(body, "remember"), client, agent, now);
            case REVOKE -> accounts.revoke(session, string(body, "kind"), string(body, "id"), now);
            case SIGNOUT -> accounts.signOut(session);
            case SIGNOUT_ALL -> accounts.signOutEverywhere(session);
            case PLAY -> accounts.authorize(session, client, now);
            case APPROVAL -> accounts.approval(session, string(body, "code"), client);
            case APPROVE -> accounts.decide(session, string(body, "code"), bool(body, "approve"), client);
            case RENAME -> accounts.rename(session, string(body, "username"), string(body, "password"), client,
                    now);
            case PASSWORD -> accounts.changePassword(session, string(body, "current"), string(body, "password"), client,
                    now);
        };
        Action action = post.auditAction(body, outcome.ok());
        if (action != null) {
            Object actor = outcome.session() != null ? outcome.data().get("username")
                    : session == null ? "anonymous" : session.account().id();
            accounts.audit(session, outcome, action, client, now);
            logger.info("CrackAuth audit web action={} account={} status={}", action.key(), actor, outcome.status());
        }
        // A stale cookie is cleared, so the page doesn't keep sending it.
        reply(exchange, outcome, session == null && cookie(exchange) != null);
    }

    private void reply(HttpExchange exchange, WebAccounts.Outcome outcome, boolean staleCookie) throws IOException {
        Settings.Web web = settings.get().web();
        String name = cookieName(web);
        String attributes = "; Path=/; HttpOnly; SameSite=Strict" + (web.secure() ? "; Secure" : "");
        if (outcome.session() != null) {
            WebAccounts.NewSession session = outcome.session();
            String maxAge = session.persistent()
                    ? "; Max-Age=" + Math.max(0, (session.expiresAt() - System.currentTimeMillis()) / 1000) : "";
            exchange.getResponseHeaders().add("Set-Cookie", name + "=" + session.token() + attributes + maxAge);
        } else if (outcome.signOut() || staleCookie) {
            exchange.getResponseHeaders().add("Set-Cookie", name + "=" + attributes + "; Max-Age=0");
        }
        json(exchange, outcome.status(), outcome.message(), outcome.data());
    }

    /** The browser's session, or null when it isn't signed in. */
    private WebSession session(HttpExchange exchange, long now) throws StoreException {
        String token = cookie(exchange);
        return token == null ? null : accounts.resolve(token, now).orElse(null);
    }

    /** The session cookie's value, or null. */
    private String cookie(HttpExchange exchange) {
        String name = cookieName(settings.get().web());
        List<String> headers = exchange.getRequestHeaders().get("Cookie");
        if (headers == null) {
            return null;
        }
        for (String header : headers) {
            for (String pair : header.split(";")) {
                int equals = pair.indexOf('=');
                if (equals > 0 && pair.substring(0, equals).strip().equals(name)) {
                    String value = pair.substring(equals + 1).strip();
                    return value.isEmpty() ? null : value;
                }
            }
        }
        return null;
    }

    /** {@code __Host-} cookies must be Secure, so the prefix is only used when the site is served over https. */
    static String cookieName(Settings.Web web) {
        return web.secure() ? "__Host-crackauth" : "crackauth";
    }

    /** What the page needs to know: names, how joining works, the password policy and the visitor's address. */
    private Map<String, Object> config(InetAddress client) {
        Settings config = settings.get();
        PasswordPolicy policy = config.passwordPolicy();
        Map<String, Object> rules = new LinkedHashMap<>();
        rules.put("rules", policy.rules());
        rules.put("minLength", policy.minLength());
        rules.put("maxLength", policy.maxLength());
        rules.put("requireLowercase", policy.requireLowercase());
        rules.put("requireUppercase", policy.requireUppercase());
        rules.put("requireDigit", policy.requireDigit());
        rules.put("requireSymbol", policy.requireSymbol());
        rules.put("forbidUsername", policy.forbidUsername());
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("accentColor", config.web().accentColor());
        data.put("renames", config.renames().name().toLowerCase(java.util.Locale.ROOT).replace('_', '-'));
        data.put("host", config.hostnames().iterator().next());
        data.put("address", AddressPrefix.fromBytes(AddressPrefix.canonical(client)).getHostAddress());
        data.put("requireWebGrant", config.join().requireWebGrant());
        data.put("loginMethods", WebAccounts.methods(config.join()));
        data.put("approvalSameNetwork", config.join().approvalSameNetwork());
        data.put("grantMinutes", config.join().grantLifetime().toMinutes());
        data.put("loginTimeoutSeconds", config.join().loginTimeout().toSeconds());
        data.put("rememberDays", config.web().rememberFor().toDays());
        data.put("passkeys", Passkeys.supported(config.web().publicUrl()));
        data.put("policy", rules);
        return data;
    }

    /**
     * Whether a POST comes from this site. Browsers send Origin on every cross-site POST, and a JSON content type
     * can't be sent cross-site without a CORS preflight this server never approves; together they stop other sites
     * from submitting on a visitor's behalf.
     */
    private boolean sameOrigin(HttpExchange exchange) {
        Headers headers = exchange.getRequestHeaders();
        String type = headers.getFirst("Content-Type");
        if (type == null || !type.split(";", 2)[0].strip().equalsIgnoreCase("application/json")) {
            return false;
        }
        String origin = headers.getFirst("Origin");
        if (origin == null) {
            return true;
        }
        return origin.equalsIgnoreCase(originOf(settings.get().web().publicUrl()))
                || (headers.getFirst("Host") != null && (origin.equalsIgnoreCase("http://" + headers.getFirst("Host"))
                || origin.equalsIgnoreCase("https://" + headers.getFirst("Host"))));
    }

    private static String originOf(String url) {
        try {
            if (Passkeys.supported(url)) return Passkeys.browserOrigin(url);
            URI uri = URI.create(url);
            return uri.getScheme() + "://" + uri.getRawAuthority();
        } catch (IllegalArgumentException e) {
            return "";
        }
    }

    private Optional<byte[]> resource(String path) {
        return Optional.ofNullable(files.computeIfAbsent(path, name -> {
            try (InputStream input = WebServer.class.getResourceAsStream(RESOURCES + name)) {
                return input == null ? null : input.readAllBytes();
            } catch (IOException e) {
                return null;
            }
        }));
    }

    /** Reads a JSON object body, or returns null when it is missing, too large or not an object. */
    private static JsonObject readJson(HttpExchange exchange, int limit) throws IOException {
        byte[] body;
        try (InputStream input = exchange.getRequestBody()) {
            body = input.readNBytes(limit + 1);
        }
        if (body.length > limit) {
            return null;
        }
        try {
            JsonElement element = JsonParser.parseString(new String(body, StandardCharsets.UTF_8));
            return element.isJsonObject() ? element.getAsJsonObject() : null;
        } catch (JsonParseException e) {
            return null;
        }
    }

    /** A boolean field, false when it is missing or not a boolean. */
    static boolean bool(JsonObject body, String key) {
        JsonElement value = body.get(key);
        return value instanceof JsonPrimitive primitive && primitive.isBoolean() && primitive.getAsBoolean();
    }

    /** A string field, or null when it is missing or not a string. */
    static String string(JsonObject body, String key) {
        JsonElement value = body.get(key);
        return value instanceof JsonPrimitive primitive && primitive.isString() ? primitive.getAsString() : null;
    }

    private static void json(HttpExchange exchange, int status, String message, Map<String, Object> data)
            throws IOException {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("message", message);
        body.put("data", data);
        send(exchange, status, "application/json; charset=utf-8", bytes(GSON.toJson(body)), false);
    }

    private static byte[] bytes(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    /**
     * The visitor's address. The header named by web.client-address-header (X-Forwarded-For unless changed) is
     * honoured only from a trusted proxy, reading from the right and skipping trusted proxies, so a visitor cannot
     * claim another address by sending the header themselves. Single-address headers such as X-Real-IP and
     * CF-Connecting-IP read the same way, and the standard Forwarded header is read by its for= parameters.
     */
    InetAddress clientAddress(HttpExchange exchange) {
        InetAddress remote = exchange.getRemoteAddress().getAddress();
        Settings.Web web = settings.get().web();
        return clientAddress(remote, web.clientAddressHeader(),
                exchange.getRequestHeaders().get(web.clientAddressHeader()), web.trustedProxies());
    }

    static InetAddress clientAddress(InetAddress remote, List<String> forwarded,
                                     Collection<AddressRange> trustedProxies) {
        return clientAddress(remote, "X-Forwarded-For", forwarded, trustedProxies);
    }

    static InetAddress clientAddress(InetAddress remote, String header, List<String> forwarded,
                                     Collection<AddressRange> trustedProxies) {
        if (!trusted(remote, trustedProxies) || forwarded == null || forwarded.isEmpty()) {
            return remote;
        }
        boolean standard = header.equalsIgnoreCase("Forwarded");
        String[] hops = String.join(",", forwarded).split(",");
        for (int i = hops.length - 1; i >= 0; i--) {
            String text = standard ? forwardedFor(hops[i]) : hops[i].strip();
            InetAddress hop = text == null ? null : literal(text);
            if (hop == null) {
                // A malformed entry can't be trusted, and nothing to its left can be either.
                return remote;
            }
            if (!trusted(hop, trustedProxies)) {
                return hop;
            }
        }
        return remote;
    }

    /**
     * The address in one element of a Forwarded header (RFC 7239), such as {@code for=203.0.113.7;proto=https} or
     * {@code for="[2001:db8::1]:4711"}, without its port; null when it has none or an obfuscated one.
     */
    static String forwardedFor(String element) {
        for (String pair : element.split(";")) {
            String trimmed = pair.strip();
            if (trimmed.length() < 4 || !trimmed.substring(0, 4).equalsIgnoreCase("for=")) {
                continue;
            }
            String value = trimmed.substring(4).strip();
            if (value.length() >= 2 && value.startsWith("\"") && value.endsWith("\"")) {
                value = value.substring(1, value.length() - 1);
            }
            if (value.startsWith("[")) {
                int end = value.indexOf(']');
                return end < 0 ? null : value.substring(0, end + 1);
            }
            int colon = value.indexOf(':');
            return colon < 0 ? value : value.substring(0, colon);
        }
        return null;
    }

    private static boolean trusted(InetAddress address, Collection<AddressRange> trustedProxies) {
        for (AddressRange proxy : trustedProxies) {
            if (proxy.contains(address)) {
                return true;
            }
        }
        return false;
    }

    /** Parses an IP literal without ever resolving a hostname. */
    static InetAddress literal(String text) {
        if (text.startsWith("[") && text.endsWith("]")) {
            text = text.substring(1, text.length() - 1);
        }
        if (text.isEmpty() || text.length() > 45 || !text.matches("[0-9.]+|[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*")) {
            return null;
        }
        try {
            return InetAddress.getByName(text);
        } catch (UnknownHostException e) {
            return null;
        }
    }

    private static void send(HttpExchange exchange, int status, String type, byte[] body, boolean cacheable)
            throws IOException {
        Headers headers = exchange.getResponseHeaders();
        headers.set("Content-Type", type);
        if (!cacheable) {
            headers.set("Cache-Control", "no-store");
        }
        headers.set("X-Content-Type-Options", "nosniff");
        headers.set("X-Frame-Options", "DENY");
        headers.set("Referrer-Policy", "no-referrer");
        headers.set("Cross-Origin-Opener-Policy", "same-origin");
        headers.set("Cross-Origin-Resource-Policy", "same-origin");
        headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()");
        headers.set("Content-Security-Policy", CONTENT_SECURITY_POLICY);
        boolean head = exchange.getRequestMethod().equalsIgnoreCase("HEAD");
        exchange.sendResponseHeaders(status, head ? -1 : body.length == 0 ? -1 : body.length);
        if (!head && body.length > 0) {
            try (OutputStream output = exchange.getResponseBody()) {
                output.write(body);
            }
        }
    }
}
