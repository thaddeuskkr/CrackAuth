package dev.tkkr.crackauth.velocity;

import com.google.inject.Inject;
import com.velocitypowered.api.event.Subscribe;
import com.velocitypowered.api.event.proxy.ProxyInitializeEvent;
import com.velocitypowered.api.event.proxy.ProxyShutdownEvent;
import com.velocitypowered.api.plugin.Dependency;
import com.velocitypowered.api.plugin.Plugin;
import com.velocitypowered.api.plugin.annotation.DataDirectory;
import com.velocitypowered.api.proxy.Player;
import com.velocitypowered.api.proxy.ProxyServer;
import dev.tkkr.crackauth.common.AuthFrame;
import dev.tkkr.crackauth.common.Secrets;
import dev.tkkr.crackauth.velocity.command.AdminCommand;
import dev.tkkr.crackauth.velocity.command.LoginCommand;
import dev.tkkr.crackauth.velocity.config.Settings;
import dev.tkkr.crackauth.velocity.config.ConfigFiles;
import dev.tkkr.crackauth.velocity.gate.JoinGate;
import dev.tkkr.crackauth.velocity.gate.PasswordLogin;
import dev.tkkr.crackauth.velocity.gate.Sessions;
import dev.tkkr.crackauth.common.Usernames;
import dev.tkkr.crackauth.velocity.mojang.NameGuard;
import dev.tkkr.crackauth.velocity.mojang.PremiumNames;
import dev.tkkr.crackauth.velocity.security.AddressPrefix;
import dev.tkkr.crackauth.velocity.security.Lockouts;
import dev.tkkr.crackauth.velocity.security.PasswordHasher;
import dev.tkkr.crackauth.velocity.security.RateLimiter;
import dev.tkkr.crackauth.velocity.storage.Audit;
import dev.tkkr.crackauth.velocity.storage.AccountStore;
import dev.tkkr.crackauth.velocity.storage.Databases;
import dev.tkkr.crackauth.velocity.storage.StoreException;
import dev.tkkr.crackauth.velocity.web.WebAccounts;
import dev.tkkr.crackauth.velocity.web.WebServer;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.event.ClickEvent;
import net.kyori.adventure.text.event.HoverEvent;
import net.kyori.adventure.text.format.NamedTextColor;
import org.slf4j.Logger;

import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

@Plugin(
        id = "crackauth",
        name = "CrackAuth",
        version = BuildInfo.VERSION,
        description = "Lets invited players without a Minecraft account join one server, with sign-up by invite link",
        authors = {"tkkr"},
        dependencies = {
                @Dependency(id = "luckperms", optional = true),
                @Dependency(id = "moonbase", optional = true)
        }
)
public final class CrackAuthPlugin {
    private final ProxyServer proxy;
    private final Logger logger;
    private final Path dataDirectory;

    private volatile Settings settings;
    private volatile Messages messages;
    private AccountStore store;
    private Sessions sessions;
    private JoinGate gate;
    private NameGuard names;
    private PasswordLogin login;
    private BackendBridge bridge;
    private ContextSignal contexts = ContextSignal.NONE;
    private PasswordHasher hasher;
    private Lockouts lockouts;
    private RateLimiter attempts;
    private volatile WebServer web;
    private ExecutorService database;
    private ExecutorService hashing;
    private volatile boolean ready;

    @Inject
    public CrackAuthPlugin(ProxyServer proxy, Logger logger, @DataDirectory Path dataDirectory) {
        this.proxy = proxy;
        this.logger = logger;
        this.dataDirectory = dataDirectory;
    }

    @Subscribe
    public void onInitialize(ProxyInitializeEvent event) {
        ConfigFiles.Loaded loaded;
        try {
            loaded = ConfigFiles.load(dataDirectory, System::getenv);
        } catch (Exception e) {
            logger.error("CrackAuth is disabled: config.yml or messages.yml is invalid. No connection can skip "
                    + "Mojang authentication until it is fixed. {}", e.getMessage());
            return;
        }
        settings = loaded.settings();
        messages = createMessages(loaded);
        loaded.notes().forEach(note -> logger.warn("CrackAuth {}", note));
        if (!proxy.getConfiguration().isOnlineMode()) {
            logger.warn("velocity.toml has online-mode = false, so every player already skips Mojang authentication. "
                    + "CrackAuth is meant for online-mode = true; it still confines offline players to {}.",
                    settings.servers());
        }
        missingServers(settings).forEach(name -> logger.warn("CrackAuth's server '{}' isn't in velocity.toml's "
                + "[servers]; cracked players can't be sent there until it is.", name));

        sessions = new Sessions();
        database = Executors.newFixedThreadPool(settings.database().poolSize(), threads("CrackAuth database"));
        // Each Argon2 check holds memory-kib of memory, so a small pool bounds memory use under load.
        hashing = Executors.newFixedThreadPool(2, threads("CrackAuth hashing"));
        hasher = new PasswordHasher(settings.hashing().memoryKib(), settings.hashing().iterations(),
                settings.hashing().parallelism());
        lockouts = new Lockouts(settings.join().lockoutFailures(), settings.join().lockoutDuration());
        attempts = new RateLimiter(settings.join().attemptsPerMinute());

        try {
            bridge = new BackendBridge(this, new AuthFrame(Secrets.load(dataDirectory.resolve("secret.txt"))));
        } catch (Exception e) {
            logger.error("CrackAuth refuses cracked logins: {} The backend needs the same secret to let players in.",
                    e.getMessage());
        }

        store = Databases.open(settings.database());
        migrate(true);

        names = new NameGuard(store, new PremiumNames());
        gate = new JoinGate(() -> settings, store, names, attempts, lockouts);
        login = new PasswordLogin(() -> settings, store, hasher, lockouts);
        if (proxy.getPluginManager().isLoaded("luckperms")) {
            contexts = LuckPermsContexts.register(this::cracked, this::locked);
            logger.info("Registered LuckPerms contexts crackauth:offline and crackauth:authenticated");
        }

        proxy.getChannelRegistrar().register(BackendBridge.CHANNEL);
        proxy.getEventManager().register(this, new ProxyListener(this));
        LoginCommand.register(this);
        AdminCommand.register(this);
        proxy.getScheduler().buildTask(this, this::purge).delay(Duration.ofMinutes(1))
                .repeat(Duration.ofMinutes(10)).schedule();
        if (!store.migrated()) {
            // Keep trying, so CrackAuth starts working once the database is reachable without a restart.
            proxy.getScheduler().buildTask(this, () -> database.execute(() -> migrate(false)))
                    .delay(Duration.ofSeconds(30)).repeat(Duration.ofSeconds(30)).schedule();
        }

        if (settings.web().enabled()) {
            WebServer website = new WebServer(() -> settings, new WebAccounts(() -> settings, store, hasher, names, lockouts,
                    new BrowserApprovals(this)),
                    logger);
            try {
                website.start();
                web = website;
            } catch (Exception e) {
                logger.error("CrackAuth's website couldn't start on {}:{}: {}", settings.web().bind(),
                        settings.web().port(), e.getMessage());
            }
        }
        ready = bridge != null;
        logger.info("CrackAuth {} enabled for {} on servers {}", BuildInfo.VERSION, settings.hostnames(),
                settings.servers());
    }

    @Subscribe
    public void onShutdown(ProxyShutdownEvent event) {
        ready = false;
        if (web != null) {
            web.stop();
        }
        contexts.close();
        for (ExecutorService executor : new ExecutorService[]{hashing, database}) {
            if (executor != null) {
                executor.shutdown();
                try {
                    executor.awaitTermination(5, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
        }
        if (store != null) {
            store.close();
        }
    }

    /**
     * Re-reads config.yml. Hostnames, the servers, join rules and messages change immediately; the database, the
     * website's address and hashing costs need a restart. Returns problems to report, or an empty list.
     */
    public List<String> reload() {
        ConfigFiles.Loaded loaded;
        try {
            loaded = ConfigFiles.load(dataDirectory, System::getenv);
        } catch (Exception e) {
            return List.of("config.yml or messages.yml is invalid, so nothing changed: " + e.getMessage());
        }
        Settings next = loaded.settings();
        Settings previous = settings;
        settings = next;
        messages = createMessages(loaded);
        lockouts.reconfigure(next.join().lockoutFailures(), next.join().lockoutDuration());
        attempts.reconfigure(next.join().attemptsPerMinute());
        if (web != null) {
            web.reconfigure();
        }
        List<String> notes = new ArrayList<>(loaded.notes());
        if (!next.database().equals(previous.database())) {
            notes.add("database settings change after a restart");
        }
        if (!next.hashing().equals(previous.hashing())) {
            notes.add("hashing settings change after a restart");
        }
        if (next.web().enabled() != previous.web().enabled() || !next.web().bind().equals(previous.web().bind())
                || next.web().port() != previous.web().port()) {
            notes.add("turning the website on or off, or moving it, takes a restart");
        }
        missingServers(next).forEach(name -> notes.add("server '" + name + "' isn't in velocity.toml"));
        return notes;
    }

    /** The servers and limbo servers in config.yml that velocity.toml doesn't have. */
    private List<String> missingServers(Settings settings) {
        return java.util.stream.Stream.concat(settings.servers().stream(), settings.limboServers().stream())
                .filter(name -> proxy.getServer(name).isEmpty()).toList();
    }

    private synchronized void migrate(boolean first) {
        if (store.migrated()) {
            return;
        }
        try {
            store.migrate();
            if (!first) {
                logger.info("CrackAuth reached the database; cracked logins are possible again");
            }
        } catch (StoreException e) {
            if (first) {
                logger.error("CrackAuth refuses cracked logins until the database is reachable: {}", e.getMessage());
            }
        }
    }

    private static Messages createMessages(ConfigFiles.Loaded loaded) {
        Settings settings = loaded.settings();
        return new Messages(loaded.messages(), settings.web().publicUrl(), settings.hostnames().iterator().next());
    }

    private void purge() {
        if (store == null || !store.migrated()) {
            return;
        }
        database.execute(() -> {
            try {
                long now = System.currentTimeMillis();
                store.purge(now);
                store.purgeAudit(now - settings.auditRetention().toMillis());
            } catch (StoreException e) {
                logger.warn("CrackAuth couldn't remove expired grants: {}", e.getMessage());
            }
        });
    }

    /**
     * Whether CrackAuth let the player skip Mojang authentication: an offline-mode login with an offline-mode UUID.
     * Premium players never are. Offline players with other UUIDs, such as Bedrock players from Floodgate, aren't
     * CrackAuth's and are left alone.
     */
    public boolean cracked(Player player) {
        return !player.isOnlineMode() && Usernames.isOfflineId(player.getUniqueId());
    }

    /** Whether the player skipped Mojang authentication and hasn't logged in yet. */
    public boolean locked(Player player) {
        return cracked(player) && (sessions == null || !sessions.get(player)
                .map(Sessions.Session::authenticated).orElse(false));
    }

    /** Shows a player who still has to log in how to, according to join.login-methods. */
    public void promptLogin(Player player, Sessions.Session session) {
        Settings.Join join = settings.join();
        session.prompt(System.currentTimeMillis());
        String key = join.allows(Settings.LoginMethod.BROWSER)
                ? join.allows(Settings.LoginMethod.PASSWORD) ? "login.prompt" : "login.prompt-browser"
                : "login.prompt-password";
        String link = settings.web().publicUrl() + "/approve#" + session.displayCode();
        Component linkText = messages.render("login.link")
                .clickEvent(ClickEvent.openUrl(link))
                .hoverEvent(HoverEvent.showText(Component.text(link)));
        Component code = Component.text(session.displayCode(), NamedTextColor.WHITE)
                .clickEvent(ClickEvent.copyToClipboard(session.displayCode()))
                .hoverEvent(HoverEvent.showText(Component.text("Click to copy")));
        long seconds = Math.max(1, (session.expiresAt()
                - System.currentTimeMillis() + 999) / 1000);
        player.sendMessage(messages.reply(key, Map.of("seconds", Long.toString(seconds)),
                Map.of("link", linkText, "code", code)));
    }

    /** Lets a locked player play: tells the backend and LuckPerms, greets them and records the login. */
    public boolean completeLogin(Player player, Sessions.Session session, Settings.LoginMethod method) {
        try {
            if (!gate().current(session)) {
                player.disconnect(messages.render("disconnect.not-authorized"));
                return false;
            }
        } catch (StoreException e) {
            logger.warn("Couldn't confirm CrackAuth account {}", session.accountId(), e);
            player.disconnect(messages.render("disconnect.error"));
            return false;
        }
        if (!player.isActive() || sessions.get(player).orElse(null) != session
                || !settings.join().allows(method) || !sessions.authenticated(session, System.currentTimeMillis())) {
            return false;
        }
        authenticated(player);
        boolean browser = method == Settings.LoginMethod.BROWSER;
        player.sendMessage(messages.reply(browser ? "login.approved" : "login.success", Map.of("name", player.getUsername())));
        logger.info("{} logged in to CrackAuth with {}", player.getUsername(), browser ? "their browser" : "a password");
        recordLogin(session, browser ? Audit.Action.GAME_BROWSER : Audit.Action.GAME_PASSWORD);
        return true;
    }

    void recordLogin(Sessions.Session session, Audit.Action action) {
        long now = System.currentTimeMillis();
        String address = AddressPrefix.fromBytes(session.address()).getHostAddress();
        Settings.Join join = settings.join();
        Duration remember = switch (action) {
            case GAME_BROWSER, GAME_PASSWORD -> join.rememberLogin();
            default -> Duration.ZERO;
        };
        database.execute(() -> {
            try {
                Audit.record(store, session.accountId(), "game", session.username(), action, 200, address, now);
                store.recordLogin(session.accountId(), address, now);
                if (!remember.isZero()) {
                    // Joins from this network can skip the login until then. Only a real login sets this, so
                    // skipping never extends it.
                    store.rememberLogin(session.accountId(), session.authVersion(), session.address(), join.prefix(),
                            now + remember.toMillis(), now);
                }
            } catch (StoreException e) {
                logger.warn("CrackAuth couldn't record {}'s login: {}", session.username(), e.getMessage());
            }
        });
    }

    /** Completes once the player has left the proxy, or after three seconds. */
    CompletableFuture<Void> awaitGone(Player player) {
        CompletableFuture<Void> gone = new CompletableFuture<>();
        long deadline = System.currentTimeMillis() + 3000;
        proxy.getScheduler().buildTask(this, task -> {
            if (proxy.getPlayer(player.getUniqueId()).isEmpty() || System.currentTimeMillis() > deadline) {
                gone.complete(null);
                task.cancel();
            }
        }).repeat(Duration.ofMillis(50)).schedule();
        return gone;
    }

    private static ThreadFactory threads(String name) {
        AtomicInteger count = new AtomicInteger();
        return runnable -> {
            Thread thread = new Thread(runnable, name + " " + count.incrementAndGet());
            thread.setDaemon(true);
            return thread;
        };
    }

    public ProxyServer proxy() {
        return proxy;
    }

    public Logger logger() {
        return logger;
    }

    public Settings settings() {
        return settings;
    }

    /** CrackAuth's version, such as 0.1.0. */
    public String version() {
        return BuildInfo.VERSION;
    }

    public Messages messages() {
        return messages;
    }

    public AccountStore store() {
        return store;
    }

    public Sessions sessions() {
        return sessions;
    }

    public PasswordHasher hasher() {
        return hasher;
    }

    JoinGate gate() {
        return gate;
    }

    public NameGuard names() {
        return names;
    }

    public PasswordLogin login() {
        return login;
    }

    BackendBridge bridge() {
        return bridge;
    }

    public ExecutorService database() {
        return database;
    }

    public ExecutorService hashing() {
        return hashing;
    }

    WebServer website() {
        return web;
    }

    public boolean webRunning() {
        return web != null;
    }

    boolean ready() {
        return ready && store.migrated();
    }

    public void signOutPlayer(UUID playerId) {
        proxy.getPlayer(playerId).filter(this::cracked)
                .ifPresent(player -> player.disconnect(messages.render("disconnect.signed-out")));
    }

    /** Marks a player logged in: tells the backend and LuckPerms. */
    public void authenticated(Player player) {
        // A limbo server has no mod to tell; the next server asks when they arrive.
        if (bridge != null) {
            player.getCurrentServer().ifPresent(bridge::sendAuthenticated);
        }
        contexts.update(player);
    }

    void contextsChanged(Player player) {
        contexts.update(player);
    }
}
