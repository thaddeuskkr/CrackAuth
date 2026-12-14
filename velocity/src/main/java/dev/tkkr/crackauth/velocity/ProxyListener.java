package dev.tkkr.crackauth.velocity;

import com.mojang.brigadier.tree.CommandNode;
import com.velocitypowered.api.event.EventTask;
import com.velocitypowered.api.event.ResultedEvent;
import com.velocitypowered.api.event.Subscribe;
import com.velocitypowered.api.event.command.CommandExecuteEvent;
import com.velocitypowered.api.event.command.PlayerAvailableCommandsEvent;
import com.velocitypowered.api.event.connection.DisconnectEvent;
import com.velocitypowered.api.event.connection.LoginEvent;
import com.velocitypowered.api.event.connection.PluginMessageEvent;
import com.velocitypowered.api.event.connection.PostLoginEvent;
import com.velocitypowered.api.event.connection.PreLoginEvent;
import com.velocitypowered.api.event.player.GameProfileRequestEvent;
import com.velocitypowered.api.event.player.KickedFromServerEvent;
import com.velocitypowered.api.event.player.PlayerChatEvent;
import com.velocitypowered.api.event.player.PlayerChooseInitialServerEvent;
import com.velocitypowered.api.event.player.ServerPostConnectEvent;
import com.velocitypowered.api.event.player.ServerPreConnectEvent;
import com.velocitypowered.api.proxy.Player;
import com.velocitypowered.api.proxy.ServerConnection;
import com.velocitypowered.api.proxy.server.RegisteredServer;
import dev.tkkr.crackauth.common.Usernames;
import dev.tkkr.crackauth.velocity.command.LoginCommand;
import dev.tkkr.crackauth.velocity.config.Settings;
import dev.tkkr.crackauth.velocity.gate.JoinGate;
import dev.tkkr.crackauth.velocity.gate.Sessions;
import dev.tkkr.crackauth.velocity.security.AddressPrefix;
import dev.tkkr.crackauth.velocity.storage.StoreException;
import net.kyori.adventure.text.Component;

import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Lets the gate decide which connections skip Mojang authentication, confines those players to one server, and
 * blocks chat and commands until they log in.
 *
 * <p>Priorities: Velocity runs higher priorities first. Blocking listeners run first so others see the denial;
 * confinement runs nearly last so no other plugin can redirect a cracked player afterwards. Moonbase's own listeners
 * at {@link Short#MIN_VALUE} only read results.
 */
final class ProxyListener {
    private static final short FIRST = Short.MAX_VALUE;
    private static final short LATE = -1000;
    private static final short CONFINE = Short.MIN_VALUE + 2;

    private final CrackAuthPlugin plugin;
    /** Premium names already protected since the proxy started, so each login doesn't write to the database. */
    private final Set<String> protectedThisRun = ConcurrentHashMap.newKeySet();

    ProxyListener(CrackAuthPlugin plugin) {
        this.plugin = plugin;
    }

    @Subscribe(priority = LATE)
    public EventTask onPreLogin(PreLoginEvent event) {
        if (!event.getResult().isAllowed()) {
            return done();
        }
        Settings settings = plugin.settings();
        String host = event.getConnection().getVirtualHost().map(InetSocketAddress::getHostString).orElse(null);
        if (!settings.crackedHost(host)) {
            return done();
        }
        if (!plugin.ready()) {
            event.setResult(PreLoginEvent.PreLoginComponentResult.denied(plugin.messages().render("disconnect.not-configured")));
            return done();
        }
        if (plugin.proxy().getServer(settings.server()).isEmpty()) {
            event.setResult(PreLoginEvent.PreLoginComponentResult.denied(
                    plugin.messages().render("disconnect.server-unavailable")));
            return done();
        }
        String username = event.getUsername();
        var remote = event.getConnection().getRemoteAddress().getAddress();
        CompletableFuture<Void> decided = CompletableFuture.runAsync(() -> {
            JoinGate.Decision decision;
            try {
                decision = plugin.gate().decide(host, username, remote, System.currentTimeMillis());
            } catch (StoreException e) {
                plugin.logger().error("CrackAuth couldn't check {}: {}", username, e.getMessage());
                event.setResult(PreLoginEvent.PreLoginComponentResult.denied(plugin.messages().render("disconnect.error")));
                return;
            }
            switch (decision) {
                case JoinGate.Ignore ignored -> {
                }
                case JoinGate.Authenticate authenticate -> {
                    event.setResult(PreLoginEvent.PreLoginComponentResult.forceOnlineMode());
                    if (authenticate.reason().equals("premium name")) {
                        plugin.logger().info("CrackAuth sent {} to Mojang authentication: a Minecraft account uses "
                                + "that name, so its cracked account needs a new name to join", username);
                    }
                }
                case JoinGate.Offline offline -> {
                    plugin.sessions().expect(offline.account(), offline.address(), offline.network(),
                            offline.remembered(), System.currentTimeMillis());
                    event.setResult(PreLoginEvent.PreLoginComponentResult.forceOfflineMode());
                    plugin.logger().info("CrackAuth let {} skip Mojang authentication from {}{}", username,
                            offline.network(), offline.remembered()
                                    ? ", and the login in game: they logged in from that network lately" : "");
                }
                case JoinGate.Deny deny -> event.setResult(PreLoginEvent.PreLoginComponentResult.denied(
                        plugin.messages().render("disconnect." + deny.message(), deny.placeholders())));
            }
        }, plugin.database()).exceptionally(error -> {
            plugin.logger().error("CrackAuth's login check failed for {}", username, error);
            event.setResult(PreLoginEvent.PreLoginComponentResult.denied(plugin.messages().render("disconnect.error")));
            return null;
        });
        return EventTask.resumeWhenComplete(decided);
    }

    /**
     * Runs after authentication and before Velocity checks whether the name is already online.
     *
     * <p>A premium player's name is protected from then on. If a cracked player is online under the name, it was
     * taken by renaming a Minecraft account: the cracked player is disconnected so the premium player gets in.
     *
     * <p>A cracked player gets their account's player id, which stays the same when the account is renamed.
     *
     * <p>A cracked player who connects again replaces their own connection that hasn't logged in yet, so a
     * stuck or abandoned connection can't keep them out.
     */
    @Subscribe(priority = FIRST)
    public EventTask onGameProfile(GameProfileRequestEvent event) {
        String name = event.getOriginalProfile().getName();
        if (event.isOnlineMode()) {
            UUID id = event.getOriginalProfile().getId();
            if (protectedThisRun.add(Usernames.key(name))) {
                plugin.database().execute(() -> {
                    try {
                        plugin.names().premiumJoined(name, id, System.currentTimeMillis());
                    } catch (StoreException e) {
                        protectedThisRun.remove(Usernames.key(name));
                        plugin.logger().warn("CrackAuth couldn't protect the premium name {}: {}", name,
                                e.getMessage());
                    }
                });
            }
            Optional<Player> holder = plugin.proxy().getPlayer(name).filter(plugin::cracked);
            if (holder.isPresent()) {
                plugin.logger().warn("A Minecraft account named {} joined while a cracked player used the name; "
                        + "disconnected the cracked player. Its account needs a new name to join again.", name);
                holder.get().disconnect(plugin.messages().render("disconnect.name-claimed"));
                return EventTask.resumeWhenComplete(plugin.awaitGone(holder.get()));
            }
            return done();
        }
        plugin.sessions().expectedId(name, System.currentTimeMillis())
                .ifPresent(id -> event.setGameProfile(event.getGameProfile().withId(id)));
        if (plugin.settings().join().replaceUnauthenticated()) {
            Optional<Player> holder = plugin.proxy().getPlayer(name)
                    .filter(player -> plugin.cracked(player) && plugin.locked(player));
            if (holder.isPresent()) {
                holder.get().disconnect(plugin.messages().render("disconnect.replaced"));
                return EventTask.resumeWhenComplete(plugin.awaitGone(holder.get()));
            }
        }
        return done();
    }

    @Subscribe(priority = LATE)
    public void onLogin(LoginEvent event) {
        Player player = event.getPlayer();
        if (player.isOnlineMode() || !event.getResult().isAllowed()) {
            return;
        }
        if (!Usernames.isOfflineId(player.getUniqueId())) {
            // Not an offline-mode identity, such as a Floodgate Bedrock player: not CrackAuth's to judge.
            return;
        }
        boolean authenticated = !plugin.settings().join().requireLogin();
        byte[] address = AddressPrefix.canonical(player.getRemoteAddress().getAddress());
        long now = System.currentTimeMillis();
        Optional<Sessions.Session> session = plugin.sessions().start(player.getUniqueId(), player.getUsername(),
                address, authenticated, now);
        if (session.isEmpty()) {
            // An offline-mode login CrackAuth didn't decide on, or whose player id another plugin changed.
            event.setResult(ResultedEvent.ComponentResult.denied(plugin.messages().render("disconnect.not-authorized")));
            return;
        }
        if (session.get().authenticated()) {
            recordLogin(session.get(), address);
        }
    }

    @Subscribe
    public void onPostLogin(PostLoginEvent event) {
        Player player = event.getPlayer();
        if (!plugin.cracked(player)) {
            return;
        }
        plugin.contextsChanged(player);
        if (plugin.locked(player)) {
            var timeout = plugin.settings().join().loginTimeout();
            plugin.proxy().getScheduler().buildTask(plugin, () -> {
                if (player.isActive() && plugin.locked(player)) {
                    player.disconnect(plugin.messages().render("disconnect.timeout"));
                }
            }).delay(timeout).schedule();
        }
    }

    @Subscribe
    public void onDisconnect(DisconnectEvent event) {
        plugin.sessions().end(event.getPlayer().getUniqueId());
    }

    @Subscribe(priority = CONFINE)
    public void onChooseInitialServer(PlayerChooseInitialServerEvent event) {
        Player player = event.getPlayer();
        if (!plugin.cracked(player)) {
            return;
        }
        Optional<RegisteredServer> server = plugin.proxy().getServer(plugin.settings().server());
        if (server.isPresent()) {
            event.setInitialServer(server.get());
        } else {
            player.disconnect(plugin.messages().render("disconnect.server-unavailable"));
        }
    }

    @Subscribe(priority = CONFINE)
    public void onServerPreConnect(ServerPreConnectEvent event) {
        Player player = event.getPlayer();
        if (!plugin.cracked(player) || !event.getResult().isAllowed()) {
            return;
        }
        boolean allowed = event.getResult().getServer()
                .map(server -> server.getServerInfo().getName().equalsIgnoreCase(plugin.settings().server()))
                .orElse(false);
        if (!allowed) {
            event.setResult(ServerPreConnectEvent.ServerResult.denied());
            if (player.getCurrentServer().isPresent()) {
                player.sendMessage(plugin.messages().reply("login.server-denied"));
            }
        }
    }

    @Subscribe(priority = CONFINE)
    public void onKicked(KickedFromServerEvent event) {
        if (!plugin.cracked(event.getPlayer())) {
            return;
        }
        // Never fall back to another server: a cracked player only ever plays on one.
        Component reason = event.getServerKickReason().orElse(Component.empty());
        event.setResult(KickedFromServerEvent.DisconnectPlayer.create(
                plugin.messages().render("disconnect.kicked", Map.of(), Map.of("reason", reason))));
    }

    // Velocity deprecates denying chat because signed messages can't be dropped cleanly. Players who skipped Mojang
    // authentication have no chat signing key, so their messages are unsigned and can be denied.
    @SuppressWarnings("deprecation")
    @Subscribe(priority = FIRST)
    public void onChat(PlayerChatEvent event) {
        if (event.getResult().isAllowed() && plugin.locked(event.getPlayer())) {
            event.setResult(PlayerChatEvent.ChatResult.denied());
            loginRequired(event.getPlayer());
        }
    }

    @Subscribe(priority = FIRST)
    public void onCommand(CommandExecuteEvent event) {
        if (!(event.getCommandSource() instanceof Player player) || !event.getResult().isAllowed()
                || !plugin.locked(player)) {
            return;
        }
        String command = event.getCommand().strip();
        int space = command.indexOf(' ');
        String root = (space < 0 ? command : command.substring(0, space)).toLowerCase(Locale.ROOT);
        if (root.startsWith("/")) {
            root = root.substring(1);
        }
        if (root.startsWith("crackauth:")) {
            root = root.substring("crackauth:".length());
        }
        if (!LoginCommand.NAMES.contains(root)) {
            event.setResult(CommandExecuteEvent.CommandResult.denied());
            loginRequired(player);
        }
    }

    @Subscribe(priority = Short.MIN_VALUE + 10)
    public void onAvailableCommands(PlayerAvailableCommandsEvent event) {
        if (!plugin.locked(event.getPlayer())) {
            return;
        }
        // Show a player who has to log in only the commands they can use.
        List<String> hidden = new ArrayList<>();
        for (CommandNode<?> node : event.getRootNode().getChildren()) {
            if (!LoginCommand.NAMES.contains(node.getName())) {
                hidden.add(node.getName());
            }
        }
        hidden.forEach(event.getRootNode()::removeChildByName);
    }

    /** Channels a locked client may still send on: the brand and channel registration. */
    private static final java.util.Set<String> LOCKED_CHANNELS = java.util.Set.of("minecraft:brand", "MC|Brand",
            "minecraft:register", "REGISTER", "minecraft:unregister", "UNREGISTER", "c:register", "c:version");

    @Subscribe(priority = FIRST)
    public void onPluginMessage(PluginMessageEvent event) {
        if (!BackendBridge.CHANNEL.equals(event.getIdentifier())) {
            if (event.getSource() instanceof Player player && plugin.locked(player)
                    && !LOCKED_CHANNELS.contains(event.getIdentifier().getId())) {
                // Nothing a locked player sends reaches the backend, mod channels included.
                event.setResult(PluginMessageEvent.ForwardResult.handled());
            }
            return;
        }
        // Nothing on this channel is ever forwarded: a client must never reach the backend with it.
        event.setResult(PluginMessageEvent.ForwardResult.handled());
        if (event.getSource() instanceof ServerConnection connection) {
            // The cracked backend asks for a player's state when they join it; answer on the connection that asked.
            Player player = connection.getPlayer();
            if (plugin.cracked(player) && !plugin.locked(player)
                    && connection.getServerInfo().getName().equals(plugin.settings().server())) {
                plugin.answerBackend(connection);
            }
        } else if (event.getSource() instanceof Player player) {
            plugin.logger().warn("{} sent a message on {}, which only the proxy may use; dropped it",
                    player.getUsername(), BackendBridge.CHANNEL.getId());
        }
    }

    @Subscribe
    public void onServerPostConnect(ServerPostConnectEvent event) {
        Player player = event.getPlayer();
        if (plugin.locked(player)) {
            plugin.sessions().get(player.getUniqueId()).ifPresent(session -> plugin.promptLogin(player, session));
        } else {
            plugin.sessions().get(player.getUniqueId())
                    .filter(session -> session.remembered() && session.greet())
                    .ifPresent(session -> player.sendMessage(plugin.messages().reply("login.remembered",
                            java.util.Map.of("name", player.getUsername()))));
        }
    }

    /** Tells a locked player they can't do that yet, and repeats how to log in now and then. */
    private void loginRequired(Player player) {
        player.sendMessage(plugin.messages().reply("login.required"));
        plugin.sessions().get(player.getUniqueId())
                .filter(session -> session.prompt(System.currentTimeMillis()))
                .ifPresent(session -> plugin.promptLogin(player, session));
    }

    private void recordLogin(Sessions.Session session, byte[] address) {
        String text = AddressPrefix.fromBytes(address).getHostAddress();
        plugin.database().execute(() -> {
            try {
                plugin.store().recordLogin(session.accountId(), text, System.currentTimeMillis());
            } catch (StoreException e) {
                plugin.logger().warn("CrackAuth couldn't record {}'s login: {}", session.username(), e.getMessage());
            }
        });
    }

    void loggedIn(Sessions.Session session, Player player) {
        recordLogin(session, AddressPrefix.canonical(player.getRemoteAddress().getAddress()));
    }

    private static EventTask done() {
        return EventTask.resumeWhenComplete(CompletableFuture.completedFuture(null));
    }
}
