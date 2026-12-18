package dev.tkkr.crackauth.velocity;

import com.velocitypowered.api.proxy.Player;
import dev.tkkr.crackauth.velocity.config.Settings;
import dev.tkkr.crackauth.velocity.gate.Sessions;
import dev.tkkr.crackauth.velocity.web.Connections;
import dev.tkkr.crackauth.velocity.storage.Account;
import dev.tkkr.crackauth.velocity.security.AddressPrefix;

import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/** Lets the website approve or deny connections that are waiting in game, by their approval code. */
final class BrowserApprovals implements Connections {
    private final CrackAuthPlugin plugin;

    BrowserApprovals(CrackAuthPlugin plugin) {
        this.plugin = plugin;
    }

    @Override
    public Optional<Pending> pending(Account account) {
        return plugin.sessions().get(account.playerId()).filter(session -> session.matches(account))
                .flatMap(session -> find(session.displayCode()).filter(found -> found.session == session)
                        .flatMap(found -> found.player.getCurrentServer())
                        .map(server -> new Pending(session.displayCode(), server.getServerInfo().getName())));
    }

    private Optional<Found> find(String code) {
        if (!plugin.settings().join().allows(Settings.LoginMethod.BROWSER)) {
            return Optional.empty();
        }
        return plugin.sessions().byCode(code)
                .filter(session -> session.expiresAt() > System.currentTimeMillis())
                .flatMap(session -> plugin.proxy().getPlayer(session.player())
                        .filter(Player::isActive)
                        .filter(player -> plugin.sessions().get(player).orElse(null) == session)
                        .map(player -> new Found(session, player)));
    }

    private record Found(Sessions.Session session, Player player) {
    }

    @Override
    public Optional<Waiting> waiting(String code) {
        return find(code).map(found -> new Waiting(found.session.accountId(), found.session.username(),
                found.session.address(), found.session.joinedAt(), found.session.expiresAt()));
    }

    @Override
    public boolean approve(String code, long accountId) {
        Optional<Found> found = find(code).filter(entry -> entry.session.accountId() == accountId);
        if (found.isEmpty()) {
            return false;
        }
        return plugin.completeLogin(found.get().player, found.get().session, Settings.LoginMethod.BROWSER);
    }

    @Override
    public boolean deny(String code, long accountId) {
        Optional<Found> found = find(code).filter(entry -> entry.session.accountId() == accountId);
        if (found.isEmpty() || !plugin.sessions().deny(found.get().session)) {
            return false;
        }
        plugin.logger().warn("{}'s connection from {} was denied from a browser signed in to the account",
                found.get().session.username(), found.get().session.network());
        found.get().player.disconnect(plugin.messages().render("disconnect.denied"));
        return true;
    }

    @Override
    public Optional<Game> game(UUID playerId, long accountId) {
        return plugin.sessions().get(playerId).filter(session -> session.accountId() == accountId)
                .map(session -> new Game(session.connectionId().toString(),
                        AddressPrefix.fromBytes(session.address()).getHostAddress(), session.joinedAt(),
                        session.authenticated()));
    }

    @Override
    public boolean disconnect(UUID playerId, long accountId, String connectionId) {
        // Capture the player first so a reconnect cannot redirect the disconnect to a replacement.
        Optional<Player> player = plugin.proxy().getPlayer(playerId).filter(plugin::cracked).filter(Player::isActive);
        if (player.flatMap(plugin.sessions()::get)
                .filter(session -> session.accountId() == accountId && session.connectionId().toString().equals(connectionId))
                .isEmpty()) {
            return false;
        }
        player.get().disconnect(plugin.messages().render("disconnect.signed-out"));
        return true;
    }

    @Override
    public void revoked(UUID playerId) {
        plugin.signOutPlayer(playerId);
    }

    @Override
    public void renamed(UUID playerId, String username) {
        plugin.proxy().getPlayer(playerId).filter(plugin::cracked)
                .ifPresent(player -> player.disconnect(plugin.messages().render("disconnect.renamed",
                        Map.of("name", username))));
    }
}
