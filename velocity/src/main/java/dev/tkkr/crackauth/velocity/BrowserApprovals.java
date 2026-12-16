package dev.tkkr.crackauth.velocity;

import com.velocitypowered.api.proxy.Player;
import dev.tkkr.crackauth.velocity.config.Settings;
import dev.tkkr.crackauth.velocity.gate.Sessions;
import dev.tkkr.crackauth.velocity.web.Connections;

import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/** Lets the website approve or deny connections that are waiting in game, by their approval code. */
final class BrowserApprovals implements Connections {
    private final CrackAuthPlugin plugin;

    BrowserApprovals(CrackAuthPlugin plugin) {
        this.plugin = plugin;
    }

    private Optional<Found> find(String code) {
        if (!plugin.settings().join().allows(Settings.LoginMethod.BROWSER)) {
            return Optional.empty();
        }
        return plugin.sessions().byCode(code).flatMap(session -> plugin.proxy().getPlayer(session.player())
                .filter(Player::isActive)
                .map(player -> new Found(session, player)));
    }

    private record Found(Sessions.Session session, Player player) {
    }

    @Override
    public Optional<Waiting> waiting(String code) {
        long timeout = plugin.settings().join().loginTimeout().toMillis();
        return find(code).map(found -> new Waiting(found.session.accountId(), found.session.username(),
                found.session.address(), found.session.joinedAt(), found.session.joinedAt() + timeout));
    }

    @Override
    public boolean approve(String code, long accountId) {
        Optional<Found> found = find(code).filter(entry -> entry.session.accountId() == accountId);
        if (found.isEmpty()) {
            return false;
        }
        return plugin.completeLogin(found.get().player, found.get().session, "login.approved", "their browser");
    }

    @Override
    public boolean deny(String code, long accountId) {
        Optional<Found> found = find(code).filter(entry -> entry.session.accountId() == accountId);
        if (found.isEmpty()) {
            return false;
        }
        plugin.logger().warn("{}'s connection from {} was denied from a browser signed in to the account",
                found.get().session.username(), found.get().session.network());
        found.get().player.disconnect(plugin.messages().render("disconnect.denied"));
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
