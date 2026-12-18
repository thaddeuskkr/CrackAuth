package dev.tkkr.crackauth.velocity.command;

import com.mojang.brigadier.Command;
import com.mojang.brigadier.arguments.StringArgumentType;
import com.velocitypowered.api.command.BrigadierCommand;
import com.velocitypowered.api.command.CommandSource;
import com.velocitypowered.api.proxy.Player;
import dev.tkkr.crackauth.velocity.CrackAuthPlugin;
import dev.tkkr.crackauth.velocity.gate.PasswordLogin;
import dev.tkkr.crackauth.velocity.gate.Sessions;
import dev.tkkr.crackauth.velocity.config.Settings;
import dev.tkkr.crackauth.velocity.security.AddressPrefix;
import dev.tkkr.crackauth.velocity.storage.Audit;
import dev.tkkr.crackauth.velocity.storage.StoreException;

import java.util.Map;
import java.util.Optional;

/**
 * {@code /login <password>} for players who skipped Mojang authentication. It runs on the proxy, so the password
 * never reaches the backend or its logs. Offline-mode connections are unencrypted, which is why the website's join
 * grants exist.
 */
public final class LoginCommand {
    /** Command name. While a player must log in, every other command is refused and hidden. */
    public static final String NAME = "login";

    private LoginCommand() {
    }

    public static void register(CrackAuthPlugin plugin) {
        var node = BrigadierCommand.literalArgumentBuilder(NAME)
                .requires(source -> source instanceof Player player && plugin.cracked(player))
                .executes(context -> {
                    if (context.getSource() instanceof Player player) {
                        plugin.sessions().get(player).filter(session -> !session.authenticated())
                                .ifPresentOrElse(session -> plugin.promptLogin(player, session),
                                        () -> player.sendMessage(plugin.messages().reply("login.already")));
                    }
                    return Command.SINGLE_SUCCESS;
                })
                .then(BrigadierCommand.requiredArgumentBuilder("password", StringArgumentType.greedyString())
                        .executes(context -> {
                            attempt(plugin, context.getSource(), StringArgumentType.getString(context, "password"));
                            return Command.SINGLE_SUCCESS;
                        }))
                .build();
        var manager = plugin.proxy().getCommandManager();
        manager.register(manager.metaBuilder(NAME).plugin(plugin).build(), new BrigadierCommand(node));
    }

    private static void attempt(CrackAuthPlugin plugin, CommandSource source, String password) {
        if (!(source instanceof Player player)) {
            return;
        }
        Optional<Sessions.Session> found = plugin.sessions().get(player);
        if (found.isEmpty()) {
            player.sendMessage(plugin.messages().reply("login.not-needed"));
            return;
        }
        Sessions.Session session = found.get();
        if (session.authenticated()) {
            player.sendMessage(plugin.messages().reply("login.already"));
            return;
        }
        if (!plugin.settings().join().allows(Settings.LoginMethod.PASSWORD)) {
            player.sendMessage(plugin.messages().reply("login.password-disabled"));
            plugin.promptLogin(player, session);
            return;
        }
        if (!session.beginCheck()) {
            player.sendMessage(plugin.messages().reply("login.busy"));
            return;
        }
        plugin.hashing().execute(() -> {
            try {
                PasswordLogin.Result result = plugin.login().attempt(session, password, System.currentTimeMillis());
                if (!(result instanceof PasswordLogin.Success)) {
                    int status = result instanceof PasswordLogin.LockedOut ? 429
                            : result instanceof PasswordLogin.AccountGone ? 403 : 401;
                    Audit.record(plugin.store(), session.accountId(), "game", session.username(), Audit.Action.GAME_PASSWORD,
                            status, AddressPrefix.fromBytes(session.address()).getHostAddress(), System.currentTimeMillis());
                }
                // A browser can finish this challenge while the password check is running.
                if ((result instanceof PasswordLogin.TooMany || result instanceof PasswordLogin.LockedOut)
                        && !plugin.sessions().deny(session)) {
                    return;
                }
                switch (result) {
                    case PasswordLogin.Success ignored ->
                            plugin.completeLogin(player, session, Settings.LoginMethod.PASSWORD);
                    case PasswordLogin.Wrong wrong -> player.sendMessage(plugin.messages().reply("login.wrong",
                            Map.of("remaining", Integer.toString(wrong.remaining()))));
                    case PasswordLogin.TooMany ignored -> {
                        plugin.logger().warn("{} was disconnected after too many wrong CrackAuth passwords from {}",
                                player.getUsername(), session.network());
                        player.disconnect(plugin.messages().render("disconnect.too-many"));
                    }
                    case PasswordLogin.LockedOut locked -> player.disconnect(plugin.messages().render("disconnect.locked-out",
                            Map.of("minutes", Long.toString(locked.minutes()))));
                    case PasswordLogin.AccountGone ignored ->
                            player.disconnect(plugin.messages().render("disconnect.account-disabled"));
                }
            } catch (StoreException e) {
                plugin.logger().error("CrackAuth couldn't check {}'s password: {}", player.getUsername(),
                        e.getMessage());
                player.sendMessage(plugin.messages().reply("login.error"));
            } catch (RuntimeException e) {
                plugin.logger().error("CrackAuth couldn't check {}'s password", player.getUsername(), e);
                player.sendMessage(plugin.messages().reply("login.error"));
            } finally {
                session.endCheck();
            }
        });
    }
}
