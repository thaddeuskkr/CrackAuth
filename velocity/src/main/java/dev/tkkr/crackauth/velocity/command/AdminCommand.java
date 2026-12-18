package dev.tkkr.crackauth.velocity.command;

import com.mojang.brigadier.Command;
import com.mojang.brigadier.arguments.LongArgumentType;
import com.mojang.brigadier.arguments.IntegerArgumentType;
import com.mojang.brigadier.arguments.StringArgumentType;
import com.mojang.brigadier.builder.LiteralArgumentBuilder;
import com.mojang.brigadier.context.CommandContext;
import com.velocitypowered.api.command.BrigadierCommand;
import com.velocitypowered.api.command.CommandSource;
import com.velocitypowered.api.proxy.Player;
import dev.tkkr.crackauth.common.Usernames;
import dev.tkkr.crackauth.velocity.CrackAuthPlugin;
import dev.tkkr.crackauth.velocity.Diagnostics;
import dev.tkkr.crackauth.velocity.config.PasswordPolicy;
import dev.tkkr.crackauth.velocity.config.Settings;
import dev.tkkr.crackauth.velocity.security.InviteTokens;
import dev.tkkr.crackauth.velocity.gate.AccountRenamer;
import dev.tkkr.crackauth.velocity.storage.Audit;
import dev.tkkr.crackauth.velocity.storage.Account;
import dev.tkkr.crackauth.velocity.storage.Invite;
import dev.tkkr.crackauth.velocity.storage.StoreException;
import dev.tkkr.crackauth.velocity.Messages;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.JoinConfiguration;
import net.kyori.adventure.text.event.ClickEvent;

import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * Each command requires its delegated permission or the original full administrator permission.
 */
public final class AdminCommand {
    public static final String PERMISSION = "crackauth.admin";
    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm z", Locale.ROOT)
            .withZone(ZoneId.systemDefault());
    private static final Duration RESET_LIFETIME = Duration.ofMinutes(15);

    @FunctionalInterface
    private interface Action {
        void run(CommandSource source) throws StoreException;
    }

    private AdminCommand() {
    }

    /** A subcommand as help lists it. Its description is crackauth.descriptions.<name> in messages.yml. */
    private record Help(String name, String usage) {
    }

    private static final List<Help> HELP = List.of(
            new Help("audit", "/crackauth audit [name|-] [before]"),
            new Help("ban", "/crackauth ban <name>"),
            new Help("delete", "/crackauth delete <name>"),
            new Help("doctor", "/crackauth doctor"),
            new Help("help", "/crackauth help [command]"),
            new Help("info", "/crackauth info <name>"),
            new Help("invite", "/crackauth invite [uses|unlimited] [expiry] [--name player] [--network count] [--description text]"),
            new Help("inviteinfo", "/crackauth inviteinfo <id> [page]"),
            new Help("invites", "/crackauth invites"),
            new Help("policy", "/crackauth policy"),
            new Help("protect", "/crackauth protect <name>"),
            new Help("reload", "/crackauth reload"),
            new Help("rename", "/crackauth rename <name> <new name>"),
            new Help("resetpassword", "/crackauth resetpassword <name>"),
            new Help("revoke", "/crackauth revoke <id>"),
            new Help("signout", "/crackauth signout <name>"),
            new Help("status", "/crackauth status"),
            new Help("unban", "/crackauth unban <name>"),
            new Help("unprotect", "/crackauth unprotect <name>"));

    public static void register(CrackAuthPlugin plugin) {
        var manager = plugin.proxy().getCommandManager();
        manager.register(manager.metaBuilder("crackauth").aliases("cauth").plugin(plugin).build(),
                new BrigadierCommand(tree(plugin).build()));
    }

    static String permission(String name) {
        return PERMISSION + "." + switch (name) {
            case "ban", "unban", "signout" -> "moderate";
            case "invite", "invites", "inviteinfo", "revoke" -> "invite";
            case "protect", "unprotect" -> "protect";
            case "resetpassword" -> "reset";
            case "status", "doctor" -> "diagnostics";
            case "info", "rename", "delete", "reload", "audit", "policy" -> name;
            default -> throw new IllegalArgumentException("Unknown command");
        };
    }

    private static boolean allowed(CommandSource source, String name) {
        if (source.hasPermission(PERMISSION)) return true;
        if (name.equals("help")) {
            return HELP.stream().map(Help::name).filter(n -> !n.equals("help"))
                    .anyMatch(n -> source.hasPermission(permission(n)));
        }
        return source.hasPermission(permission(name));
    }

    static LiteralArgumentBuilder<CommandSource> tree(CrackAuthPlugin plugin) {
        LiteralArgumentBuilder<CommandSource> root = BrigadierCommand.literalArgumentBuilder("crackauth")
                .requires(source -> allowed(source, "help"))
                .executes(context -> status(plugin, context.getSource()));
        root.then(BrigadierCommand.literalArgumentBuilder("help")
                .executes(context -> help(plugin, context.getSource()))
                .then(BrigadierCommand.requiredArgumentBuilder("command", StringArgumentType.greedyString())
                        .suggests((context, builder) -> {
                            String typed = builder.getRemaining().toLowerCase(Locale.ROOT);
                            HELP.stream().map(Help::name).filter(name -> allowed(context.getSource(), name))
                                    .filter(name -> name.startsWith(typed)).forEach(builder::suggest);
                            return builder.buildFuture();
                        })
                        .executes(context -> helpDetail(plugin, context.getSource(),
                                StringArgumentType.getString(context, "command")))));
        root.then(subcommand("audit", plugin)
                .executes(context -> run(plugin, context, source -> audit(plugin, source, "-", Long.MAX_VALUE)))
                .then(BrigadierCommand.requiredArgumentBuilder("target", StringArgumentType.word())
                        .executes(context -> run(plugin, context, source -> audit(plugin, source,
                                StringArgumentType.getString(context, "target"), Long.MAX_VALUE)))
                        .then(BrigadierCommand.requiredArgumentBuilder("before", LongArgumentType.longArg(1))
                                .executes(context -> run(plugin, context, source -> audit(plugin, source,
                                        StringArgumentType.getString(context, "target"),
                                        LongArgumentType.getLong(context, "before")))))));
        root.then(named("ban", plugin, (source, name) -> status(plugin, source, name, Account.Status.DISABLED)));
        root.then(named("unban", plugin, (source, name) -> status(plugin, source, name, Account.Status.ACTIVE)));
        root.then(named("delete", plugin, (source, name) -> delete(plugin, source, name)));
        root.then(named("info", plugin, (source, name) -> info(plugin, source, name)));
        root.then(named("resetpassword", plugin, (source, name) -> resetPassword(plugin, source, name)));
        root.then(named("signout", plugin, (source, name) -> signOut(plugin, source, name)));
        root.then(named("protect", plugin, (source, name) -> protect(plugin, source, name)));
        root.then(named("unprotect", plugin, (source, name) -> unprotect(plugin, source, name)));
        root.then(subcommand("rename", plugin)
                .then(BrigadierCommand.requiredArgumentBuilder("name", StringArgumentType.word())
                        .executes(context -> usage(plugin, context.getSource(), "rename"))
                        .then(BrigadierCommand.requiredArgumentBuilder("new", StringArgumentType.word())
                                .executes(context -> run(plugin, context, source -> rename(plugin, source,
                                        StringArgumentType.getString(context, "name"),
                                        StringArgumentType.getString(context, "new")))))));
        root.then(subcommand("invite", plugin)
                .executes(context -> invite(plugin, context, "1", "7d"))
                .then(BrigadierCommand.requiredArgumentBuilder("uses", StringArgumentType.word())
                        .suggests((context, builder) -> builder.suggest("1").suggest("5").suggest("unlimited")
                                .buildFuture())
                        .executes(context -> invite(plugin, context, StringArgumentType.getString(context, "uses"),
                                "7d"))
                        .then(BrigadierCommand.requiredArgumentBuilder("expires", StringArgumentType.greedyString())
                                .suggests((context, builder) -> builder.suggest("1h").suggest("1d").suggest("7d")
                                        .suggest("30d").suggest("never").buildFuture())
                                .executes(context -> invite(plugin, context,
                                        StringArgumentType.getString(context, "uses"),
                                        StringArgumentType.getString(context, "expires"))))));
        root.then(subcommand("inviteinfo", plugin)
                .then(BrigadierCommand.requiredArgumentBuilder("id", LongArgumentType.longArg(1))
                        .executes(context -> inviteInfo(plugin, context, 1))
                        .then(BrigadierCommand.requiredArgumentBuilder("page", IntegerArgumentType.integer(1, 100_000_000))
                                .executes(context -> inviteInfo(plugin, context, IntegerArgumentType.getInteger(context, "page"))))));
        root.then(subcommand("invites", plugin)
                .executes(context -> run(plugin, context, source -> invites(plugin, source))));
        root.then(subcommand("revoke", plugin)
                .then(BrigadierCommand.requiredArgumentBuilder("id", LongArgumentType.longArg(1))
                        .executes(context -> run(plugin, context, source -> revoke(plugin, source,
                                LongArgumentType.getLong(context, "id"))))));
        for (String name : List.of("status", "doctor")) {
            root.then(subcommand(name, plugin).executes(context -> run(plugin, context, source -> {
                version(plugin, source);
                for (Component line : Diagnostics.report(plugin, name.equals("doctor"))) {
                    reply(plugin, source, line);
                }
            })));
        }
        root.then(subcommand("policy", plugin).executes(context -> {
            policy(plugin, context.getSource());
            return Command.SINGLE_SUCCESS;
        }));
        root.then(subcommand("reload", plugin).executes(context -> {
            List<String> notes = plugin.reload();
            CommandSource sender = context.getSource();
            plugin.database().execute(() -> log(plugin, sender, null, "-", Audit.Action.RELOAD_REQUEST));
            List<Component> lines = new ArrayList<>();
            lines.add(plugin.messages().render("crackauth.reloaded"));
            notes.forEach(note -> lines.add(plugin.messages().render("crackauth.reload-note", Map.of("note", note))));
            reply(plugin, context.getSource(), Component.join(JoinConfiguration.newlines(), lines));
            return Command.SINGLE_SUCCESS;
        }));
        return root;
    }

    /** A subcommand. Run without its arguments, it shows its usage. */
    private static LiteralArgumentBuilder<CommandSource> subcommand(String literal, CrackAuthPlugin plugin) {
        return BrigadierCommand.literalArgumentBuilder(literal)
                .requires(source -> allowed(source, literal))
                .executes(context -> usage(plugin, context.getSource(), literal));
    }

    private interface NamedAction {
        void run(CommandSource source, String name) throws StoreException;
    }

    private static LiteralArgumentBuilder<CommandSource> named(String literal, CrackAuthPlugin plugin,
                                                               NamedAction action) {
        return subcommand(literal, plugin)
                .then(BrigadierCommand.requiredArgumentBuilder("name", StringArgumentType.word())
                        .executes(context -> {
                            String name = StringArgumentType.getString(context, "name");
                            return run(plugin, context, source -> {
                                if (!Usernames.valid(name)) {
                                    reply(plugin, source, "crackauth.invalid-name", Map.of("name", name));
                                    return;
                                }
                                action.run(source, name);
                            });
                        }));
    }

    /** {@code /crackauth}: the version, and where to find the commands. */
    private static int status(CrackAuthPlugin plugin, CommandSource source) {
        version(plugin, source);
        reply(plugin, source, "crackauth.status-help", Map.of());
        return Command.SINGLE_SUCCESS;
    }

    private static void version(CrackAuthPlugin plugin, CommandSource source) {
        reply(plugin, source, "crackauth.status", Map.of("version", plugin.version()));
    }

    /** {@code /crackauth help}: the version, then each command, one line each. */
    private static int help(CrackAuthPlugin plugin, CommandSource source) {
        version(plugin, source);
        for (Help entry : HELP) {
            if (!allowed(source, entry.name())) continue;
            reply(plugin, source, "crackauth.help-entry", usage(entry));
        }
        return Command.SINGLE_SUCCESS;
    }

    /** {@code /crackauth help <command>}: what one command does, how to use it, and its permission. */
    private static int helpDetail(CrackAuthPlugin plugin, CommandSource source, String requested) {
        String name = requested.strip().toLowerCase(Locale.ROOT);
        if (name.contains(" ")) {
            reply(plugin, source, "crackauth.help-usage", Map.of());
            return Command.SINGLE_SUCCESS;
        }
        String bare = name.startsWith("/") ? name.substring(1) : name;
        Optional<Help> found = HELP.stream()
                .filter(entry -> allowed(source, entry.name()))
                .filter(entry -> entry.name().equals(bare))
                .findFirst();
        if (found.isEmpty()) {
            reply(plugin, source, "crackauth.help-unknown", Map.of());
            return Command.SINGLE_SUCCESS;
        }
        Help entry = found.get();
        reply(plugin, source, "crackauth.help-detail-heading", Map.of("command", entry.name()));
        reply(plugin, source, "crackauth.help-detail-description", Map.of(), Map.of("description",
                plugin.messages().render("crackauth.descriptions." + entry.name())));
        reply(plugin, source, "crackauth.help-detail-usage", usage(entry));
        reply(plugin, source, "crackauth.help-detail-permission", Map.of("permission", entry.name().equals("help") ? "any CrackAuth admin permission" : permission(entry.name())));
        return Command.SINGLE_SUCCESS;
    }

    /** A subcommand run without the arguments it needs. */
    private static int usage(CrackAuthPlugin plugin, CommandSource source, String name) {
        HELP.stream().filter(entry -> entry.name().equals(name)).findFirst()
                .ifPresent(entry -> reply(plugin, source, "crackauth.usage", usage(entry)));
        return Command.SINGLE_SUCCESS;
    }

    private static Map<String, String> usage(Help entry) {
        return Map.of("usage", entry.usage(), "suggestion", suggestion(entry.usage()));
    }

    /** The part of a usage line before its first argument, such as {@code "/crackauth ban "}. */
    static String suggestion(String usage) {
        StringBuilder output = new StringBuilder();
        for (String word : usage.strip().split(" +")) {
            if (!output.isEmpty() && (word.startsWith("<") || word.startsWith("[") || word.contains("|"))) {
                return output.append(' ').toString();
            }
            output.append(output.isEmpty() ? "" : " ").append(word);
        }
        return output.toString();
    }

    /** Runs a database action off the command thread and reports failures to the sender. */
    private static int run(CrackAuthPlugin plugin, CommandContext<CommandSource> context, Action action) {
        CommandSource source = context.getSource();
        plugin.database().execute(() -> {
            try {
                action.run(source);
            } catch (StoreException e) {
                plugin.logger().error("CrackAuth command failed: {}", e.getMessage());
                reply(plugin, source, "crackauth.database-error",
                        Map.of("error", String.valueOf(e.getMessage())));
            } catch (RuntimeException e) {
                plugin.logger().error("CrackAuth command failed", e);
                reply(plugin, source, "crackauth.failed", Map.of());
            }
        });
        return Command.SINGLE_SUCCESS;
    }

    private static void log(CrackAuthPlugin plugin, CommandSource source, Long id, String subject, Audit.Action action) {
        Audit.record(plugin.store(), id, source instanceof Player ? "admin/" + actor(source) : "console",
                subject, action, 200, null, System.currentTimeMillis());
    }

    private static void audit(CrackAuthPlugin plugin, CommandSource source, String target, long before)
            throws StoreException {
        Long id = null;
        if (!target.equals("-")) {
            var account = Usernames.valid(target) ? plugin.store().find(Usernames.key(target)) : Optional.<Account>empty();
            if (account.isEmpty()) {
                reply(plugin, source, "crackauth.no-account", Map.of("name", target));
                return;
            }
            id = account.get().id();
        }
        long since = System.currentTimeMillis() - plugin.settings().auditRetention().toMillis();
        List<Audit> events = plugin.store().audit(id, since, before, 11);
        if (events.isEmpty()) {
            reply(plugin, source, "crackauth.audit-empty", Map.of());
        }
        for (Audit event : events.stream().limit(10).toList()) {
            reply(plugin, source, "crackauth.audit-entry", Map.of(
                    "id", Long.toString(event.id()), "time", TIME.format(Instant.ofEpochMilli(event.time())),
                    "actor", event.actor(), "subject", event.subject(), "action", event.action(),
                    "result", Integer.toString(event.status()), "address", event.address() == null ? "-" : event.address()));
        }
        if (events.size() > 10) {
            reply(plugin, source, "crackauth.audit-more", Map.of("target", target, "before", Long.toString(events.get(9).id())));
        }
    }

    private static void status(CrackAuthPlugin plugin, CommandSource source, String name, Account.Status status)
            throws StoreException {
        String actor = actor(source);
        var target = plugin.store().changeStatus(Usernames.key(name), status);
        if (target.isEmpty()) {
            reply(plugin, source, "crackauth.no-account", Map.of("name", name));
            return;
        }
        reply(plugin, source, status == Account.Status.ACTIVE ? "crackauth.unbanned" : "crackauth.banned",
                Map.of("name", name));
        log(plugin, source, target.get().id(), name, status == Account.Status.ACTIVE ? Audit.Action.UNBAN : Audit.Action.BAN);
        plugin.logger().info("{} set CrackAuth account {} to {}", actor, name, status);
        if (status != Account.Status.ACTIVE) {
            disconnect(plugin, target.get().playerId());
        }
    }

    private static void rename(CrackAuthPlugin plugin, CommandSource source, String name, String next)
            throws StoreException {
        Optional<Account> found = Usernames.valid(name) ? plugin.store().find(Usernames.key(name)) : Optional.empty();
        if (found.isEmpty()) {
            reply(plugin, source, "crackauth.no-account", Map.of("name", name));
            return;
        }
        AccountRenamer.Result result = new AccountRenamer(plugin.store(), plugin.names())
                .rename(found.get(), next, System.currentTimeMillis());
        if (!result.ok()) {
            reply(plugin, source, "crackauth.rename-failed", Map.of("reason", result.message()));
            return;
        }
        Account account = result.account();
        reply(plugin, source, "crackauth.renamed", Map.of("old", found.get().username(), "name",
                account.username(), "uuid", account.playerId().toString()));
        log(plugin, source, account.id(), found.get().username() + " -> " + account.username(), Audit.Action.ADMIN_RENAME);
        plugin.logger().info("{} renamed CrackAuth account {} to {}", actor(source), found.get().username(),
                account.username());
        plugin.proxy().getPlayer(account.playerId()).filter(plugin::cracked)
                .ifPresent(player -> player.disconnect(plugin.messages().render("disconnect.renamed",
                        Map.of("name", account.username()))));
    }

    private static void delete(CrackAuthPlugin plugin, CommandSource source, String name) throws StoreException {
        var target = plugin.store().deleteAccount(Usernames.key(name));
        if (target.isEmpty()) {
            reply(plugin, source, "crackauth.no-account", Map.of("name", name));
            return;
        }
        reply(plugin, source, "crackauth.deleted", Map.of("name", name));
        log(plugin, source, target.get().id(), name, Audit.Action.DELETE);
        plugin.logger().info("{} deleted CrackAuth account {}", actor(source), name);
        disconnect(plugin, target.get().playerId());
    }

    private static void info(CrackAuthPlugin plugin, CommandSource source, String name) throws StoreException {
        Optional<Account> found = plugin.store().find(Usernames.key(name));
        if (found.isEmpty()) {
            reply(plugin, source, "crackauth.no-account", Map.of("name", name));
            return;
        }
        Account account = found.get();
        Messages messages = plugin.messages();
        boolean online = plugin.proxy().getPlayer(account.username()).filter(plugin::cracked).isPresent();
        Map<String, String> text = new HashMap<>();
        text.put("name", account.username());
        text.put("uuid", account.playerId().toString());
        text.put("signed-up", TIME.format(Instant.ofEpochMilli(account.createdAt())));
        text.put("browsers",
                Integer.toString(plugin.store().countWebSessions(account.id(), System.currentTimeMillis())));
        Map<String, Component> parts = new HashMap<>();
        parts.put("status", messages.render(account.status() == Account.Status.ACTIVE ? "crackauth.info-active"
                : "crackauth.info-disabled"));
        parts.put("online", online ? messages.render("crackauth.info-online") : Component.empty());
        parts.put("signed-up-from", account.createdAddress() == null ? Component.empty()
                : messages.render("crackauth.info-from", Map.of("address", account.createdAddress())));
        parts.put("invite", account.inviteId() == null ? Component.empty()
                : messages.render("crackauth.info-invite", Map.of("id", account.inviteId().toString())));
        parts.put("last-login", account.lastLoginAt() == null ? messages.render("crackauth.info-never")
                : messages.render("crackauth.info-last-login", Map.of(
                "time", TIME.format(Instant.ofEpochMilli(account.lastLoginAt())),
                "address", account.lastLoginAddress() == null ? "?" : account.lastLoginAddress())));
        parts.put("protected", plugin.store().nameProtected(Usernames.key(account.username()))
                ? messages.render("crackauth.info-protected", Map.of("name", account.username()))
                : Component.empty());
        reply(plugin, source, "crackauth.info", text, parts);
    }

    private static int invite(CrackAuthPlugin plugin, CommandContext<CommandSource> context, String usesText,
                              String expiryText) {
        CommandSource source = context.getSource();
        Integer uses;
        Long expiresAt;
        InviteLimits.Spec spec;
        try {
            uses = InviteLimits.uses(usesText);
            spec = InviteLimits.parse(expiryText);
            expiresAt = InviteLimits.expiry(spec.expiry(), Instant.now(), ZoneId.systemDefault());
        } catch (IllegalArgumentException e) {
            reply(plugin, source, "crackauth.invite-invalid", Map.of("reason", e.getMessage()));
            return 0;
        }
        return run(plugin, context, sender -> {
            String token = InviteTokens.generate();
            String actor = actor(sender);
            long id = plugin.store().createInvite(InviteTokens.hash(token), uses, expiresAt, actor,
                    System.currentTimeMillis(), spec.options());
            String link = InviteTokens.link(plugin.settings().web().publicUrl(), token);
            reply(plugin, sender, "crackauth.invite-created", Map.of("id", Long.toString(id)), Map.of(
                    "uses", uses(plugin.messages(), uses),
                    "expires", expires(plugin.messages(), expiresAt),
                    "link", Component.text(link).clickEvent(ClickEvent.copyToClipboard(link))));
            log(plugin, sender, null, "#" + id, Audit.Action.INVITE_CREATE);
            plugin.logger().info("{} created CrackAuth invite #{} ({})", actor, id, describe(uses, expiresAt));
        });
    }

    private static int inviteInfo(CrackAuthPlugin plugin, CommandContext<CommandSource> context, int page) {
        long id = LongArgumentType.getLong(context, "id");
        return run(plugin, context, source -> {
            var result = plugin.store().inviteInfo(id, (page - 1) * 20);
            if (result.isEmpty()) {
                reply(plugin, source, "crackauth.invite-unknown", Map.of("id", Long.toString(id)));
                return;
            }
            Invite invite = result.get().invite();
            var names = result.get().accounts();
            var options = invite.options();
            Map<String, String> fields = new HashMap<>();
            fields.put("id", Long.toString(id));
            fields.put("creator", java.util.Objects.toString(invite.createdBy(), "-"));
            fields.put("created", TIME.format(Instant.ofEpochMilli(invite.createdAt())));
            fields.put("used", invite.uses() + "/" + java.util.Objects.toString(invite.maxUses(), "∞"));
            fields.put("revoked", invite.revokedAt() == null ? "-" : TIME.format(Instant.ofEpochMilli(invite.revokedAt())));
            fields.put("name", java.util.Objects.toString(options.username(), "*"));
            fields.put("network", java.util.Objects.toString(options.networkLimit(), "∞"));
            fields.put("description", java.util.Objects.toString(options.description(), "-"));
            fields.put("accounts", names.isEmpty() ? "-" : String.join(", ", names.stream().limit(20).toList()));
            fields.put("page", Integer.toString(page));
            reply(plugin, source, "crackauth.invite-info", fields, Map.of("expires", expires(plugin.messages(), invite.expiresAt())));
            if (names.size() > 20) {
                reply(plugin, source, "crackauth.invite-more", Map.of("id", Long.toString(id), "page", Integer.toString(page + 1)));
            }
        });
    }

    private static void invites(CrackAuthPlugin plugin, CommandSource source) throws StoreException {
        List<Invite> invites = plugin.store().usableInvites(System.currentTimeMillis(), 50);
        Messages messages = plugin.messages();
        if (invites.isEmpty()) {
            reply(plugin, source, "crackauth.invites-none", Map.of());
            return;
        }
        List<Component> lines = new ArrayList<>();
        lines.add(messages.render("crackauth.invites-header", Map.of("count", Integer.toString(invites.size()))));
        for (Invite invite : invites) {
            String id = Long.toString(invite.id());
            Component used = invite.maxUses() == null
                    ? messages.render("crackauth.invites-used-unlimited", Map.of("uses", Integer.toString(invite.uses())))
                    : messages.render("crackauth.invites-used", Map.of("uses", Integer.toString(invite.uses()),
                    "max", invite.maxUses().toString()));
            String description = invite.options().description();
            lines.add(messages.render("crackauth.invites-entry", Map.of("id", id,
                    "description", description == null ? "" : " " + description), Map.of(
                    "used", used,
                    "expires", expires(messages, invite.expiresAt()),
                    "by", invite.createdBy() == null ? Component.empty()
                            : messages.render("crackauth.invites-by", Map.of("creator", invite.createdBy())),
                    "revoke", messages.render("crackauth.invites-revoke", Map.of("id", id)))));
        }
        reply(plugin, source, Component.join(JoinConfiguration.newlines(), lines));
    }

    private static void revoke(CrackAuthPlugin plugin, CommandSource source, long id) throws StoreException {
        if (!plugin.store().revokeInvite(id, System.currentTimeMillis())) {
            reply(plugin, source, "crackauth.revoke-missing", Map.of("id", Long.toString(id)));
            return;
        }
        reply(plugin, source, "crackauth.revoked", Map.of("id", Long.toString(id)));
        log(plugin, source, null, "#" + id, Audit.Action.INVITE_REVOKE);
        plugin.logger().info("{} revoked CrackAuth invite #{}", actor(source), id);
    }

    private static void policy(CrackAuthPlugin plugin, CommandSource source) {
        Settings settings = plugin.settings();
        List<Component> rules = new ArrayList<>();
        for (PasswordPolicy.Rule rule : settings.passwordPolicy().rules()) {
            rules.add(plugin.messages().render("crackauth.policy-rule", Map.of("rule", rule.description())));
        }
        reply(plugin, source, "crackauth.policy", Map.of(),
                Map.of("rules", Component.join(JoinConfiguration.newlines(), rules)));
    }

    private static Component uses(Messages messages, Integer uses) {
        if (uses == null) {
            return messages.render("crackauth.invite-uses-unlimited");
        }
        return uses == 1 ? messages.render("crackauth.invite-uses-one")
                : messages.render("crackauth.invite-uses-many", Map.of("count", uses.toString()));
    }

    private static Component expires(Messages messages, Long expiresAt) {
        return expiresAt == null ? messages.render("crackauth.invite-expires-never")
                : messages.render("crackauth.invite-expires-at",
                Map.of("time", TIME.format(Instant.ofEpochMilli(expiresAt))));
    }

    /** For the log, which stays in English whatever messages.yml says. */
    private static String describe(Integer uses, Long expiresAt) {
        return (uses == null ? "unlimited uses" : uses + (uses == 1 ? " use" : " uses")) + ", "
                + (expiresAt == null ? "never expires" : "expires " + TIME.format(Instant.ofEpochMilli(expiresAt)));
    }

    private static String actor(CommandSource source) {
        return source instanceof Player player ? player.getUsername() : "console";
    }

    private static void resetPassword(CrackAuthPlugin plugin, CommandSource source, String name)
            throws StoreException {
        if (!plugin.webRunning() || !plugin.settings().web().enabled()) {
            reply(plugin, source, "crackauth.reset-unavailable", Map.of());
            return;
        }
        String token = InviteTokens.generate();
        Optional<Account> found = plugin.store().issueReset(Usernames.key(name), InviteTokens.hash(token),
                System.currentTimeMillis() + RESET_LIFETIME.toMillis());
        if (found.isEmpty()) {
            reply(plugin, source, "crackauth.reset-inactive", Map.of("name", name));
            return;
        }
        Account account = found.get();
        String link = plugin.settings().web().publicUrl() + "/reset#" + token;
        reply(plugin, source, "crackauth.reset-link", Map.of("name", account.username(),
                "minutes", Long.toString(RESET_LIFETIME.toMinutes())), Map.of(
                "link", Component.text(link).clickEvent(ClickEvent.copyToClipboard(link))));
        log(plugin, source, account.id(), account.username(), Audit.Action.RESET_LINK);
        plugin.logger().info("{} issued a CrackAuth password reset link for {}", actor(source), account.username());
    }

    private static void signOut(CrackAuthPlugin plugin, CommandSource source, String name) throws StoreException {
        Optional<Account> found = plugin.store().find(Usernames.key(name));
        if (found.isEmpty()) {
            reply(plugin, source, "crackauth.no-account", Map.of("name", name));
            return;
        }
        var revoked = plugin.store().revokeAccess(found.get().id());
        plugin.signOutPlayer(found.get().playerId());
        int count = revoked.browsers();
        int forgotten = revoked.remembered();
        reply(plugin, source, "crackauth.signed-out",
                Map.of("name", found.get().username(), "count", Integer.toString(count)),
                Map.of("forgotten", forgotten == 0 ? Component.empty() : plugin.messages()
                        .render("crackauth.signed-out-forgotten", Map.of("count", Integer.toString(forgotten)))));
        log(plugin, source, found.get().id(), found.get().username(), Audit.Action.ADMIN_SIGNOUT);
        plugin.logger().info("{} signed every browser out of CrackAuth account {}", actor(source),
                found.get().username());
    }

    private static void protect(CrackAuthPlugin plugin, CommandSource source, String name) throws StoreException {
        // An all-zero UUID marks a name an administrator protected, rather than one a premium player was seen with.
        plugin.store().protectName(name, new java.util.UUID(0, 0), System.currentTimeMillis());
        plugin.proxy().getPlayer(name).filter(plugin::cracked)
                .ifPresent(player -> player.disconnect(plugin.messages().render("disconnect.name-claimed")));
        reply(plugin, source, "crackauth.protected", Map.of("name", name));
        log(plugin, source, null, name, Audit.Action.PROTECT);
        plugin.logger().info("{} protected the name {} from cracked use", actor(source), name);
    }

    private static void unprotect(CrackAuthPlugin plugin, CommandSource source, String name) throws StoreException {
        if (!plugin.names().unprotect(name)) {
            reply(plugin, source, "crackauth.unprotect-missing", Map.of("name", name));
            return;
        }
        reply(plugin, source, "crackauth.unprotected", Map.of("name", name));
        log(plugin, source, null, name, Audit.Action.UNPROTECT);
        plugin.logger().info("{} released the protected name {}", actor(source), name);
    }

    private static void reply(CrackAuthPlugin plugin, CommandSource source, String key, Map<String, String> text) {
        reply(plugin, source, key, text, Map.of());
    }

    private static void reply(CrackAuthPlugin plugin, CommandSource source, String key, Map<String, String> text,
                              Map<String, Component> parts) {
        source.sendMessage(plugin.messages().reply(key, text, parts));
    }

    /** Sends a message built from several, after prefixes.crackauth. */
    private static void reply(CrackAuthPlugin plugin, CommandSource source, Component message) {
        Component prefix = plugin.messages().render("prefixes.crackauth");
        source.sendMessage(prefix.append(message));
    }

    private static void disconnect(CrackAuthPlugin plugin, java.util.UUID playerId) {
        plugin.proxy().getPlayer(playerId).filter(plugin::cracked)
                .ifPresent(player -> player.disconnect(plugin.messages().render("disconnect.account-disabled")));
    }
}
