package dev.tkkr.crackauth.velocity;

import com.velocitypowered.api.proxy.Player;
import net.luckperms.api.LuckPerms;
import net.luckperms.api.LuckPermsProvider;
import net.luckperms.api.context.ContextCalculator;
import net.luckperms.api.context.ContextConsumer;
import net.luckperms.api.context.ContextSet;
import net.luckperms.api.context.ImmutableContextSet;

import java.util.function.Predicate;

/**
 * Registers two LuckPerms contexts for every player on the proxy:
 * {@code crackauth:offline} is true for players who skipped Mojang authentication, and
 * {@code crackauth:authenticated} is false while such a player has yet to log in. Only loaded when LuckPerms is.
 */
final class LuckPermsContexts implements ContextCalculator<Player>, ContextSignal {
    static final String OFFLINE = "crackauth:offline";
    static final String AUTHENTICATED = "crackauth:authenticated";

    private final LuckPerms luckPerms;
    private final Predicate<Player> cracked;
    private final Predicate<Player> locked;

    private LuckPermsContexts(LuckPerms luckPerms, Predicate<Player> cracked, Predicate<Player> locked) {
        this.luckPerms = luckPerms;
        this.cracked = cracked;
        this.locked = locked;
    }

    static ContextSignal register(Predicate<Player> cracked, Predicate<Player> locked) {
        LuckPerms luckPerms = LuckPermsProvider.get();
        LuckPermsContexts contexts = new LuckPermsContexts(luckPerms, cracked, locked);
        luckPerms.getContextManager().registerCalculator(contexts);
        return contexts;
    }

    @Override
    public void calculate(Player target, ContextConsumer consumer) {
        // Called on any thread, often; it only reads in-memory state.
        consumer.accept(OFFLINE, Boolean.toString(cracked.test(target)));
        consumer.accept(AUTHENTICATED, Boolean.toString(!locked.test(target)));
    }

    @Override
    public ContextSet estimatePotentialContexts() {
        return ImmutableContextSet.builder()
                .add(OFFLINE, "true").add(OFFLINE, "false")
                .add(AUTHENTICATED, "true").add(AUTHENTICATED, "false")
                .build();
    }

    @Override
    public void update(Player player) {
        luckPerms.getContextManager().signalContextUpdate(player);
    }

    @Override
    public void close() {
        luckPerms.getContextManager().unregisterCalculator(this);
    }
}
