package dev.tkkr.crackauth.velocity.mojang;

import dev.tkkr.crackauth.common.Usernames;
import dev.tkkr.crackauth.velocity.storage.AccountStore;
import dev.tkkr.crackauth.velocity.storage.StoreException;

/**
 * Decides whether a name may be used without a Minecraft account. A name is off limits when a premium player has
 * ever joined the proxy with it, or when Mojang says an account has it now. When Mojang can't be asked, the answer
 * is {@link PremiumNames.Answer#UNKNOWN}, and every caller treats that as "not allowed".
 */
public final class NameGuard {
    private final AccountStore store;
    private final PremiumNames premium;

    public NameGuard(AccountStore store, PremiumNames premium) {
        this.store = store;
        this.premium = premium;
    }

    public PremiumNames.Answer check(String name, long now) throws StoreException {
        if (store.nameProtected(Usernames.key(name))) {
            return PremiumNames.Answer.PREMIUM;
        }
        return premium.lookup(name, now);
    }

    /** Records a premium player's name, so it is protected from now on. */
    public void premiumJoined(String name, java.util.UUID id, long now) throws StoreException {
        premium.forget(name);
        store.protectName(name, id, now);
    }

    /** The first lookup after a manual release must check Mojang again. */
    public boolean unprotect(String name) throws StoreException {
        premium.forget(name);
        return store.unprotectName(Usernames.key(name));
    }

    public PremiumNames premium() {
        return premium;
    }
}
