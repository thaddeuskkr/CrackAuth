package dev.tkkr.crackauth.velocity;

import com.velocitypowered.api.proxy.Player;

/** Tells LuckPerms a player's CrackAuth contexts changed. Does nothing when LuckPerms isn't installed. */
interface ContextSignal {
    ContextSignal NONE = new ContextSignal() {
        @Override
        public void update(Player player) {
        }

        @Override
        public void close() {
        }
    };

    void update(Player player);

    void close();
}
