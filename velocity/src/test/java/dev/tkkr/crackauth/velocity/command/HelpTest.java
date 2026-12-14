package dev.tkkr.crackauth.velocity.command;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class HelpTest {
    @Test
    void aClickFillsInTheCommandUpToItsFirstArgument() {
        assertEquals("/crackauth ban ", AdminCommand.suggestion("/crackauth ban <name>"));
        assertEquals("/crackauth rename ", AdminCommand.suggestion("/crackauth rename <name> <new name>"));
        assertEquals("/crackauth invite ", AdminCommand.suggestion("/crackauth invite [uses|unlimited] [expiry]"));
        assertEquals("/crackauth invites", AdminCommand.suggestion("/crackauth invites"));
    }
}
