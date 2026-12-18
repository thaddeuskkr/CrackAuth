package dev.tkkr.crackauth.velocity.command;

import com.velocitypowered.api.command.CommandSource;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Proxy;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.*;

class AdminCommandTest {
    private static CommandSource source(String permission) {
        return (CommandSource) Proxy.newProxyInstance(CommandSource.class.getClassLoader(),
                new Class<?>[]{CommandSource.class}, (proxy, method, args) -> {
                    if (method.getName().equals("hasPermission")) return permission.equals(args[0]);
                    throw new AssertionError(method);
                });
    }

    @Test
    void staffCanUseOnlyTheirDelegatedCommandsAndAdminsKeepAllCommands() {
        var tree = AdminCommand.tree(null).build();
        assertFalse(tree.canUse(source("crackauth.user")));
        var admin = source("crackauth.admin");
        assertTrue(tree.canUse(admin));
        assertTrue(tree.getChildren().stream().allMatch(node -> node.canUse(admin)));
        for (var group : java.util.Map.of(
                "invite", Set.of("help", "invite", "invites", "inviteinfo", "revoke"),
                "moderate", Set.of("help", "ban", "unban", "signout"),
                "reset", Set.of("help", "resetpassword"),
                "diagnostics", Set.of("help", "doctor", "status"),
                "audit", Set.of("help", "audit"),
                "protect", Set.of("help", "protect", "unprotect"),
                "delete", Set.of("help", "delete")).entrySet()) {
            var staff = source("crackauth.admin." + group.getKey());
            assertTrue(tree.canUse(staff));
            assertEquals(group.getValue(), tree.getChildren().stream().filter(node -> node.canUse(staff))
                    .map(node -> node.getName()).collect(Collectors.toSet()));
        }
    }
}
