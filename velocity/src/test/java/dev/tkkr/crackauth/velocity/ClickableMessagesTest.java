package dev.tkkr.crackauth.velocity;

import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.event.ClickEvent;
import net.kyori.adventure.text.serializer.plain.PlainTextComponentSerializer;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ClickableMessagesTest {
    private final Messages messages = new Messages(Map.of(), "https://cracked.example.net", "cracked.example.net");

    @Test
    void placeholdersInsideAClickAreFilledAndEscaped() {
        assertEquals("<click:suggest_command:\"/crackauth revoke 12\">x</click>",
                ClickArguments.fill("<click:suggest_command:\"/crackauth revoke <id>\">x</click>", Map.of("id", "12")));
        assertEquals("<click:run_command:'/a it\\'s'>", ClickArguments.fill("<click:run_command:'/a <v>'>",
                Map.of("v", "it's")));
        // Unknown placeholders stay as written; text outside clicks isn't touched.
        assertEquals("<id> <click:run_command:\"/a <other>\">", ClickArguments.fill(
                "<id> <click:run_command:\"/a <other>\">", Map.of("id", "1")));

        // A value can't close the argument and add its own formatting.
        Messages custom = new Messages(Map.of("crackauth.deleted",
                "<click:suggest_command:\"/crackauth info <name>\">Deleted <name>.</click>"), "u", "h");
        Component message = custom.render("crackauth.deleted", Map.of("name", "x\"><red>y"));
        assertEquals("Deleted x\"><red>y.", PlainTextComponentSerializer.plainText().serialize(message));
        assertEquals(List.of(ClickEvent.suggestCommand("/crackauth info x\"><red>y")), clicks(message));
    }

    @Test
    void completeCommandsRunAndOthersAreFilledIn() {
        assertEquals(List.of(ClickEvent.runCommand("/crackauth help")), clicks(messages.render("crackauth.status-help")));
        Component entry = messages.render("crackauth.help-entry",
                Map.of("usage", "/crackauth ban <name>", "suggestion", "/crackauth ban "));
        assertEquals("/crackauth ban <name>", PlainTextComponentSerializer.plainText().serialize(entry));
        assertEquals(List.of(ClickEvent.suggestCommand("/crackauth ban ")), clicks(entry));
        assertEquals("CrackAuth » Running CrackAuth v0.1.0 by tkkr", PlainTextComponentSerializer.plainText()
                .serialize(messages.reply("crackauth.status", Map.of("version", "0.1.0"))));
        assertEquals(List.of(ClickEvent.runCommand("/crackauth reload")),
                clicks(messages.render("crackauth.policy", Map.of(), Map.of("rules", Component.empty()))));

        assertEquals(List.of(ClickEvent.suggestCommand("/crackauth revoke 7")),
                clicks(messages.render("crackauth.invites-revoke", Map.of("id", "7"))));
        assertEquals(List.of(ClickEvent.suggestCommand("/crackauth rename Alice ")),
                clicks(messages.render("crackauth.info-protected", Map.of("name", "Alice"))));
        assertEquals(List.of(ClickEvent.suggestCommand("/login ")),
                clicks(messages.render("login.prompt-password", Map.of("seconds", "60"))));
        assertEquals("Log in with /login <password> within 60 seconds.", PlainTextComponentSerializer.plainText()
                .serialize(messages.render("login.prompt-password", Map.of("seconds", "60"))));
    }

    private static List<ClickEvent> clicks(Component component) {
        List<ClickEvent> found = new ArrayList<>();
        collect(component, null, found);
        return found;
    }

    private static void collect(Component component, ClickEvent inherited, List<ClickEvent> found) {
        ClickEvent own = component.clickEvent();
        if (own != null && own != inherited && !found.contains(own)) {
            found.add(own);
        }
        component.children().forEach(child -> collect(child, own == null ? inherited : own, found));
    }
}
