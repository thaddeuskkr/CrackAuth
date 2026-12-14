package dev.tkkr.crackauth.velocity;

import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Fills placeholders inside the quoted argument of a {@code <click>} tag, which MiniMessage would otherwise keep as
 * written. A template such as {@code <click:suggest_command:"/crackauth revoke <id>">} then fills in that invite's
 * number. Values are escaped for the quote, so they stay inside the argument and are never parsed as formatting.
 */
final class ClickArguments {
    private static final Pattern CLICK = Pattern.compile(
            "<click:([a-zA-Z_]+):(?:'((?:[^'\\\\]|\\\\.)*)'|\"((?:[^\"\\\\]|\\\\.)*)\")>");
    private static final Pattern PLACEHOLDER = Pattern.compile("<([a-zA-Z0-9_-]+)>");

    private ClickArguments() {
    }

    static String fill(String template, Map<String, String> values) {
        if (!template.contains("<click:")) {
            return template;
        }
        Matcher click = CLICK.matcher(template);
        StringBuilder output = new StringBuilder();
        while (click.find()) {
            char quote = click.group(2) != null ? '\'' : '"';
            String argument = click.group(2) != null ? click.group(2) : click.group(3);
            Matcher placeholder = PLACEHOLDER.matcher(argument);
            StringBuilder filled = new StringBuilder();
            while (placeholder.find()) {
                String value = values.get(placeholder.group(1));
                placeholder.appendReplacement(filled, Matcher.quoteReplacement(
                        value == null ? placeholder.group() : escape(value, quote)));
            }
            placeholder.appendTail(filled);
            click.appendReplacement(output, Matcher.quoteReplacement(
                    "<click:" + click.group(1) + ":" + quote + filled + quote + ">"));
        }
        return click.appendTail(output).toString();
    }

    private static String escape(String value, char quote) {
        StringBuilder output = new StringBuilder(value.length());
        for (char next : value.toCharArray()) {
            if (next == '\\' || next == quote) {
                output.append('\\');
            }
            output.append(next);
        }
        return output.toString();
    }
}
