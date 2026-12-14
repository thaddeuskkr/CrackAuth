package dev.tkkr.crackauth.velocity.mojang;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** Asks Mojang whether a name belongs to a Minecraft account, caching answers for a while. */
public class PremiumNames {
    /** What Mojang said about a name. */
    public enum Answer { PREMIUM, FREE, UNKNOWN }

    // Short, so a name a Mojang account takes stops working for cracked access soon even before that player joins.
    private static final Duration CACHE = Duration.ofMinutes(10);
    private static final String LOOKUP = "https://api.mojang.com/users/profiles/minecraft/";

    private record Cached(Answer answer, long expiresAt) {
    }

    private final HttpClient client = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();
    private final Map<String, Cached> cache = new ConcurrentHashMap<>();

    /** Blocks for up to about ten seconds. {@link Answer#UNKNOWN} means Mojang could not be asked or did not answer. */
    public Answer lookup(String name, long now) {
        String key = name.toLowerCase(Locale.ROOT);
        Cached cached = cache.get(key);
        if (cached != null && cached.expiresAt > now) {
            return cached.answer;
        }
        Answer answer = ask(name);
        if (answer != Answer.UNKNOWN) {
            if (cache.size() > 10_000) {
                cache.values().removeIf(entry -> entry.expiresAt <= now);
            }
            cache.put(key, new Cached(answer, now + CACHE.toMillis()));
        }
        return answer;
    }

    /** Drops a cached answer, for when the proxy learns more than Mojang's API said. */
    public void forget(String name) {
        cache.remove(name.toLowerCase(Locale.ROOT));
    }

    protected Answer ask(String name) {
        // The caller has already checked the name against [A-Za-z0-9_]{3,16}, so it is safe in a path.
        HttpRequest request = HttpRequest.newBuilder(URI.create(LOOKUP + name))
                .timeout(Duration.ofSeconds(5))
                .header("Accept", "application/json")
                .header("User-Agent", "CrackAuth")
                .GET()
                .build();
        try {
            int status = client.send(request, HttpResponse.BodyHandlers.discarding()).statusCode();
            return switch (status) {
                case 200 -> Answer.PREMIUM;
                case 204, 404 -> Answer.FREE;
                default -> Answer.UNKNOWN;
            };
        } catch (IOException e) {
            return Answer.UNKNOWN;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return Answer.UNKNOWN;
        }
    }
}
