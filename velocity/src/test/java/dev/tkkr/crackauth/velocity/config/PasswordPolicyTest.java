package dev.tkkr.crackauth.velocity.config;

import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PasswordPolicyTest {
    private static final PasswordPolicy STRICT = new PasswordPolicy(12, 20, true, true, true, true, true);

    @Test
    void listsOnlyTheRulesItEnforces() {
        PasswordPolicy loose = new PasswordPolicy(10, 128, false, false, false, false, false);
        assertEquals(List.of("length"), loose.rules().stream().map(PasswordPolicy.Rule::id).toList());
        assertEquals(List.of("length", "lowercase", "uppercase", "digit", "symbol", "username"),
                STRICT.rules().stream().map(PasswordPolicy.Rule::id).toList());
    }

    @Test
    void reportsEveryBrokenRule() {
        assertEquals(List.of(), STRICT.problems("Steve", "Correct-h0rse!"));
        assertEquals(5, STRICT.problems("Steve", "").size());
        assertEquals(List.of("A digit"), STRICT.problems("Steve", "Correct-horse!"));
        assertEquals(List.of("A symbol, such as ! or #"), STRICT.problems("Steve", "Correct horse 1"));
        assertEquals(List.of("Doesn't contain your Minecraft name"), STRICT.problems("Steve", "my-STEVE-pass1"));
        assertEquals(List.of("12 to 20 characters"), STRICT.problems("Steve", "Correct-h0rse-battery!"));
    }

    @Test
    void countsCharactersNotUtf16Units() {
        PasswordPolicy policy = new PasswordPolicy(4, 4, false, false, false, false, false);
        assertEquals(List.of(), policy.problems("Steve", "🙂🙂🙂🙂"));
    }

    @Test
    void generatedPasswordsMeetThePolicy() {
        SecureRandom random = new SecureRandom();
        for (int i = 0; i < 200; i++) {
            String password = STRICT.generate(random);
            assertTrue(STRICT.problems("Steve", password).isEmpty(), password);
        }
        PasswordPolicy exact = new PasswordPolicy(30, 30, false, false, false, false, false);
        assertEquals(30, exact.generate(random).length());
    }
}
