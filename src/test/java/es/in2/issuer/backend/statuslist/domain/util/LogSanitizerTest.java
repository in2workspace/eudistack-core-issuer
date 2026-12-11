package es.in2.issuer.backend.statuslist.domain.util;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;

class LogSanitizerTest {

    @ParameterizedTest
    @ValueSource(strings = {
            "\u200B", "\u200C", "\u200D", "\u200E", "\u200F",
            "\u202A", "\u202B", "\u202C", "\u202D", "\u202E",
            "\u2060", "\u2066", "\u2067", "\u2068", "\u2069",
            "\uFEFF", "\u00AD", "\uDB40\uDC01"})
    void sanitize_removesEveryUnicodeFormatCharacter(String formatCharacter) {
        assertThat(LogSanitizer.sanitize("abc" + formatCharacter + "def", LogSanitizer.MAX_VALUE_LENGTH))
                .isEqualTo("abcdef");
    }

    @Test
    void sanitize_keepsTheVisibleTextAroundTheRemovedCharacters() {
        assertThat(LogSanitizer.sanitize("Baja\u202E del\u200B empleado\n", LogSanitizer.MAX_VALUE_LENGTH))
                .isEqualTo("Baja del empleado");
    }

    @Test
    void sanitize_stillRemovesControlCharactersAndUnicodeLineBreaks() {
        assertThat(LogSanitizer.sanitize("a\rb\u0007c\u0085d\u2028e\u2029f", LogSanitizer.MAX_VALUE_LENGTH))
                .isEqualTo("abcdef");
    }

    @Test
    void sanitize_appliesTheLimitAfterRemovingThem() {
        String value = "\u200B".repeat(10) + "x".repeat(5);

        assertThat(LogSanitizer.sanitize(value, 5)).isEqualTo("xxxxx");
    }

    @Test
    void sanitize_doesNotCutASurrogatePair() {
        assertThat(LogSanitizer.sanitize("a😀b", 2)).isEqualTo("a😀");
    }

    @Test
    void sanitize_null_isNull() {
        assertThat(LogSanitizer.sanitize(null, LogSanitizer.MAX_VALUE_LENGTH)).isNull();
    }

    @Test
    void quoteIfNeeded_removesThemBeforeDecidingOnQuotes() {
        assertThat(LogSanitizer.quoteIfNeeded("id\u202E-1", LogSanitizer.MAX_VALUE_LENGTH)).isEqualTo("id-1");
    }

    @Test
    void forbiddenLogChars_findsAFormatCharacter() {
        assertThat(LogSanitizer.FORBIDDEN_LOG_CHARS.matcher("msg-1\u2066").find()).isTrue();
    }
}
