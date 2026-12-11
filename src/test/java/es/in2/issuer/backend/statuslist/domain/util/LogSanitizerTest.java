package es.in2.issuer.backend.statuslist.domain.util;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;

class LogSanitizerTest {

    @ParameterizedTest
    @ValueSource(strings = {
            "​", "‌", "‍", "‎", "‏",
            "‪", "‫", "‬", "‭", "‮",
            "⁠", "⁦", "⁧", "⁨", "⁩",
            "﻿", "­", "󠀁"})
    void sanitize_removesEveryUnicodeFormatCharacter(String formatCharacter) {
        assertThat(LogSanitizer.sanitize("abc" + formatCharacter + "def", LogSanitizer.MAX_VALUE_LENGTH))
                .isEqualTo("abcdef");
    }

    @Test
    void sanitize_keepsTheVisibleTextAroundTheRemovedCharacters() {
        assertThat(LogSanitizer.sanitize("Baja‮ del​ empleado\n", LogSanitizer.MAX_VALUE_LENGTH))
                .isEqualTo("Baja del empleado");
    }

    @Test
    void sanitize_stillRemovesControlCharactersAndUnicodeLineBreaks() {
        assertThat(LogSanitizer.sanitize("a\rb\u0007c\u0085d e f", LogSanitizer.MAX_VALUE_LENGTH))
                .isEqualTo("abcdef");
    }

    @Test
    void sanitize_appliesTheLimitAfterRemovingThem() {
        String value = "​".repeat(10) + "x".repeat(5);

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
        assertThat(LogSanitizer.quoteIfNeeded("id‮-1", LogSanitizer.MAX_VALUE_LENGTH)).isEqualTo("id-1");
    }

    @Test
    void forbiddenLogChars_findsAFormatCharacter() {
        assertThat(LogSanitizer.FORBIDDEN_LOG_CHARS.matcher("msg-1⁦").find()).isTrue();
    }
}
