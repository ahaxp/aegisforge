//! Bilingual message catalog (Polish and English, plus a `pl-en` mode for
//! reports).
//!
//! Keys are stable snake_case strings. An unknown key returns the key itself
//! instead of panicking, so a missing translation degrades the UI instead of
//! killing a scan. Tests enforce that both languages are always present and
//! that keys stay unique.

use serde::{Deserialize, Serialize};

/// User interface and report language.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Lang {
    /// Polish.
    #[default]
    Pl,
    /// English.
    En,
    /// Both languages in one report; UI messages fall back to English.
    #[serde(rename = "pl-en")]
    PlEn,
}

impl Lang {
    /// Parses `pl`, `polski`, `en`, `english`, `pl-en` or `pl+en` (case
    /// insensitive).
    pub fn parse(raw: &str) -> Option<Lang> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "pl" | "polski" | "polish" => Some(Lang::Pl),
            "en" | "angielski" | "english" => Some(Lang::En),
            "pl-en" | "pl_en" | "pl+en" | "bilingual" | "both" => Some(Lang::PlEn),
            _ => None,
        }
    }

    /// Code used in configuration, file names and reports.
    pub fn code(self) -> &'static str {
        match self {
            Lang::Pl => "pl",
            Lang::En => "en",
            Lang::PlEn => "pl-en",
        }
    }

    /// The next single language, for a UI toggle.
    pub fn toggled(self) -> Lang {
        match self {
            Lang::Pl => Lang::En,
            Lang::En | Lang::PlEn => Lang::Pl,
        }
    }
}

impl std::fmt::Display for Lang {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.code())
    }
}

type Entry = (&'static str, &'static str, &'static str);

/// `(key, Polish, English)` entries. Keep this list alphabetically sorted.
const CATALOG: &[Entry] = &[
    (
        "app.tagline",
        "Warsztat bezpieczeństwa z pilnowaniem zakresu.",
        "A scope-guarded security workbench.",
    ),
    (
        "audit.broken",
        "Łańcuch audytu jest przerwany.",
        "The audit chain is broken.",
    ),
    (
        "audit.empty",
        "Dziennik audytu jest pusty.",
        "The audit log is empty.",
    ),
    (
        "audit.header",
        "Weryfikacja dziennika audytu",
        "Audit log verification",
    ),
    (
        "audit.legacy",
        "wpisów sprzed łańcucha",
        "records before the chain",
    ),
    (
        "audit.ok",
        "Łańcuch audytu jest spójny.",
        "The audit chain is intact.",
    ),
    ("audit.records", "wpisów", "records"),
    (
        "config.created",
        "Utworzono konfigurację.",
        "Configuration created.",
    ),
    (
        "config.exists",
        "Konfiguracja już istnieje — nie nadpisuję.",
        "Configuration already exists — not overwriting.",
    ),
    ("doctor.db", "Baza wyników", "Findings store"),
    (
        "doctor.missing",
        "Brak w PATH -> zainstaluj:",
        "Not found in PATH -> install:",
    ),
    (
        "doctor.missing_plain",
        "Brak w PATH (manifest bez podpowiedzi instalacji)",
        "Not found in PATH (the manifest has no install hints)",
    ),
    ("doctor.ready", "Narzędzie gotowe.", "Tool is ready."),
    ("error.generic", "Wystąpił błąd.", "Something went wrong."),
    (
        "parse.failed",
        "Nie udało się sparsować wyniku narzędzia.",
        "Could not parse the tool output.",
    ),
    (
        "report.empty",
        "Brak wyników do raportu.",
        "Nothing to report yet.",
    ),
    (
        "report.title",
        "Raport z zaangażowania",
        "Engagement report",
    ),
    (
        "run.blocked",
        "Zablokowane przez scope guard — proces nie został uruchomiony.",
        "Blocked by the scope guard — no process was started.",
    ),
    (
        "run.failed",
        "Narzędzie zakończyło się błędem.",
        "The tool exited with an error.",
    ),
    (
        "run.lab_safe_blocked",
        "Tryb --lab-safe blokuje profile wysokiego ryzyka.",
        "Lab-safe mode refuses high-risk profiles.",
    ),
    (
        "run.no_normalizer",
        "Narzędzie nie ma normalizatora — surowy wynik zapisano w pliku.",
        "This tool has no normalizer — the raw output was kept.",
    ),
    (
        "run.no_records",
        "Narzędzie coś wypisało, ale normalizator nie zapisał żadnych rekordów.",
        "The tool produced output, but the normalizer recorded nothing.",
    ),
    (
        "run.not_allowed",
        "Program spoza listy allow_binaries — proces nie został uruchomiony.",
        "Binary not in allow_binaries — no process was started.",
    ),
    (
        "run.planned",
        "Plan gotowy (dry run), nic nie uruchomiono.",
        "Plan rendered (dry run); nothing was executed.",
    ),
    (
        "run.risk_blocked",
        "Profil wymaga potwierdzenia ryzyka — użyj --confirm.",
        "The profile needs a risk confirmation — pass --confirm.",
    ),
    (
        "run.succeeded",
        "Narzędzie zakończyło się poprawnie.",
        "The tool finished successfully.",
    ),
    (
        "run.timed_out",
        "Przekroczono limit czasu — proces został zatrzymany.",
        "The timeout was exceeded — the process was killed.",
    ),
    (
        "scope.allowed",
        "Cel jest w zakresie zaangażowania.",
        "Target is inside the engagement scope.",
    ),
    (
        "scope.denied.denied_by_rule",
        "Cel jest jawnie zablokowany regułą deny w zakresie.",
        "Target is explicitly refused by a deny rule in the scope.",
    ),
    ("scope.denied.empty", "Cel jest pusty.", "Target is empty."),
    (
        "scope.denied.expired",
        "Zaangażowanie wygasło — wszystkie cele są zablokowane.",
        "The engagement expired — every target is blocked.",
    ),
    (
        "scope.denied.invalid",
        "To nie jest poprawny adres, sieć ani domena.",
        "That is not a valid address, network or domain.",
    ),
    (
        "scope.denied.not_listed",
        "Poza zakresem zaangażowania (brak pasującego CIDR lub domeny).",
        "Outside of the engagement scope (no matching CIDR or domain).",
    ),
    (
        "scope.denied.resolved_outside_scope",
        "Domena rozwiązuje się na adres poza dozwolonymi sieciami.",
        "The domain resolves to an address outside the allowed networks.",
    ),
    (
        "scope.denied.unresolved",
        "Nie udało się rozwiązać domeny — brak potwierdzonego adresu.",
        "The domain did not resolve, so no address was confirmed.",
    ),
    ("scope.header", "Zakres zaangażowania", "Engagement scope"),
    (
        "scope.no_rules",
        "Brak reguł — wszystko jest zablokowane.",
        "No rules yet — everything is blocked.",
    ),
    (
        "tools.none",
        "Brak manifestów w katalogu.",
        "No manifests found in the directory.",
    ),
    (
        "tui.boot",
        "inicjalizacja warsztatu",
        "initializing workbench",
    ),
    ("tui.detail.description", "Opis", "Description"),
    (
        "tui.detail.empty",
        "wybierz wiersz, aby zobaczyć szczegóły",
        "select a row to inspect it",
    ),
    ("tui.detail.evidence", "Dowód", "Evidence"),
    ("tui.detail.title", "Szczegóły", "Details"),
    (
        "tui.empty",
        "Brak dowodów — uruchom narzędzie i wróć do pulpitu.",
        "No evidence yet — run a tool, then reopen the dashboard.",
    ),
    ("tui.findings.title", "Znaleziska", "Findings"),
    ("tui.key.lang", "język", "language"),
    ("tui.key.quit", "wyjście", "quit"),
    ("tui.key.refresh", "odśwież", "refresh"),
    ("tui.key.select", "wybór", "selection"),
    ("tui.key.tabs", "zakładki", "tabs"),
    (
        "tui.overview.risk",
        "Rozkład wagi znalezisk",
        "Severity distribution",
    ),
    (
        "tui.overview.title",
        "Przegląd zaangażowania",
        "Engagement overview",
    ),
    ("tui.runs.latest", "Ostatnie przebiegi", "Latest runs"),
    ("tui.runs.title", "Przebiegi narzędzi", "Tool runs"),
    (
        "tui.subtitle",
        "warsztat z pilnowaniem zakresu",
        "scope-guarded security workbench",
    ),
    ("tui.tab.findings", "Znaleziska", "Findings"),
    ("tui.tab.overview", "Przegląd", "Overview"),
    ("tui.tab.runs", "Przebiegi", "Runs"),
    ("tui.welcome.engagement", "zaangażowanie", "engagement"),
    (
        "tui.welcome.press",
        "naciśnij dowolny klawisz",
        "press any key",
    ),
    ("tui.welcome.scope", "zakres", "scope"),
    (
        "tui.welcome.scope_missing",
        "brak scope.json — uruchom `aegis init`",
        "no scope.json — run `aegis init`",
    ),
    ("tui.welcome.scope_ready", "gotowy", "ready"),
];

/// Translates a catalog key; unknown keys are returned unchanged and
/// [`Lang::PlEn`] falls back to English, because a single UI label cannot
/// carry two languages (reports render both explicitly).
pub fn translate(lang: Lang, key: &'static str) -> &'static str {
    let polish = lang == Lang::Pl;
    CATALOG
        .iter()
        .find(|entry| entry.0 == key)
        .map(|entry| if polish { entry.1 } else { entry.2 })
        .unwrap_or(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_language_codes() {
        assert_eq!(Lang::parse("PL"), Some(Lang::Pl));
        assert_eq!(Lang::parse("english"), Some(Lang::En));
        assert_eq!(Lang::parse("de"), None);
    }

    #[test]
    fn every_entry_has_both_languages() {
        for (key, pl, en) in CATALOG {
            assert!(!key.is_empty());
            assert!(!pl.trim().is_empty(), "missing Polish for {key}");
            assert!(!en.trim().is_empty(), "missing English for {key}");
        }
    }

    #[test]
    fn keys_are_unique_and_sorted() {
        let mut previous = "";
        for (key, _, _) in CATALOG {
            assert!(previous < *key, "{key} is duplicated or out of order");
            previous = key;
        }
    }

    #[test]
    fn translates_and_falls_back_to_the_key() {
        assert!(translate(Lang::Pl, "scope.allowed").contains("zakresie"));
        assert!(translate(Lang::En, "scope.allowed").contains("scope"));
        assert_eq!(translate(Lang::En, "missing.key"), "missing.key");
    }
}
