//! Cryptographically secure password/passphrase generation and local
//! password strength estimation.

use std::collections::HashSet;
use std::sync::LazyLock;

use rand_core::{OsRng, RngCore};

use crate::error::{Error, Result};
use crate::platform::WORDLIST_RAW;

pub const LOWERCASE: &str = "abcdefghijklmnopqrstuvwxyz";
pub const UPPERCASE: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
pub const DIGITS: &str = "0123456789";
pub const SYMBOLS: &str = "!@#$%^&*()-_=+[]{};:,.?/";
pub const AMBIGUOUS: &str = "Il1O0o|`'\"{}[]()/\\";

pub const DEFAULT_LENGTH: usize = 24;
pub const DEFAULT_WORDS: usize = 5;
pub const MIN_LENGTH: usize = 4;
pub const MAX_LENGTH: usize = 4096;
pub const MIN_WORDS: usize = 3;
pub const MAX_WORDS: usize = 32;

static WORDLIST: LazyLock<Vec<&'static str>> = LazyLock::new(|| {
    WORDLIST_RAW
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect()
});

const COMMON_WEAK: &[&str] = &[
    "123456",
    "password",
    "123456789",
    "12345",
    "12345678",
    "qwerty",
    "1234567",
    "111111",
    "1234567890",
    "123123",
    "abc123",
    "password1",
    "iloveyou",
    "admin",
    "welcome",
    "monkey",
    "letmein",
    "dragon",
    "football",
    "master",
    "sunshine",
    "princess",
    "login",
    "passw0rd",
];

#[derive(Clone, Debug)]
pub struct PasswordOptions {
    pub length: usize,
    pub use_lower: bool,
    pub use_upper: bool,
    pub use_digits: bool,
    pub use_symbols: bool,
    pub avoid_ambiguous: bool,
}

impl Default for PasswordOptions {
    fn default() -> Self {
        Self {
            length: DEFAULT_LENGTH,
            use_lower: true,
            use_upper: true,
            use_digits: true,
            use_symbols: true,
            avoid_ambiguous: false,
        }
    }
}

fn uniform_index(rng: &mut OsRng, max: usize) -> usize {
    debug_assert!(max > 0);
    let range = u64::from(u32::MAX) + 1;
    let max_u64 = max as u64;
    let bound = (range / max_u64) * max_u64;
    loop {
        let value = u64::from(rng.next_u32());
        if value < bound {
            return (value % max_u64) as usize;
        }
    }
}

fn pick(rng: &mut OsRng, pool: &[char]) -> char {
    pool[uniform_index(rng, pool.len())]
}

fn filtered_class(class: &str, avoid_ambiguous: bool) -> Vec<char> {
    class
        .chars()
        .filter(|ch| !avoid_ambiguous || !AMBIGUOUS.contains(*ch))
        .collect()
}

/// Generate a random password, guaranteeing at least one character from every
/// enabled character class. Uses `rand_core::OsRng` (OS CSPRNG) with
/// rejection sampling to avoid modulo bias.
pub fn generate_password(options: &PasswordOptions) -> Result<String> {
    if options.length < MIN_LENGTH {
        return Err(Error::msg(format!(
            "Password length must be at least {MIN_LENGTH} characters."
        )));
    }
    if options.length > MAX_LENGTH {
        return Err(Error::msg(format!(
            "Password length must be at most {MAX_LENGTH} characters."
        )));
    }

    let mut classes: Vec<Vec<char>> = Vec::new();
    if options.use_lower {
        classes.push(filtered_class(LOWERCASE, options.avoid_ambiguous));
    }
    if options.use_upper {
        classes.push(filtered_class(UPPERCASE, options.avoid_ambiguous));
    }
    if options.use_digits {
        classes.push(filtered_class(DIGITS, options.avoid_ambiguous));
    }
    if options.use_symbols {
        classes.push(filtered_class(SYMBOLS, options.avoid_ambiguous));
    }
    classes.retain(|class| !class.is_empty());
    if classes.is_empty() {
        return Err(Error::msg("At least one character class must be enabled."));
    }
    if options.length < classes.len() {
        return Err(Error::msg(
            "Password length is too short for the enabled character classes.",
        ));
    }

    let alphabet: Vec<char> = classes.iter().flatten().copied().collect();
    let mut rng = OsRng;
    let mut chars: Vec<char> = Vec::with_capacity(options.length);
    for class in &classes {
        chars.push(pick(&mut rng, class));
    }
    while chars.len() < options.length {
        chars.push(pick(&mut rng, &alphabet));
    }
    // Fisher-Yates shuffle using unbiased randomness.
    for index in (1..chars.len()).rev() {
        let swap_index = uniform_index(&mut rng, index + 1);
        chars.swap(index, swap_index);
    }
    Ok(chars.into_iter().collect())
}

/// Generate a Diceware-style passphrase from the embedded BIP-39 English
/// wordlist (2048 words = 11 bits of entropy per word).
pub fn generate_passphrase(words: usize, separator: &str, capitalize: bool) -> Result<String> {
    if !(MIN_WORDS..=MAX_WORDS).contains(&words) {
        return Err(Error::msg(format!(
            "Passphrase must contain between {MIN_WORDS} and {MAX_WORDS} words."
        )));
    }
    let list = &*WORDLIST;
    let mut rng = OsRng;
    let mut chosen = Vec::with_capacity(words);
    for _ in 0..words {
        let word = list[uniform_index(&mut rng, list.len())];
        if capitalize {
            let mut chars = word.chars();
            let mut capitalized = String::new();
            if let Some(first) = chars.next() {
                capitalized.extend(first.to_uppercase());
                capitalized.push_str(chars.as_str());
            }
            chosen.push(capitalized);
        } else {
            chosen.push(word.to_string());
        }
    }
    Ok(chosen.join(separator))
}

#[derive(Clone, Debug)]
pub struct StrengthInfo {
    pub score: u8,
    pub label: &'static str,
    pub entropy_bits: f64,
    pub suggestions: Vec<String>,
}

fn pool_size(password: &str) -> u32 {
    let mut pool = 0u32;
    if password.chars().any(|c| c.is_ascii_lowercase()) {
        pool += 26;
    }
    if password.chars().any(|c| c.is_ascii_uppercase()) {
        pool += 26;
    }
    if password.chars().any(|c| c.is_ascii_digit()) {
        pool += 10;
    }
    if password.chars().any(|c| !c.is_alphanumeric()) {
        pool += SYMBOLS.chars().count() as u32;
    }
    pool.max(1)
}

/// Estimate password strength on a 0-4 scale with entropy in bits.
pub fn password_strength(password: &str) -> StrengthInfo {
    if password.is_empty() {
        return StrengthInfo {
            score: 0,
            label: "Empty",
            entropy_bits: 0.0,
            suggestions: vec!["Enter a password".to_string()],
        };
    }
    let lowered = password.to_lowercase();
    if COMMON_WEAK.contains(&lowered.as_str()) {
        return StrengthInfo {
            score: 0,
            label: "Very Weak",
            entropy_bits: 0.0,
            suggestions: vec![
                "This is a commonly used password".to_string(),
                "Use a generated password instead".to_string(),
            ],
        };
    }

    let mut suggestions: Vec<String> = Vec::new();
    let length = password.chars().count() as f64;
    let mut entropy = length * f64::from(pool_size(password)).log2();
    let unique: HashSet<char> = password.chars().collect();
    let unique_ratio = unique.len() as f64 / length;
    if password.chars().count() >= 4 && unique_ratio < 0.4 {
        entropy *= 0.6;
        suggestions.push("Avoid repeating the same characters".to_string());
    }
    let has_common_word = [
        "password", "qwerty", "123456", "letmein", "welcome", "iloveyou", "admin", "abc123",
    ]
    .iter()
    .any(|pattern| lowered.contains(pattern));
    if has_common_word {
        entropy = entropy.min(27.0);
        suggestions.push("Avoid common words and keyboard sequences".to_string());
    } else if ["abcdef", "123456", "qwerty", "password"]
        .iter()
        .any(|pattern| lowered.contains(pattern))
    {
        entropy *= 0.6;
        suggestions.push("Avoid common words and keyboard sequences".to_string());
    }

    if password.chars().count() < 12 {
        suggestions.push("Use at least 12 characters (16+ recommended)".to_string());
    }
    if !password.chars().any(|c| c.is_ascii_lowercase()) {
        suggestions.push("Add lowercase letters".to_string());
    }
    if !password.chars().any(|c| c.is_ascii_uppercase()) {
        suggestions.push("Add uppercase letters".to_string());
    }
    if !password.chars().any(|c| c.is_ascii_digit()) {
        suggestions.push("Add digits".to_string());
    }
    if !password.chars().any(|c| !c.is_alphanumeric()) {
        suggestions.push("Add symbols".to_string());
    }
    if password.chars().count() < 16 && suggestions.is_empty() {
        suggestions.push("Consider 16 or more characters".to_string());
    }

    let (score, label) = if entropy < 28.0 {
        (0, "Very Weak")
    } else if entropy < 36.0 {
        (1, "Weak")
    } else if entropy < 60.0 {
        (2, "Fair")
    } else if entropy < 80.0 {
        (3, "Strong")
    } else {
        (4, "Very Strong")
    };
    StrengthInfo {
        score,
        label,
        entropy_bits: (entropy * 10.0).round() / 10.0,
        suggestions,
    }
}

/// Visual strength meter for a 0-4 score.
pub fn strength_bar(score: u8) -> String {
    let score = score.min(4) as usize;
    format!("{}{}", "█".repeat(score + 1), "░".repeat(4 - score))
}

/// Validate a new master password and return a friendly error when weak.
pub fn validate_master_password(password: &str) -> Result<StrengthInfo> {
    if password.chars().count() < 12 {
        return Err(Error::msg(
            "Master password must be at least 12 characters.",
        ));
    }
    let info = password_strength(password);
    if info.score < 2 {
        return Err(Error::msg(format!(
            "Master password is too weak ({}). Use a longer mixed password or passphrase.",
            info.label
        )));
    }
    Ok(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_password_with_all_classes() {
        let password = generate_password(&PasswordOptions {
            length: 32,
            ..PasswordOptions::default()
        })
        .unwrap();
        assert_eq!(password.chars().count(), 32);
        assert!(password.chars().any(|c| c.is_ascii_lowercase()));
        assert!(password.chars().any(|c| c.is_ascii_uppercase()));
        assert!(password.chars().any(|c| c.is_ascii_digit()));
        assert!(password.chars().any(|c| !c.is_alphanumeric()));
    }

    #[test]
    fn respects_character_class_flags() {
        let digits_only = generate_password(&PasswordOptions {
            length: 16,
            use_lower: false,
            use_upper: false,
            use_digits: true,
            use_symbols: false,
            avoid_ambiguous: false,
        })
        .unwrap();
        assert!(digits_only.chars().all(|c| c.is_ascii_digit()));

        let no_symbols = generate_password(&PasswordOptions {
            length: 40,
            use_symbols: false,
            ..PasswordOptions::default()
        })
        .unwrap();
        assert!(no_symbols.chars().all(|c| c.is_alphanumeric()));

        let clean = generate_password(&PasswordOptions {
            length: 64,
            avoid_ambiguous: true,
            ..PasswordOptions::default()
        })
        .unwrap();
        assert!(clean.chars().all(|c| !AMBIGUOUS.contains(c)));
    }

    #[test]
    fn rejects_invalid_password_lengths() {
        assert!(generate_password(&PasswordOptions {
            length: 3,
            ..PasswordOptions::default()
        })
        .is_err());
        assert!(generate_password(&PasswordOptions {
            length: 5000,
            ..PasswordOptions::default()
        })
        .is_err());
        assert!(generate_password(&PasswordOptions {
            length: 12,
            use_lower: false,
            use_upper: false,
            use_digits: false,
            use_symbols: false,
            avoid_ambiguous: false,
        })
        .is_err());
    }

    #[test]
    fn generated_passwords_differ() {
        let opts = PasswordOptions::default();
        let a = generate_password(&opts).unwrap();
        let b = generate_password(&opts).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn generates_passphrases() {
        let phrase = generate_passphrase(4, ".", false).unwrap();
        assert_eq!(phrase.split('.').count(), 4);
        assert!(phrase.split('.').all(|word| !word.is_empty()));

        let capitalized = generate_passphrase(3, "-", true).unwrap();
        for word in capitalized.split('-') {
            let mut chars = word.chars();
            assert!(chars.next().unwrap().is_ascii_uppercase());
        }
        assert!(generate_passphrase(2, "-", false).is_err());
        assert!(generate_passphrase(33, "-", false).is_err());
        assert_eq!(WORDLIST.len(), 2048);
    }

    #[test]
    fn strength_scoring() {
        assert_eq!(password_strength("").label, "Empty");
        assert_eq!(password_strength("123456").label, "Very Weak");
        let strong = password_strength(
            &generate_password(&PasswordOptions {
                length: 32,
                ..PasswordOptions::default()
            })
            .unwrap(),
        );
        assert!(strong.score >= 3);
        assert!(strong.entropy_bits > 80.0);
        assert_eq!(strength_bar(4).chars().count(), 5);
    }

    #[test]
    fn master_password_validation() {
        assert!(validate_master_password("short").is_err());
        assert!(validate_master_password("password1234").is_err());
        assert!(validate_master_password("Correct-Horse-Battery-Staple-42").is_ok());
    }
}
