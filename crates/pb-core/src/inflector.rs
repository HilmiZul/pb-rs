//! String transformation helpers (`tools/inflector`, v0.44.0).
//!
//! Mirrors the upstream Go implementations, including their Unicode handling
//! and the exact ordered rule table used by `Singularize`.

use std::sync::OnceLock;

use regex::{Captures, Regex};

/// `inflector.UcFirst`.
pub fn uc_first(s: &str) -> String {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return String::new();
    };
    let mut out = String::new();
    out.extend(first.to_uppercase());
    out.push_str(chars.as_str());
    out
}

/// `inflector.Columnify`.
pub fn columnify(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '*' | '-' | '@' | '#'))
        .collect()
}

/// `inflector.Sentenize`.
pub fn sentenize(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let mut out = uc_first(trimmed);
    if !matches!(out.as_bytes().last(), Some(b'.' | b'?' | b'!')) {
        out.push('.');
    }
    out
}

/// `inflector.Snakecase`.
pub fn snakecase(s: &str) -> String {
    let mut result = String::new();
    // Go's `[\W_]+` split treats every non-ASCII character as a delimiter.
    let words: Vec<&str> = s
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect();

    for word in words {
        if !result.is_empty() {
            result.push('_');
        }
        let chars: Vec<char> = word.chars().collect();
        for (i, c) in chars.iter().copied().enumerate() {
            if c.is_uppercase() && i > 0 && !chars[i - 1].is_uppercase() {
                result.push('_');
            }
            result.push(c);
        }
    }

    result.to_lowercase()
}

/// `inflector.Camelize`.
pub fn camelize(s: &str) -> String {
    let mut result = String::new();
    let mut is_prev_special = false;

    for c in s.chars() {
        if !c.is_alphabetic() && !c.is_numeric() {
            is_prev_special = true;
            continue;
        }

        if is_prev_special || result.is_empty() {
            is_prev_special = false;
            result.extend(c.to_uppercase());
        } else {
            result.push(c);
        }
    }

    result
}

/// The `slugifyReplacer` table from `tools/inflector/inflector.go`.
fn slugify_replacement(c: char) -> Option<&'static str> {
    Some(match c {
        // german
        'ä' => "ae",
        'ö' => "oe",
        'ü' => "ue",
        'ß' => "ss",

        // cyrillic
        'а' => "a",
        'б' => "b",
        'в' => "v",
        'г' => "g",
        'д' => "d",
        'е' => "e",
        'ж' => "zh",
        'з' => "z",
        'и' => "i",
        'й' => "i",
        'к' => "k",
        'л' => "l",
        'м' => "m",
        'н' => "n",
        'о' => "o",
        'п' => "p",
        'р' => "r",
        'с' => "s",
        'т' => "t",
        'у' => "u",
        'ф' => "f",
        'х' => "h",
        'ц' => "c",
        'ч' => "ch",
        'ш' => "sh",
        'щ' => "sht",
        'ъ' => "y",
        'ь' => "x",
        'ю' => "u",
        'я' => "q",
        'ђ' => "dj",
        'ё' => "yo",
        'є' => "ye",
        'і' => "i",
        'ґ' => "g",
        'ї' => "i",
        'ј' => "j",
        'ћ' => "c",
        'ы' => "y",
        'э' => "e",

        // spanish/french
        'á' => "a",
        'à' => "a",
        'â' => "a",
        'é' => "e",
        'è' => "e",
        'ë' => "e",
        'ê' => "e",
        'æ' => "ae",
        'ç' => "c",
        'î' => "i",
        'í' => "i",
        'ï' => "i",
        'ô' => "o",
        'ó' => "o",
        'œ' => "oe",
        'ù' => "u",
        'ú' => "u",
        'û' => "u",
        'ÿ' => "y",
        'ñ' => "n",

        // greek
        'α' => "a",
        'ά' => "a",
        'β' => "v",
        'γ' => "g",
        'δ' => "d",
        'ε' => "e",
        'έ' => "e",
        'ζ' => "z",
        'η' => "i",
        'θ' => "th",
        'ι' => "i",
        'ί' => "i",
        'κ' => "k",
        'λ' => "l",
        'μ' => "m",
        'ν' => "n",
        'ξ' => "x",
        'ο' => "o",
        'ό' => "o",
        'π' => "p",
        'ρ' => "r",
        'σ' => "s",
        'ς' => "s",
        'τ' => "t",
        'υ' => "u",
        'ύ' => "u",
        'φ' => "f",
        'χ' => "ch",
        'ψ' => "ps",
        'ω' => "o",
        _ => return None,
    })
}

/// `inflector.Slugify`.
pub fn slugify(s: &str, delimiter: &str) -> String {
    let mut result = String::new();
    let mut is_prev_special = false;
    let mut has_atleast_one_char = false;

    let lowered = s.to_lowercase();
    for original in lowered.chars() {
        let mut push_char = |c: char| {
            if c.is_ascii_lowercase() || c.is_ascii_digit() {
                if is_prev_special {
                    is_prev_special = false;
                    result.push_str(delimiter);
                }
                has_atleast_one_char = true;
                result.push(c);
            } else if !is_prev_special && has_atleast_one_char {
                is_prev_special = true;
            }
        };

        match slugify_replacement(original) {
            Some(replacement) => {
                for c in replacement.chars() {
                    push_char(c);
                }
            }
            None => push_char(original),
        }
    }

    result
}

const SINGULAR_RULES: &[(&str, &str)] = &[
    (
        "(?i)([nrlm]ese|deer|fish|sheep|measles|ois|pox|media|ss)$",
        "${1}",
    ),
    ("(?i)^(sea[- ]bass)$", "${1}"),
    ("(?i)(s)tatuses$", "${1}tatus"),
    ("(?i)(f)eet$", "${1}oot"),
    ("(?i)(t)eeth$", "${1}ooth"),
    ("(?i)^(.*)(menu)s$", "${1}${2}"),
    ("(?i)(quiz)zes$", "${1}"),
    ("(?i)(matr)ices$", "${1}ix"),
    ("(?i)(vert|ind)ices$", "${1}ex"),
    ("(?i)^(ox)en", "${1}"),
    ("(?i)(alias)es$", "${1}"),
    (
        "(?i)(alumn|bacill|cact|foc|fung|nucle|radi|stimul|syllab|termin|viri?)i$",
        "${1}us",
    ),
    ("(?i)([ftw]ax)es", "${1}"),
    ("(?i)(cris|ax|test)es$", "${1}is"),
    ("(?i)(shoe)s$", "${1}"),
    ("(?i)(o)es$", "${1}"),
    ("(?i)ouses$", "ouse"),
    ("(?i)([^a])uses$", "${1}us"),
    ("(?i)([m|l])ice$", "${1}ouse"),
    ("(?i)(x|ch|ss|sh)es$", "${1}"),
    ("(?i)(m)ovies$", "${1}ovie"),
    ("(?i)(s)eries$", "${1}eries"),
    ("(?i)([^aeiouy]|qu)ies$", "${1}y"),
    ("(?i)([lr])ves$", "${1}f"),
    ("(?i)(tive)s$", "${1}"),
    ("(?i)(hive)s$", "${1}"),
    ("(?i)(drive)s$", "${1}"),
    ("(?i)([^fo])ves$", "${1}fe"),
    ("(?i)(^analy)ses$", "${1}sis"),
    (
        "(?i)(analy|diagno|^ba|(p)arenthe|(p)rogno|(s)ynop|(t)he)ses$",
        "${1}${2}sis",
    ),
    ("(?i)([ti])a$", "${1}um"),
    ("(?i)(p)eople$", "${1}erson"),
    ("(?i)(m)en$", "${1}an"),
    ("(?i)(c)hildren$", "${1}hild"),
    ("(?i)(n)ews$", "${1}ews"),
    ("(?i)(n)etherlands$", "${1}etherlands"),
    ("(?i)eaus$", "eau"),
    ("(?i)(currenc)ies$", "${1}y"),
    ("(?i)^(.*us)$", "${1}"),
    ("(?i)s$", ""),
];

fn singular_patterns() -> &'static Vec<(Regex, &'static str)> {
    static PATTERNS: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        SINGULAR_RULES
            .iter()
            .filter_map(|(pattern, replacement)| {
                Regex::new(pattern).ok().map(|re| (re, *replacement))
            })
            .collect()
    })
}

/// `inflector.Singularize`.
pub fn singularize(word: &str) -> String {
    if word.is_empty() {
        return String::new();
    }

    for (re, replacement) in singular_patterns() {
        if re.is_match(word) {
            return re
                .replace_all(word, |caps: &Captures<'_>| {
                    let mut out = String::new();
                    caps.expand(replacement, &mut out);
                    out
                })
                .into_owned();
        }
    }

    word.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uc_first_matches_go() {
        for (input, expected) in [
            ("", ""),
            (" ", " "),
            ("Test", "Test"),
            ("test", "Test"),
            ("test test2", "Test test2"),
            ("дата", "Дата"),
        ] {
            assert_eq!(uc_first(input), expected, "input {input:?}");
        }
    }

    #[test]
    fn columnify_matches_go() {
        for (input, expected) in [
            ("", ""),
            ("   ", ""),
            ("123", "123"),
            ("Test.", "Test."),
            (" test ", "test"),
            ("test1.test2", "test1.test2"),
            ("@test!abc", "@testabc"),
            ("#test?abc", "#testabc"),
            ("123test(123)#", "123test123#"),
            ("test1--test2", "test1--test2"),
        ] {
            assert_eq!(columnify(input), expected, "input {input:?}");
        }
    }

    #[test]
    fn sentenize_matches_go() {
        for (input, expected) in [
            ("", ""),
            ("   ", ""),
            (".", "."),
            ("?", "?"),
            ("!", "!"),
            ("Test", "Test."),
            (" test ", "Test."),
            ("hello world", "Hello world."),
            ("hello world.", "Hello world."),
            ("hello world!", "Hello world!"),
            ("hello world?", "Hello world?"),
        ] {
            assert_eq!(sentenize(input), expected, "input {input:?}");
        }
    }

    #[test]
    fn snakecase_matches_go() {
        for (input, expected) in [
            ("", ""),
            ("  ", ""),
            ("!@#$%^", ""),
            ("...", ""),
            ("_", ""),
            ("John Doe", "john_doe"),
            ("John_Doe", "john_doe"),
            (".a!b@c#d$e%123. ", "a_b_c_d_e_123"),
            ("HelloWorld", "hello_world"),
            ("HelloWorld1HelloWorld2", "hello_world1_hello_world2"),
            ("TEST", "test"),
            ("testABR", "test_abr"),
        ] {
            assert_eq!(snakecase(input), expected, "input {input:?}");
        }
    }

    #[test]
    fn camelize_matches_go() {
        for (input, expected) in [
            ("", ""),
            (" ", ""),
            ("Test", "Test"),
            ("test", "Test"),
            ("testTest2", "TestTest2"),
            ("TestTest2", "TestTest2"),
            ("test test2", "TestTest2"),
            ("test-test2", "TestTest2"),
            ("test'test2", "TestTest2"),
            ("test1test2", "Test1test2"),
            ("1test-test2", "1testTest2"),
            ("123", "123"),
            ("123a", "123a"),
        ] {
            assert_eq!(camelize(input), expected, "input {input:?}");
        }
    }

    #[test]
    fn slugify_matches_go() {
        for (value, delimiter, expected) in [
            ("", "_", ""),
            ("   ", "_", ""),
            ("!@#$%^", "_", ""),
            ("abc123", "_", "abc123"),
            ("__a_B___C!@#d$%^", "_", "a_b_c_d"),
            ("Hello, world!", "-", "hello-world"),
            ("Здравей, свят!", "-", "zdravei-svqt"),
            ("ЗДРАВЕЙ, СВЯТ 123", "", "zdraveisvqt123"),
            ("Hola, ¿cómo estás?", "-", "hola-como-estas"),
            ("Αχιλλέας Αικατερίνη", ".", "achilleas.aikaterini"),
        ] {
            assert_eq!(
                slugify(value, delimiter),
                expected,
                "value {value:?} delimiter {delimiter:?}"
            );
        }
    }

    #[test]
    fn singularize_matches_go() {
        for (word, expected) in [
            ("abcnese", "abcnese"),
            ("deer", "deer"),
            ("sheep", "sheep"),
            ("measles", "measles"),
            ("pox", "pox"),
            ("media", "media"),
            ("bliss", "bliss"),
            ("sea-bass", "sea-bass"),
            ("Statuses", "Status"),
            ("Feet", "Foot"),
            ("Teeth", "Tooth"),
            ("abcmenus", "abcmenu"),
            ("Quizzes", "Quiz"),
            ("Matrices", "Matrix"),
            ("Vertices", "Vertex"),
            ("Indices", "Index"),
            ("Aliases", "Alias"),
            ("Alumni", "Alumnus"),
            ("Bacilli", "Bacillus"),
            ("Cacti", "Cactus"),
            ("Fungi", "Fungus"),
            ("Nuclei", "Nucleus"),
            ("Radii", "Radius"),
            ("Stimuli", "Stimulus"),
            ("Syllabi", "Syllabus"),
            ("Termini", "Terminus"),
            ("Viri", "Virus"),
            ("Faxes", "Fax"),
            ("Crises", "Crisis"),
            ("Axes", "Axis"),
            ("Shoes", "Shoe"),
            ("abcoes", "abco"),
            ("Houses", "House"),
            ("Mice", "Mouse"),
            ("abcxes", "abcx"),
            ("Movies", "Movie"),
            ("Series", "Series"),
            ("abcquies", "abcquy"),
            ("Relatives", "Relative"),
            ("Drives", "Drive"),
            ("aardwolves", "aardwolf"),
            ("Analyses", "Analysis"),
            ("Diagnoses", "Diagnosis"),
            ("People", "Person"),
            ("Men", "Man"),
            ("Children", "Child"),
            ("News", "News"),
            ("Netherlands", "Netherlands"),
            ("Tableaus", "Tableau"),
            ("Currencies", "Currency"),
            ("abcs", "abc"),
            ("abc", "abc"),
        ] {
            assert_eq!(singularize(word), expected, "word {word:?}");
        }
    }
}
