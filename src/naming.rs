//! Имена контейнеров и папок: транслитерация, правовая форма, коллизии.

use crate::cert::CertInfo;
use std::collections::HashSet;

pub const NAME_MAX: usize = 80;
const ORG_MAX: usize = 40;
const LEGAL: &[&str] = &["ООО", "АО", "ПАО", "ЗАО", "ОАО", "ИП", "НКО", "АНО", "МУП", "ГУП", "ФГУП", "ТОО", "ОДО", "КФХ"];

fn tr_char(c: char) -> &'static str {
    match c {
        'а' => "a", 'б' => "b", 'в' => "v", 'г' => "g", 'д' => "d", 'е' | 'ё' => "e", 'ж' => "zh", 'з' => "z",
        'и' => "i", 'й' => "y", 'к' => "k", 'л' => "l", 'м' => "m", 'н' => "n", 'о' => "o", 'п' => "p",
        'р' => "r", 'с' => "s", 'т' => "t", 'у' => "u", 'ф' => "f", 'х' => "kh", 'ц' => "ts", 'ч' => "ch",
        'ш' => "sh", 'щ' => "shch", 'ы' => "y", 'э' => "e", 'ю' => "yu", 'я' => "ya",
        _ => "",
    }
}

/// Слова через пробел; внутри слова дефис сохраняется, каждая часть с заглавной. Прочие символы выбрасываются.
pub fn translit(s: &str) -> String {
    s.split_whitespace().map(translit_word).filter(|w| !w.is_empty()).collect::<Vec<_>>().join(" ")
}

fn translit_word(w: &str) -> String {
    let mut out = String::new();
    let mut start = true;
    for c in w.chars().flat_map(|c| c.to_lowercase()) {
        let t = tr_char(c);
        let piece: String = if !t.is_empty() { t.into() } else if c.is_ascii_alphanumeric() || c == '.' { c.to_string() } else if c == '-' && !start { out.push('-'); start = true; continue } else { continue };
        for ch in piece.chars() {
            out.push(if start { ch.to_ascii_uppercase() } else { ch });
            start = false;
        }
    }
    out.trim_end_matches('-').to_string()
}

fn unquote(w: &str) -> &str { w.trim_matches(|c: char| "«»\"“”„'".contains(c)) }

fn norm(s: &str) -> String {
    s.chars().filter(|c| c.is_alphanumeric()).flat_map(|c| c.to_lowercase()).collect()
}

/// (латинская правовая форма, слова названия уже транслитерированные)
fn org_parts(org: &str) -> (Option<String>, Vec<String>) {
    let mut words: Vec<&str> = org.split_whitespace().map(unquote).filter(|w| !w.is_empty()).collect();
    let form = match words.first() {
        Some(f) if LEGAL.contains(&f.to_uppercase().as_str()) => Some(translit(words.remove(0)).to_uppercase()),
        _ => None,
    };
    (form, words.iter().map(|w| translit_word(w)).filter(|w| !w.is_empty()).collect())
}

/// Правовая форма и слова через `_`; целыми словами не длиннее `max`.
pub fn org_short(org: &str, max: usize) -> String {
    let (form, words) = org_parts(org);
    let mut out = String::new();
    for w in form.into_iter().chain(words) {
        let next = if out.is_empty() { w.clone() } else { format!("{out}_{w}") };
        if next.len() > max { break; }
        out = next;
    }
    out
}

fn is_org(c: &CertInfo) -> bool {
    c.org.as_deref().is_some_and(|o| norm(o) == norm(&c.cn))
}

/// (фамилия, имя-отчество): SN/G; без обоих у обычного сертификата — слова CN, у организации — пусто.
fn fio(c: &CertInfo) -> (String, String) {
    let (s, g) = (c.surname.clone(), c.given.clone());
    if s.is_none() && g.is_none() && is_org(c) { return Default::default(); }
    let mut w = c.cn.split_whitespace();
    match (s, g) {
        (Some(s), g) => (s, g.unwrap_or_default()), // только SN: инициалов нет
        (None, Some(g)) => (w.next().map(String::from).unwrap_or_default(), g),
        (None, None) => (w.next().map(String::from).unwrap_or_default(), w.collect::<Vec<_>>().join(" ")),
    }
}

/// Имена на K: и в КриптоПро не различают регистр.
fn is_taken(taken: &HashSet<String>, n: &str) -> bool {
    taken.iter().any(|t| t.eq_ignore_ascii_case(n))
}

fn fio_part(c: &CertInfo) -> String {
    let (s, g) = fio(c);
    let initials: String = translit(&g).split(' ').filter_map(|w| w.chars().next()).collect();
    let s = translit(&s).replace(' ', "_");
    match (s.is_empty(), initials.is_empty()) {
        (_, true) => s,
        (true, false) => initials,
        _ => format!("{s}_{initials}"),
    }
}

/// Москва и Минск — UTC+3 круглый год: даты в именах и на экране по нему, сравнения сроков — в UTC.
pub fn msk(t: time::OffsetDateTime) -> time::OffsetDateTime { t.to_offset(time::macros::offset!(+3)) }

fn date_dmy(c: &CertInfo) -> String {
    let d = msk(c.expires());
    format!("{:02}.{:02}.{}", d.day(), d.month() as u8, d.year())
}

fn build_name(c: &CertInfo, limit: usize) -> String {
    let tail = format!("_do_{}", date_dmy(c));
    let budget = limit.saturating_sub(tail.len());
    let fio = fio_part(c);
    let mut base = match c.org.as_deref() {
        Some(o) if is_org(c) => {
            let org = org_short(o, ORG_MAX.min(budget.saturating_sub(fio.len() + 1)));
            [org, fio].iter().filter(|p| !p.is_empty()).cloned().collect::<Vec<_>>().join("_")
        }
        Some(o) => {
            let org = org_short(o, ORG_MAX.min(budget.saturating_sub(fio.len() + 1)));
            [fio, org].iter().filter(|p| !p.is_empty()).cloned().collect::<Vec<_>>().join("_")
        }
        None => fio,
    };
    base.truncate(budget); // ASCII, резать безопасно
    format!("{}{tail}", base.trim_end_matches(['_', '-']))
}

pub fn container_name(c: &CertInfo, taken: &HashSet<String>) -> String {
    let n = build_name(c, NAME_MAX);
    if !is_taken(taken, &n) { return n; }
    for i in 2.. {
        let suffix = format!("_{i}");
        let cand = format!("{}{suffix}", build_name(c, NAME_MAX - suffix.len()));
        if !is_taken(taken, &cand) { return cand; }
    }
    unreachable!()
}

fn put(v: &mut Vec<char>, i: usize, d: char) {
    if i < v.len() { v[i] = d } else { v.push(d) }
}

/// None, если заняты все варианты.
pub fn folder_name(c: &CertInfo, taken: &HashSet<String>) -> Option<String> {
    let src = match c.org.as_deref() {
        Some(o) if is_org(c) => org_parts(o).1.into_iter().next().unwrap_or_default(),
        _ => translit(&fio(c).0),
    };
    let mut letters: Vec<char> = src.chars().filter(char::is_ascii_alphabetic).take(5).map(|c| c.to_ascii_lowercase()).collect();
    if letters.is_empty() { letters.push('x'); }
    letters[0] = letters[0].to_ascii_uppercase();
    let d = msk(c.expires());
    let date = format!("{:02}{:02}{:02}", d.year() % 100, d.month() as u8, d.day());
    let make = |l: &[char]| format!("{}-{date}", l.iter().collect::<String>());
    let first = make(&letters);
    if !is_taken(taken, &first) { return Some(first); }
    let p5 = letters.len().min(4);
    for a in '2'..='9' {
        let mut l = letters.clone();
        put(&mut l, p5, a);
        let n = make(&l);
        if !is_taken(taken, &n) { return Some(n); }
    }
    // все девять заняты: меняем ещё и 4-ю букву (до 64 вариантов)
    for a in '2'..='9' {
        for b in '2'..='9' {
            let mut l = letters.clone();
            put(&mut l, p5.saturating_sub(1), a);
            put(&mut l, p5, b);
            let n = make(&l);
            if !is_taken(taken, &n) { return Some(n); }
        }
    }
    None
}
