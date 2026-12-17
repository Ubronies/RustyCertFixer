//! Данные → вид окна: чистые функции без Slint и без системы. `app.rs` только переносит это в окно.
use crate::cert::{CertInfo, KeyAlg};
use crate::container::Container;
use crate::ops::{Action, LOCAL_MACHINE, World};
use crate::revoke::Revocation;
use crate::status::{Status, status};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use time::{Date, Month, OffsetDateTime};

/// Результаты «Проверить отзыв» за сеанс окна, по отпечатку.
pub type RevCache = HashMap<[u8; 20], Revocation>;

/// Отозванным считается только подтверждённый отзыв; «не проверен» статус не меняет.
pub fn key_status(c: &Container, now: OffsetDateTime, soon_days: i64, cache: &RevCache) -> Status {
    let revoked = c.cert.as_ref().is_some_and(|ci| cache.get(&ci.thumbprint) == Some(&Revocation::Revoked));
    status(c, now, soon_days, revoked)
}

pub fn status_label(s: Status) -> &'static str {
    match s {
        Status::Valid => "Действует",
        Status::Soon => "Скоро истекает",
        Status::Expired => "Истёк",
        Status::Revoked => "Отозван",
        Status::Incomplete => "Неполный",
        Status::Broken => "Нет сертификата",
    }
}

/// Цвет статуса из макета, 0xRRGGBB.
pub fn status_color(s: Status) -> u32 {
    match s {
        Status::Valid => 0x23744A,
        Status::Soon => 0xA8650F,
        Status::Expired | Status::Revoked => 0xB3261E,
        Status::Incomplete | Status::Broken => 0x8A93A6,
    }
}

/// Цвет даты «Ключ до»: у действующих — чернила, у остальных — цвет статуса.
pub fn date_color(s: Status) -> u32 { if s == Status::Valid { 0x14213D } else { status_color(s) } }

/// Дата по UTC+3 (см. `naming::msk`).
pub fn date(t: OffsetDateTime) -> String { let t = crate::naming::msk(t); format!("{:02}.{:02}.{}", t.day(), t.month() as u8, t.year()) }

/// Подпись под датой «Ключ до».
pub fn row_note(s: Status, expires: OffsetDateTime, now: OffsetDateTime) -> String {
    match s {
        Status::Expired => "истёк".into(),
        Status::Soon => format!("через {} дн.", (expires - now).whole_days()),
        Status::Revoked => "отозван".into(),
        Status::Incomplete => "неполный".into(),
        Status::Broken => "нет сертификата".into(),
        Status::Valid => String::new(),
    }
}

/// Общая ось времени ленты сроков: целые годы.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Axis { pub start: OffsetDateTime, pub end: OffsetDateTime }

pub struct YearMark {
    pub year: i32,
    /// 1 января
    pub tick: f32,
    /// середина года — под подпись
    pub mid: f32,
}

fn jan1(y: i32) -> OffsetDateTime { Date::from_calendar_date(y, Month::January, 1).unwrap().midnight().assume_utc() }

impl Axis {
    /// От года самого раннего начала до года самого позднего реального срока (не дальше ±5 лет от сегодня).
    /// Сертификат до 2038 при ключе на год ось не растягивает: его хвост упирается в правый край.
    pub fn for_containers(cs: &[Container], now: OffsetDateTime) -> Axis {
        let certs: Vec<&CertInfo> = cs.iter().filter_map(|c| c.cert.as_ref()).collect();
        let y = now.year();
        let Some(first) = certs.iter().map(|c| c.not_before.year()).min() else { return Axis { start: jan1(y - 3), end: jan1(y + 2) } };
        let last = certs.iter().map(|c| c.expires().year()).max().unwrap_or(y).max(y);
        Axis { start: jan1(first.clamp(y - 5, y)), end: jan1(last.min(y + 5) + 1) }
    }

    /// Доля оси, 0..1.
    pub fn frac(&self, t: OffsetDateTime) -> f32 {
        let all = (self.end - self.start).as_seconds_f64();
        ((t - self.start).as_seconds_f64() / all).clamp(0.0, 1.0) as f32
    }

    pub fn years(&self) -> Vec<YearMark> {
        (self.start.year()..self.end.year()).map(|y| YearMark {
            year: y,
            tick: self.frac(jan1(y)),
            mid: (self.frac(jan1(y)) + self.frac(jan1(y + 1))) / 2.0,
        }).collect()
    }
}

/// Полоса от начала действия до реального срока.
pub fn bar(ax: &Axis, c: &CertInfo) -> (f32, f32) { (ax.frac(c.not_before), ax.frac(c.expires())) }

/// Конец штриховки: срок сертификата, если ключ кончается раньше.
pub fn ghost_end(ax: &Axis, c: &CertInfo) -> Option<f32> {
    c.key_not_after.is_some_and(|k| k < c.not_after).then(|| ax.frac(c.not_after))
}

/// Стоит ли отпечаток в «Личном» локального компьютера; None — это хранилище не прочитано.
pub fn on_pc(w: &World, thumb: &[u8; 20]) -> Option<bool> {
    w.stores.iter().find(|(l, _)| l == LOCAL_MACHINE).map(|(_, certs)| certs.iter().any(|s| s.cert.thumbprint == *thumb))
}

pub fn on_pc_text(v: Option<bool>) -> &'static str {
    match v { Some(true) => "да", Some(false) => "нет", None => "—" }
}

/// В скольких «Личных» профилей отпечаток ещё стоит (от прошлых версий или поставлен вручную).
pub fn in_profiles(w: &World, thumb: &[u8; 20]) -> usize {
    w.stores.iter().filter(|(l, certs)| l != LOCAL_MACHINE && certs.iter().any(|s| s.cert.thumbprint == *thumb)).count()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Filter { All, Valid, Soon, Expired, Revoked, Incomplete }

impl Filter {
    pub const ALL: [Filter; 6] = [Filter::All, Filter::Valid, Filter::Soon, Filter::Expired, Filter::Revoked, Filter::Incomplete];

    pub fn from_index(i: usize) -> Filter { Self::ALL.get(i).copied().unwrap_or(Filter::All) }

    pub fn has(self, s: Status) -> bool {
        match self {
            Filter::All => true,
            Filter::Valid => s == Status::Valid,
            Filter::Soon => s == Status::Soon,
            Filter::Expired => s == Status::Expired,
            Filter::Revoked => s == Status::Revoked,
            Filter::Incomplete => matches!(s, Status::Incomplete | Status::Broken),
        }
    }
}

/// Количества в порядке `Filter::ALL`.
pub fn filter_counts(ss: &[Status]) -> [usize; 6] {
    Filter::ALL.map(|f| ss.iter().filter(|s| f.has(**s)).count())
}

/// Поиск по ФИО, организации и ИНН (физлица и ЮЛ), без учёта регистра.
pub fn matches_query(c: &Container, q: &str) -> bool {
    let q = q.trim().to_lowercase();
    if q.is_empty() { return true; }
    let Some(ci) = &c.cert else { return false };
    let fio = format!("{} {}", ci.surname.as_deref().unwrap_or(""), ci.given.as_deref().unwrap_or(""));
    [Some(ci.cn.as_str()), Some(fio.as_str()), ci.org.as_deref(), ci.inn.as_deref(), ci.inn_le.as_deref(), ci.snils.as_deref()]
        .into_iter().flatten().any(|f| f.to_lowercase().contains(&q))
}

pub fn key_type(a: KeyAlg) -> &'static str {
    match a {
        KeyAlg::Gost2012_256 => "ГОСТ 2012-256",
        KeyAlg::Gost2012_512 => "ГОСТ 2012-512",
        KeyAlg::Gost2001 => "ГОСТ 2001",
        KeyAlg::Other => "не ГОСТ",
    }
}

pub fn cert_source(c: &Container) -> &'static str {
    match (&c.cert, c.cert_from_cer) {
        (None, _) => "не прочитан",
        (Some(_), false) => "из контейнера",
        (Some(_), true) => "из файла .cer",
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RenamePreview { pub old_folder: String, pub new_folder: String, pub old_name: String, pub new_name: String }

/// Что сделает «Привести имена» с этим контейнером (по готовому плану).
pub fn rename_preview(plan: &[Action], c: &Container) -> Option<RenamePreview> {
    plan.iter().find_map(|a| match a {
        Action::Rename { dir, new_folder, new_name, old_name } if *dir == c.dir => Some(RenamePreview {
            old_folder: c.folder.clone(), new_folder: new_folder.clone(), old_name: old_name.clone(), new_name: new_name.clone(),
        }),
        _ => None,
    })
}

/// К чему применяется действие.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
    /// отмеченные флажком (индексы `World::containers`)
    Checked(Vec<usize>),
    /// ничего не отмечено, включён фильтр или поиск: показанные строки
    Shown(Vec<usize>),
    /// одна строка (кнопка в карточке)
    One(usize),
    /// ничего не отмечено и показано всё: план целиком
    All,
}

/// `checked` — отмеченные (окно снимает флажки со скрытых фильтром строк), `filtered` — включён фильтр или поиск.
pub fn scope(checked: Vec<usize>, shown: Vec<usize>, filtered: bool) -> Scope {
    if !checked.is_empty() { Scope::Checked(checked) } else if filtered { Scope::Shown(shown) } else { Scope::All }
}

pub fn scope_indices(w: &World, s: &Scope) -> Vec<usize> {
    match s {
        Scope::Checked(v) | Scope::Shown(v) => v.clone(),
        Scope::One(i) => vec![*i],
        Scope::All => (0..w.containers.len()).collect(),
    }
}

/// Та же область на перечитанном снимке: строки ищутся по папке, пропавшая выпадает (одна пропавшая — пустая область).
pub fn rescope(old: &World, new: &World, s: &Scope) -> Scope {
    let map = |v: &[usize]| -> Vec<usize> {
        v.iter().filter_map(|&i| old.containers.get(i)).filter_map(|c| new.containers.iter().position(|n| n.dir == c.dir)).collect()
    };
    match s {
        Scope::Checked(v) => Scope::Checked(map(v)),
        Scope::Shown(v) => Scope::Shown(map(v)),
        Scope::One(i) => match map(&[*i])[..] { [j] => Scope::One(j), _ => Scope::Shown(vec![]) },
        Scope::All => Scope::All,
    }
}

/// Первая строка подтверждения.
pub fn scope_line(w: &World, s: &Scope) -> String {
    match s {
        Scope::Checked(v) => format!("Область: отмеченные — {}", v.len()),
        Scope::Shown(v) => format!("Область: показанные по фильтру — {}", v.len()),
        Scope::One(i) => format!("Область: ключ {}", w.containers.get(*i).map_or("", |c| c.folder.as_str())),
        Scope::All => "Область: все ключи, включая сертификаты без папки на K".into(),
    }
}

/// Надпись внизу слева.
pub fn footer_text(s: &Scope) -> String {
    match s {
        Scope::Checked(v) => format!("Выбрано {}", v.len()),
        Scope::One(_) => "Выбрано 1".into(),
        Scope::Shown(v) => format!("Ничего не отмечено — действие для показанных ({})", v.len()),
        Scope::All => "Ничего не отмечено — действие для всех".into(),
    }
}

/// Действия плана в области. Только `All` берёт и то, что ни к одной строке не относится
/// (сертификаты без папки на K, контейнеры в реестре без пары на K); остальное — по папке и отпечатку строк.
pub fn for_scope(w: &World, plan: Vec<Action>, s: &Scope) -> Vec<Action> {
    if *s == Scope::All { return plan; }
    let sel: Vec<usize> = scope_indices(w, s).into_iter().filter(|&i| i < w.containers.len()).collect();
    let dirs: HashSet<&PathBuf> = sel.iter().map(|&i| &w.containers[i].dir).collect();
    let thumbs: HashSet<[u8; 20]> = sel.iter().filter_map(|&i| w.containers[i].cert.as_ref()).map(|c| c.thumbprint).collect();
    plan.into_iter().filter(|a| match a {
        Action::Rename { dir, .. } | Action::DeleteDir { dir } => dirs.contains(dir),
        Action::Install { thumb, .. } | Action::Relink { thumb, .. } | Action::DeleteStoreCert { thumb, .. } => thumbs.contains(thumb),
        Action::DeleteRegContainer { key_path } => w.reg.iter()
            .any(|r| &r.key_path == key_path && r.cert.as_ref().is_some_and(|c| thumbs.contains(&c.thumbprint))),
    }).collect()
}

pub fn thumb_hex(t: &[u8; 20]) -> String { t.iter().map(|b| format!("{b:02X}")).collect() }

/// «1 контейнер», «3 контейнера», «12 контейнеров».
pub fn plural(n: usize, one: &str, few: &str, many: &str) -> String {
    let w = match (n % 10, n % 100) {
        (1, r) if r != 11 => one,
        (2..=4, r) if !(12..=14).contains(&r) => few,
        _ => many,
    };
    format!("{n} {w}")
}

pub fn count_text(n: usize) -> String { plural(n, "контейнер", "контейнера", "контейнеров") }

/// Куда ляжет копия: точное имя знает только `Backup::begin` в момент записи.
pub fn backup_hint(root: &Path, action: &str) -> String {
    root.join("_RCF").join("backup").join(format!("<дата>_<время>_{action}.zip")).display().to_string()
}

pub fn revocation_text(r: Option<&Revocation>) -> String {
    match r {
        None => "не проверен".into(),
        Some(Revocation::Good) => "не отозван".into(),
        Some(Revocation::Revoked) => "отозван".into(),
        Some(Revocation::Unknown(e)) => format!("не проверен: {e}"),
    }
}

/// Строка таблицы.
pub struct RowView {
    pub folder: String,
    pub title: String,
    pub subtitle: String,
    pub status: Status,
    pub bar: (f32, f32),
    pub ghost_end: Option<f32>,
    pub until: String,
    pub note: String,
    /// «На ПК»: да / нет / —
    pub on_pc: String,
}

/// Заголовок и подпись: человек и организация, или организация и человек, если сертификат на ЮЛ.
fn who(c: &Container) -> (String, String) {
    let Some(ci) = &c.cert else { return (c.folder.clone(), "сертификат не прочитан".into()) };
    let fio = format!("{} {}", ci.surname.as_deref().unwrap_or(""), ci.given.as_deref().unwrap_or("")).trim().to_string();
    let title = if ci.cn.is_empty() { c.folder.clone() } else { ci.cn.clone() };
    let sub = match ci.org.as_deref() {
        Some(o) if o != title => o.to_string(),
        _ if !fio.is_empty() && fio != title => fio,
        _ => ci.inn.as_deref().map(|i| format!("ИНН {i}")).unwrap_or_default(),
    };
    (title, sub)
}

pub fn rows(w: &World, soon_days: i64, cache: &RevCache, ax: &Axis) -> Vec<RowView> {
    w.containers.iter().map(|c| {
        let (title, subtitle) = who(c);
        let s = key_status(c, w.now, soon_days, cache);
        let ci = c.cert.as_ref();
        RowView {
            folder: c.folder.clone(),
            title,
            subtitle,
            status: s,
            bar: ci.map_or((0.0, 0.0), |ci| bar(ax, ci)),
            ghost_end: ci.and_then(|ci| ghost_end(ax, ci)),
            until: ci.map_or("—".into(), |ci| date(ci.expires())),
            note: row_note(s, ci.map_or(w.now, |ci| ci.expires()), w.now),
            on_pc: ci.map_or(String::new(), |ci| on_pc_text(on_pc(w, &ci.thumbprint)).into()),
        }
    }).collect()
}

/// Карточка справа.
pub struct DetailsView {
    pub status: Status,
    pub stamp: String,
    pub name: String,
    pub org: String,
    pub inn: String,
    pub inn_le: String,
    pub kpp: String,
    pub snils: String,
    pub serial: String,
    pub key_type: String,
    pub source: String,
    pub issuer: String,
    pub cert_until: String,
    pub key_until: String,
    pub key_short: bool,
    pub revocation: String,
    pub rename: Option<RenamePreview>,
    /// «да» / «нет» / «—» (хранилище компьютера не прочитано)
    pub on_pc: String,
    pub in_profiles: usize,
    pub thumb: String,
    pub folder: String,
    pub has_cert: bool,
}

fn stamp(s: Status, ci: Option<&CertInfo>) -> String {
    let d = ci.map(|c| date(c.expires())).unwrap_or_default();
    match s {
        Status::Valid => format!("Действует до {d}"),
        Status::Soon => format!("Истекает {d}"),
        Status::Expired => format!("Истёк {d}"),
        s => status_label(s).into(),
    }
}

pub fn details(w: &World, i: usize, soon_days: i64, cache: &RevCache, rename_plan: &[Action]) -> DetailsView {
    let c = &w.containers[i];
    let s = key_status(c, w.now, soon_days, cache);
    let ci = c.cert.as_ref();
    let (name, org) = who(c);
    let opt = |v: Option<&String>| v.cloned().unwrap_or_else(|| "—".into());
    let short = ci.is_some_and(|ci| ci.key_not_after.is_some_and(|k| k < ci.not_after));
    DetailsView {
        status: s,
        stamp: stamp(s, ci),
        name,
        org,
        inn: opt(ci.and_then(|c| c.inn.as_ref())),
        inn_le: opt(ci.and_then(|c| c.inn_le.as_ref())),
        kpp: opt(ci.and_then(|c| c.kpp.as_ref())),
        snils: opt(ci.and_then(|c| c.snils.as_ref())),
        serial: ci.map_or("—".into(), |c| c.serial_hex.clone()),
        key_type: ci.map_or("—", |c| key_type(c.key_alg)).into(),
        source: cert_source(c).into(),
        issuer: ci.map_or("—".into(), |c| c.issuer_cn.clone()),
        cert_until: ci.map_or("—".into(), |c| date(c.not_after)),
        key_until: match ci {
            Some(c) if short => format!("{} — раньше сертификата", date(c.expires())),
            Some(c) => date(c.expires()),
            None => "—".into(),
        },
        key_short: short,
        revocation: revocation_text(ci.and_then(|c| cache.get(&c.thumbprint))),
        rename: rename_preview(rename_plan, c),
        on_pc: on_pc_text(ci.and_then(|c| on_pc(w, &c.thumbprint))).into(),
        in_profiles: ci.map_or(0, |c| in_profiles(w, &c.thumbprint)),
        thumb: ci.map_or(String::new(), |c| thumb_hex(&c.thumbprint)),
        folder: c.folder.clone(),
        has_cert: ci.is_some(),
    }
}
