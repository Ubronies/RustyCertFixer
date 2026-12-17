//! Данные → вид окна: чистые функции без Slint и без системы. `app.rs` только переносит это в окно.
use crate::cert::{CertInfo, KeyAlg};
use crate::container::Container;
use crate::ops::{Action, LOCAL_MACHINE, World};
use crate::revoke::Revocation;
use crate::status::{Status, cert_status, status};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use time::{Date, Month, OffsetDateTime};

/// Результаты проверки отзыва за сеанс окна, по отпечатку.
pub type RevCache = HashMap<[u8; 20], Revocation>;

fn is_revoked(cache: &RevCache, ci: &CertInfo) -> bool { cache.get(&ci.thumbprint) == Some(&Revocation::Revoked) }

/// Отозванным считается только подтверждённый отзыв; «не проверен» статус не меняет.
pub fn key_status(c: &Container, now: OffsetDateTime, soon_days: i64, cache: &RevCache) -> Status {
    status(c, now, soon_days, c.cert.as_ref().is_some_and(|ci| is_revoked(cache, ci)))
}

/// Подтверждённо отозванные из кэша — в `World::revoked`.
pub fn revoked_set(cache: &RevCache) -> HashSet<[u8; 20]> {
    cache.iter().filter(|(_, r)| **r == Revocation::Revoked).map(|(t, _)| *t).collect()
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

/// Ключ кончается раньше сертификата — так, что видно по датам (UTC+3): разница в часы того же дня не в счёт.
pub fn key_short(c: &CertInfo) -> bool { c.key_not_after.is_some_and(|k| k < c.not_after && date(k) != date(c.not_after)) }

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
pub enum Filter { All, Valid, Soon, Expired, Revoked, Incomplete, NoK }

impl Filter {
    pub const ALL: [Filter; 7] = [Filter::All, Filter::Valid, Filter::Soon, Filter::Expired, Filter::Revoked, Filter::Incomplete, Filter::NoK];

    pub fn from_index(i: usize) -> Filter { Self::ALL.get(i).copied().unwrap_or(Filter::All) }

    pub fn has(self, s: Status) -> bool {
        match self {
            Filter::All => true,
            Filter::Valid => s == Status::Valid,
            Filter::Soon => s == Status::Soon,
            Filter::Expired => s == Status::Expired,
            Filter::Revoked => s == Status::Revoked,
            Filter::Incomplete => matches!(s, Status::Incomplete | Status::Broken),
            // строки «Нет на K» — не контейнеры, у них свой список (`no_k`)
            Filter::NoK => false,
        }
    }
}

/// Количества в порядке `Filter::ALL`; `no_k` — число строк «Нет на K».
pub fn filter_counts(ss: &[Status], no_k: usize) -> [usize; 7] {
    Filter::ALL.map(|f| if f == Filter::NoK { no_k } else { ss.iter().filter(|s| f.has(**s)).count() })
}

/// Поиск по ФИО, организации и ИНН (физлица и ЮЛ), без учёта регистра.
pub fn matches_query(c: &Container, q: &str) -> bool {
    if q.trim().is_empty() { return true; }
    c.cert.as_ref().is_some_and(|ci| cert_matches(ci, q))
}

pub fn cert_matches(ci: &CertInfo, q: &str) -> bool {
    let q = q.trim().to_lowercase();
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
    /// фильтр «Нет на K»: отмеченные (`checked`) или показанные сертификаты без папки на K — только их удаление
    NoK { thumbs: Vec<[u8; 20]>, checked: bool },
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
        Scope::NoK { .. } => vec![],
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
        Scope::All | Scope::NoK { .. } => s.clone(),
    }
}

/// Первая строка подтверждения.
pub fn scope_line(w: &World, s: &Scope) -> String {
    match s {
        Scope::Checked(v) => format!("Область: отмеченные — {}", v.len()),
        Scope::Shown(v) => format!("Область: показанные по фильтру — {}", v.len()),
        Scope::One(i) => format!("Область: ключ {}", w.containers.get(*i).map_or("", |c| c.folder.as_str())),
        Scope::All => "Область: все ключи, включая сертификаты без папки на K".into(),
        Scope::NoK { thumbs, .. } => format!("Область: сертификаты без папки на K — {}", thumbs.len()),
    }
}

/// Надпись внизу слева.
pub fn footer_text(s: &Scope) -> String {
    match s {
        Scope::Checked(v) => format!("Выбрано {}", v.len()),
        Scope::NoK { thumbs: v, checked: true } => format!("Выбрано {}", v.len()),
        Scope::NoK { thumbs: v, .. } => format!("Ничего не отмечено — действие для показанных ({})", v.len()),
        Scope::One(_) => "Выбрано 1".into(),
        Scope::Shown(v) => format!("Ничего не отмечено — действие для показанных ({})", v.len()),
        Scope::All => "Ничего не отмечено — действие для всех".into(),
    }
}

/// Действия плана в области. Только `All` берёт и то, что ни к одной строке не относится
/// (сертификаты без папки на K, контейнеры в реестре без пары на K); остальное — по папке и отпечатку строк.
pub fn for_scope(w: &World, plan: Vec<Action>, s: &Scope) -> Vec<Action> {
    if *s == Scope::All { return plan; }
    if let Scope::NoK { thumbs, .. } = s {
        return plan.into_iter().filter(|a| matches!(a, Action::DeleteStoreCert { thumb, .. } if thumbs.contains(thumb))).collect();
    }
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

/// «Навести порядок…»: три раздела для одной области. Имена и установка считаются на снимке без удаляемых папок.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tidy {
    pub delete: Vec<Action>,
    pub rename: Vec<Action>,
    pub install: Vec<Action>,
    /// снимок неполный: имена не приводятся (M1)
    pub rename_skipped: bool,
}

pub fn tidy(w: &World, s: &Scope, log: &mut dyn FnMut(&str)) -> Tidy {
    let delete = for_scope(w, crate::ops::plan_delete_expired(w, log), s);
    let after = after_delete(w, &delete);
    let s2 = rescope(w, &after, s);
    let rename_skipped = !w.incomplete.is_empty();
    let rename = if rename_skipped { vec![] } else { for_scope(&after, crate::ops::plan_rename(&after, log), &s2) };
    let install = for_scope(&after, crate::ops::plan_install(&after), &s2);
    Tidy { delete, rename, install, rename_skipped }
}

/// Снимок, каким его увидит шаг имён после удаления: без удаляемых папок, сертификатов в хранилищах и
/// контейнеров в реестре, с переведёнными (Relink) ссылками.
pub fn after_delete(w: &World, delete: &[Action]) -> World {
    let dirs: HashSet<&PathBuf> = delete.iter().filter_map(|a| match a { Action::DeleteDir { dir } => Some(dir), _ => None }).collect();
    let certs: HashSet<(&str, [u8; 20])> = delete.iter()
        .filter_map(|a| match a { Action::DeleteStoreCert { loc, thumb } => Some((loc.as_str(), *thumb)), _ => None }).collect();
    let keys: HashSet<&str> = delete.iter().filter_map(|a| match a { Action::DeleteRegContainer { key_path } => Some(key_path.as_str()), _ => None }).collect();
    // Relink переводит ссылки на копию: в снимке они уже ведут на новый контейнер
    let relink = |s: &crate::store::StoredCert| {
        let mut s = s.clone();
        for a in delete {
            if let Action::Relink { thumb, old_fqcn, new_fqcn } = a && w.relinked(&s, thumb, old_fqcn) && let Some(p) = &mut s.prov {
                p.container = new_fqcn.clone();
            }
        }
        s
    };
    World {
        containers: w.containers.iter().filter(|c| !dirs.contains(&c.dir)).cloned().collect(),
        stores: w.stores.iter().map(|(l, cs)| (l.clone(), cs.iter().filter(|s| !certs.contains(&(l.as_str(), s.cert.thumbprint))).map(relink).collect())).collect(),
        reg: w.reg.iter().filter(|r| !keys.contains(r.key_path.as_str())).cloned().collect(),
        ..w.clone()
    }
}

pub const STALE: &str = "Данные изменились, пока ждали — проверьте и запустите снова";
pub const RENAME_INCOMPLETE: &str = "Имена не приводятся: не все хранилища прочитаны — привязки могли бы сломаться";

/// Свежий снимок и план имён к нему.
pub type Load<'a> = &'a mut dyn FnMut() -> Result<(World, Vec<Action>), String>;
/// Выполнение плана (`ops::execute`): zip-копия или ошибка.
pub type Exec<'a> = &'a mut dyn FnMut(&World, &[Action], &str) -> Result<PathBuf, String>;

/// Шаги «Навести порядок…» (мьютекс держит вызывающий): удаление → перечитать, сверить имена с показанными (M2),
/// неполный снимок — стоп (M1) → имена → перечитать → установка тех же отпечатков. Пустой шаг пропускается,
/// ошибка — стоп, в тексте сделанные шаги и все zip. None — удаление по `w` уже не то, что показано: ничего не делалось.
pub fn run_tidy(w: &World, td: &Tidy, scope: &Scope, base: &World, load: Load, exec: Exec, log: &mut dyn FnMut(&str))
    -> Option<Result<String, String>> {
    if tidy(w, &rescope(base, w, scope), log).delete != td.delete { return None; }
    let mut done: Vec<&str> = vec![];
    let mut zips: Vec<PathBuf> = vec![];
    let sum = |done: &[&str], zips: &[PathBuf]| {
        let z: Vec<String> = zips.iter().map(|z| z.display().to_string()).collect();
        format!("сделано: {}; копии: {}", if done.is_empty() { "ничего".into() } else { done.join(", ") }, if z.is_empty() { "нет".into() } else { z.join(", ") })
    };
    let stop = |step: &str, e: String, done: &[&str], zips: &[PathBuf]| Some(Err(format!("Остановлено на шаге «{step}»: {e}. {}", sum(done, zips))));
    if !td.delete.is_empty() {
        match exec(w, &td.delete, "delete-expired") {
            Ok(z) => { zips.push(z); done.push("удаление"); }
            Err(e) => return stop("удаление", e, &done, &zips),
        }
    }
    if !td.rename.is_empty() {
        let (w2, rp) = match load() { Ok(x) => x, Err(e) => return stop("имена", e, &done, &zips) };
        if !w2.incomplete.is_empty() { return stop("имена", RENAME_INCOMPLETE.into(), &done, &zips); }
        if for_scope(&w2, rp, &rescope(base, &w2, scope)) != td.rename { return stop("имена", STALE.into(), &done, &zips); }
        match exec(&w2, &td.rename, "rename") {
            Ok(z) => { zips.push(z); done.push("имена"); }
            Err(e) => return stop("имена", e, &done, &zips),
        }
    }
    if !td.install.is_empty() {
        let (w3, _) = match load() { Ok(x) => x, Err(e) => return stop("установка", e, &done, &zips) };
        let plan = install_promised(&w3, &td.install);
        if !plan.is_empty() {
            match exec(&w3, &plan, "install") {
                Ok(z) => { zips.push(z); done.push("установка"); }
                Err(e) => return stop("установка", e, &done, &zips),
            }
        }
    }
    Some(Ok(format!("Готово: {}", sum(&done, &zips))))
}

/// Установка после имён: те же отпечатки, что показаны в подтверждении, но по свежему снимку (имена уже новые).
pub fn install_promised(w: &World, shown: &[Action]) -> Vec<Action> {
    let want: HashSet<[u8; 20]> = shown.iter().filter_map(|a| match a { Action::Install { thumb, .. } => Some(*thumb), _ => None }).collect();
    crate::ops::plan_install(w).into_iter().filter(|a| matches!(a, Action::Install { thumb, .. } if want.contains(thumb))).collect()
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
    match &c.cert { Some(ci) => cert_who(ci, &c.folder), None => (c.folder.clone(), "сертификат не прочитан".into()) }
}

fn cert_who(ci: &CertInfo, folder: &str) -> (String, String) {
    let fio = format!("{} {}", ci.surname.as_deref().unwrap_or(""), ci.given.as_deref().unwrap_or("")).trim().to_string();
    let title = if ci.cn.is_empty() { folder.to_string() } else { ci.cn.clone() };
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

/// Строка фильтра «Нет на K»: сертификат в хранилищах без контейнера на K.
pub struct NoK {
    pub cert: CertInfo,
    pub on_pc: bool,
    /// пользователи (папка профиля, иначе SID), у которых он стоит
    pub profiles: Vec<String>,
}

/// ГОСТ-сертификаты в «Личном» компьютера и профилей, у которых нет папки на K (по отпечатку); привязанные к
/// токену, флешке, HDIMAGE и без привязки — не наши. Каждый отпечаток один раз.
pub fn no_k(w: &World) -> Vec<NoK> {
    let on_k: HashSet<[u8; 20]> = w.containers.iter().filter_map(|c| c.cert.as_ref()).map(|c| c.thumbprint).collect();
    let mut out: Vec<NoK> = vec![];
    for (loc, certs) in &w.stores {
        for s in certs {
            let ci = &s.cert;
            if !ci.gost || on_k.contains(&ci.thumbprint) || !s.prov.as_ref().is_some_and(|p| !w.foreign(&p.container)) { continue; }
            let i = match out.iter().position(|n| n.cert.thumbprint == ci.thumbprint) {
                Some(i) => i,
                None => { out.push(NoK { cert: ci.clone(), on_pc: false, profiles: vec![] }); out.len() - 1 }
            };
            let user = w.profiles.iter().find(|p| p.sid.eq_ignore_ascii_case(loc)).and_then(|p| p.path.file_name())
                .map_or_else(|| loc.clone(), |n| n.to_string_lossy().into_owned());
            let n = &mut out[i];
            if loc == LOCAL_MACHINE { n.on_pc = true; } else if !n.profiles.contains(&user) { n.profiles.push(user); }
        }
    }
    out
}

pub fn no_k_rows(w: &World, items: &[NoK], soon_days: i64, cache: &RevCache, ax: &Axis) -> Vec<RowView> {
    items.iter().map(|n| {
        let ci = &n.cert;
        let (title, subtitle) = cert_who(ci, "");
        let s = cert_status(ci, w.now, soon_days, is_revoked(cache, ci));
        RowView {
            folder: String::new(),
            title,
            subtitle,
            status: s,
            bar: bar(ax, ci),
            ghost_end: ghost_end(ax, ci),
            until: date(ci.expires()),
            note: row_note(s, ci.expires(), w.now),
            on_pc: on_pc_text(Some(n.on_pc)).into(),
        }
    }).collect()
}

/// Карточка сертификата «Нет на K»: поля сертификата и где он установлен.
pub fn no_k_details(w: &World, n: &NoK, soon_days: i64, cache: &RevCache) -> DetailsView {
    let c = Container { dir: PathBuf::new(), folder: String::new(), name: String::new(), complete: true, cert: Some(n.cert.clone()), cert_from_cer: false };
    let mut d = details_of(w, &c, cert_status(&n.cert, w.now, soon_days, is_revoked(cache, &n.cert)), cache, &[]);
    d.source = "из хранилища, папки на K нет".into();
    d.on_pc = on_pc_text(Some(n.on_pc)).into();
    d.in_profiles = n.profiles.len();
    let shown: Vec<&str> = n.profiles.iter().take(5).map(String::as_str).collect();
    let more = if n.profiles.len() > 5 { format!(", … (+{})", n.profiles.len() - 5) } else { String::new() };
    d.profiles_line = if n.profiles.is_empty() { "Профили: нет".into() } else { format!("Профили: {} ({}{more})", n.profiles.len(), shown.join(", ")) };
    d.no_k = true;
    d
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
    /// «Ещё в профилях: N|нет» или для «Нет на K» — «Профили: N (имена)|нет»
    pub profiles_line: String,
    /// сертификат без папки на K: ключа нет, проверять и показывать на K нечего
    pub no_k: bool,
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
    details_of(w, c, key_status(c, w.now, soon_days, cache), cache, rename_plan)
}

fn details_of(w: &World, c: &Container, s: Status, cache: &RevCache, rename_plan: &[Action]) -> DetailsView {
    let ci = c.cert.as_ref();
    let (name, org) = who(c);
    let opt = |v: Option<&String>| v.cloned().unwrap_or_else(|| "—".into());
    let short = ci.is_some_and(key_short);
    let in_profiles = ci.map_or(0, |c| in_profiles(w, &c.thumbprint));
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
        in_profiles,
        profiles_line: format!("Ещё в профилях: {}", if in_profiles > 0 { in_profiles.to_string() } else { "нет".into() }),
        no_k: false,
        thumb: ci.map_or(String::new(), |c| thumb_hex(&c.thumbprint)),
        folder: c.folder.clone(),
        has_cert: ci.is_some(),
    }
}
