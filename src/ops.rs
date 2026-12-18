//! Операции над ключами: план → zip-копия → выполнение.
//! План строится по снимку `World`; `execute` сначала кладёт всё затрагиваемое в zip и
//! перед каждым разрушающим шагом ещё раз сверяет его с правилами (не доверяет плану вслепую).
use crate::backup::{Backup, tree};
use crate::cert::{CertInfo, find_in_header};
use crate::container::{Container, duplicates, encode_name_key, primary_of, reader_fqcn};
use crate::cpreg::{RegContainer, container_path_ok};
use crate::naming::{NAME_MAX, container_name, folder_name};
use crate::status::{Status, status};
use crate::store::{ProvInfo, StoredCert, prov_for, same_container};
use crate::view::thumb_hex as hex;
use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use time::OffsetDateTime;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Папку переименовать, в `name.key` записать новое имя, привязки в хранилищах перевести на новое.
    Rename { dir: PathBuf, new_folder: String, new_name: String, old_name: String },
    /// В «Личное» локального компьютера: один раз для всех пользователей (решение владельца 17.12.2026).
    Install { thumb: [u8; 20], fqcn: String },
    DeleteDir { dir: PathBuf },
    /// `loc` — SID или `"LocalMachine"`.
    DeleteStoreCert { loc: String, thumb: [u8; 20] },
    DeleteRegContainer { key_path: String },
}

#[derive(Clone)]
pub struct World {
    pub root: PathBuf,
    pub containers: Vec<Container>,
    /// (SID или "LocalMachine", содержимое «Личного»)
    pub stores: Vec<(String, Vec<StoredCert>)>,
    pub reg: Vec<RegContainer>,
    pub now: OffsetDateTime,
    /// `FAT12\<том>_<метка>` диска `root` (см. `volume_of`). None — привязки в уникальном виде
    /// нельзя отличить от флешки, такие сертификаты не удаляются.
    pub k_volume: Option<String>,
    /// Профили из `profiles::list()`: для подписей в `describe` (папка профиля вместо SID).
    pub profiles: Vec<crate::profiles::Profile>,
    /// Что при чтении пропущено (занятый куст профиля, хранилище компьютера). Непусто — ключи (папки, контейнеры
    /// в реестре) не удаляются и имена не приводятся: там может быть действующая ссылка на них.
    pub incomplete: Vec<String>,
    /// Отпечатки с подтверждённым отзывом (`Revocation::Revoked`): удаляются как истёкшие. Не проверено — не здесь.
    pub revoked: HashSet<[u8; 20]>,
}

pub const LOCAL_MACHINE: &str = "LocalMachine";

/// Всё, что меняет систему; в тестах подменяется.
pub trait Effects {
    fn unique_name(&mut self, fqcn: &str, prov_type: u32) -> Result<String, String>;
    fn store_add(&mut self, loc: &str, der: &[u8], prov: &ProvInfo) -> Result<(), String>;
    fn store_remove(&mut self, loc: &str, thumb: &[u8; 20]) -> Result<(), String>;
    fn reg_remove(&mut self, key_path: &str) -> Result<(), String>;
    /// Ветка для копии: (окончание имени в zip, содержимое) — `.reg` и файлы сертификатов пользователя. `loc_or_key`: SID, "LocalMachine" (ветка `My`) или `HKLM\...` (контейнер в реестре).
    fn export_branch(&mut self, loc_or_key: &str) -> Result<Vec<(String, Vec<u8>)>, String>;
}

/// `FAT12\VOL_LABEL\FOLDER\ABCD` → `FAT12\VOL_LABEL`.
pub fn volume_of(unique: &str) -> Option<String> {
    let p: Vec<&str> = unique.split('\\').collect();
    (p.len() == 4 && p[0].eq_ignore_ascii_case("FAT12")).then(|| format!(r"{}\{}", p[0], p[1]))
}

/// Куда ведёт привязка ключа (всё в нижнем регистре).
enum Target { KName(String), KFolder(String), Reg(String), Foreign }

impl World {
    /// Удаляется: истёк или отзыв подтверждён (`revoked`), и второй сертификат того же контейнера тоже.
    fn dead(&self, c: &CertInfo) -> bool {
        (c.expires() < self.now || self.revoked.contains(&c.thumbprint)) && c.also.iter().all(|s| self.dead(s))
    }

    /// Привязка ведёт на токен, флешку, HDIMAGE или ещё куда-то не на K и не в реестр.
    pub fn foreign(&self, container: &str) -> bool { matches!(self.target(container), Target::Foreign) }

    fn target(&self, container: &str) -> Target {
        let c = container.to_lowercase();
        let single = |n: &str| !n.is_empty() && !n.contains('\\');
        if let Some(n) = c.strip_prefix(&reader_fqcn(&self.root, "").to_lowercase()) {
            return if single(n) { Target::KName(n.into()) } else { Target::Foreign };
        }
        // дружественное `\\.\REGISTRY\имя` и уникальное `REGISTRY\\имя`
        if let Some(n) = c.strip_prefix(r"\\.\registry\").or_else(|| c.strip_prefix(r"registry\\")) {
            return if single(n) { Target::Reg(n.into()) } else { Target::Foreign };
        }
        let p: Vec<&str> = c.split('\\').collect();
        match (&self.k_volume, volume_of(&c)) {
            (Some(k), Some(v)) if k.to_lowercase() == v && !p[2].is_empty() => Target::KFolder(p[2].into()),
            _ => Target::Foreign,
        }
    }

    fn points_to(&self, t: &Target, c: &Container) -> bool {
        match t {
            Target::KName(n) => c.name.to_lowercase() == *n,
            Target::KFolder(f) => c.folder.to_lowercase() == *f,
            _ => false,
        }
    }

    /// Грубо (без тома): привязка может вести на этот контейнер. Для выбора веток в копию —
    /// надмножество того, что потом совпадёт по `same_container`.
    fn may_link(&self, prov: &str, c: &Container) -> bool {
        let p = prov.to_lowercase();
        let parts: Vec<&str> = p.split('\\').collect();
        p == reader_fqcn(&self.root, &c.name).to_lowercase()
            || (volume_of(&p).is_some() && parts[2] == c.folder.to_lowercase())
    }

    /// Привязка ведёт на этот контейнер: с известным томом — точно, без него — грубо (`may_link`).
    fn links_to(&self, prov: &str, c: &Container) -> bool {
        if self.k_volume.is_some() { self.points_to(&self.target(prov), c) } else { self.may_link(prov, c) }
    }

    /// Контейнер по дружественному имени; имя, которое носят несколько папок, — ошибка (fqcn неоднозначен).
    fn by_name(&self, fqcn: &str) -> Result<&Container, String> {
        let mut it = self.containers.iter().filter(|c| !c.name.is_empty() && reader_fqcn(&self.root, &c.name).eq_ignore_ascii_case(fqcn));
        match (it.next(), it.next()) {
            (Some(c), None) => Ok(c),
            (None, _) => Err(format!("контейнера {fqcn} нет в списке")),
            _ => Err(format!("имя {fqcn} носят несколько папок — снимите отметки и приведите имена сразу для всех")),
        }
    }

    /// Сертификаты всех хранилищ, чья привязка подходит под `links`.
    fn linked<'a>(&'a self, links: impl Fn(&str) -> bool + 'a) -> impl Iterator<Item = &'a StoredCert> {
        self.stores.iter().flat_map(|(_, cs)| cs).filter(move |s| s.prov.as_ref().is_some_and(|p| links(&p.container)))
    }

    /// Остальные папки с тем же именем в name.key (папку скопировали в Проводнике): по имени их не различить.
    fn namesakes<'a>(&'a self, c: &'a Container) -> impl Iterator<Item = &'a Container> {
        self.containers.iter().filter(move |o| !c.name.is_empty() && o.dir != c.dir && o.name.to_lowercase() == c.name.to_lowercase())
    }

    /// Почему папку не переименовать, не порвав ссылок из хранилищ; None — можно.
    fn rename_block(&self, c: &Container) -> Option<String> {
        if !c.name.is_empty() && self.linked(|p| p.to_lowercase() == c.name.to_lowercase()).next().is_some() {
            return Some(format!("на имя «{}» ссылаются без указания диска — не переименовываю", c.name));
        }
        let mut links = self.linked(|p| self.links_to(p, c)).peekable();
        links.peek()?;
        if self.namesakes(c).next().is_some() {
            return Some(format!("имя «{}» носят несколько папок, и на него есть ссылка — не переименовываю", c.name));
        }
        links.any(|s| c.cert.as_ref().is_none_or(|ci| ci.thumbprint != s.cert.thumbprint))
            .then(|| "к контейнеру привязан другой сертификат — не переименовываю".into())
    }

    /// «Привести имена» займётся этой папкой: полная, с неистёкшим сертификатом, ссылки не мешают.
    fn movable(&self, c: &Container) -> bool { renamable(self, c).is_some() && self.rename_block(c).is_none() }

    /// Имя общее с другой папкой, и «Привести имена» их не разведёт.
    fn name_stuck(&self, c: &Container) -> bool {
        self.namesakes(c).next().is_some()
            && !(self.incomplete.is_empty() && (self.movable(c) || self.namesakes(c).all(|o| self.movable(o))))
    }

    /// Подпись хранилища: папка профиля (SID) или «Локальный компьютер».
    fn loc_name(&self, loc: &str) -> String {
        if loc == LOCAL_MACHINE { return "Локальный компьютер".into(); }
        match self.profiles.iter().find(|p| p.sid.eq_ignore_ascii_case(loc)).and_then(|p| p.path.file_name()) {
            Some(n) => format!("{} ({loc})", n.to_string_lossy()),
            None => loc.to_string(),
        }
    }

    /// В хранилище уже есть этот отпечаток с привязкой к другому считывателю (токен, флешка) или к
    /// существующему контейнеру в реестре: не перезаписывать. Ссылку на исчезнувший контейнер в реестре
    /// установка переводит на K.
    fn foreign_copy(&self, loc: &str, thumb: &[u8; 20]) -> bool {
        self.stores.iter().filter(|(l, _)| l == loc).flat_map(|(_, cs)| cs).any(|s| {
            s.cert.thumbprint == *thumb && s.prov.as_ref().is_some_and(|p| match self.target(&p.container) {
                Target::Foreign => true,
                Target::Reg(n) => self.reg.iter().any(|r| r.name.to_lowercase() == n),
                _ => false,
            })
        })
    }

    /// Можно удалять папку: сертификат из header.key истёк или отозван.
    fn deletable(&self, c: &Container) -> bool {
        !c.cert_from_cer && c.cert.as_ref().is_some_and(|ci| ci.gost && self.dead(ci))
    }

    /// Почему ключ `what` не удаляем, хотя его сертификат истёк или отозван; `name` и `folder` — имя и папка контейнера.
    /// К нему может быть привязан действующий сертификат (продлённый на тот же ключ), в том числе в непрочитанном хранилище.
    fn keep(&self, what: &str, name: &str, folder: &str) -> Option<String> {
        if !self.incomplete.is_empty() { return Some(format!("{what} не удаляю: не прочитано — {}", self.incomplete.join(", "))); }
        self.linked(|p| maybe_links(p, name, folder)).find(|s| !self.dead(&s.cert))
            .map(|s| format!("{what} не удаляю: к ключу привязан действующий сертификат {}", hex(&s.cert.thumbprint)))
    }

    fn keep_dir(&self, c: &Container) -> Option<String> {
        let what = format!("папку {}", c.dir.display());
        // сюда же — занятый name.key: ссылку по имени было бы не узнать
        if c.name.is_empty() && c.dir.join("name.key").exists() { return Some(format!("{what} не удаляю: имя контейнера не прочитано")); }
        self.keep(&what, &c.name, &c.folder)
    }

    fn keep_reg(&self, r: &RegContainer) -> Option<String> {
        self.keep(&format!("контейнер в реестре {}", r.key_path), &r.name, "")
    }

    fn reg_deletable(&self, r: &RegContainer) -> bool {
        container_path_ok(&r.key_path) && r.cert.as_ref().is_some_and(|ci| ci.gost && self.dead(ci))
    }
}

/// С запасом: привязка могла бы вести на этот контейнер (совпало имя или папка, хоть бы и на другом носителе).
/// Только для «не удалять»: лишний оставленный ключ лучше потерянного.
fn maybe_links(prov: &str, name: &str, folder: &str) -> bool {
    let (p, name) = (prov.to_lowercase(), name.to_lowercase());
    (!name.is_empty() && p.rsplit('\\').next() == Some(name.as_str()))
        || (!folder.is_empty() && p.contains(&format!(r"\{}\", folder.to_lowercase())))
}

/// Сертификат папки, которой положено имя по правилам: ГОСТ, контейнер полный, ключ не истёк.
fn renamable<'a>(w: &World, c: &'a Container) -> Option<&'a CertInfo> {
    c.cert.as_ref().filter(|ci| c.complete && ci.gost && status(c, w.now, 0, false) != Status::Expired)
}

fn valid_folder(f: &str) -> bool { (1..=12).contains(&f.len()) && f.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') }
fn valid_name(n: &str) -> bool {
    (1..=NAME_MAX).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b)) && encode_name_key(n).is_some()
}

/// Полные, с сертификатом, не истёкшие; уже правильно названные не трогаем.
pub fn plan_rename(w: &World, log: &mut dyn FnMut(&str)) -> Vec<Action> {
    let disk: Vec<String> = fs::read_dir(&w.root)
        .map(|rd| rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect())
        .unwrap_or_default();
    let (mut new_names, mut new_folders): (Vec<String>, Vec<String>) = (vec![], vec![]);
    let mut out = vec![];
    for (i, c) in w.containers.iter().enumerate() {
        let Some(ci) = renamable(w, c) else { continue };
        // из папок с общим именем оно остаётся первой, следующие получат свои
        let moves_later = |j: usize, o: &Container| j > i && o.name.eq_ignore_ascii_case(&c.name) && w.movable(o);
        let names: HashSet<String> = w.containers.iter().enumerate().filter(|(j, o)| *j != i && !moves_later(*j, o))
            .map(|(_, o)| o.name.clone()).chain(new_names.iter().cloned()).collect();
        let folders: HashSet<String> = disk.iter().chain(w.containers.iter().map(|o| &o.folder))
            .filter(|f| **f != c.folder).chain(new_folders.iter()).cloned().collect();
        let name = container_name(ci, &names);
        let Some(folder) = folder_name(ci, &folders) else {
            log(&format!("{}: все варианты имени папки заняты, не переименовываю", c.folder));
            continue;
        };
        if name == c.name && folder == c.folder { continue; }
        if let Some(why) = w.rename_block(c) {
            log(&format!("{}: {why}", c.folder));
            continue;
        }
        if !valid_folder(&folder) || !valid_name(&name) {
            log(&format!("{}: правила дали недопустимое имя ({folder} / {name}), не переименовываю", c.folder));
            continue;
        }
        new_names.push(name.clone());
        new_folders.push(folder.clone());
        out.push(Action::Rename { dir: c.dir.clone(), new_folder: folder, new_name: name, old_name: c.name.clone() });
    }
    out
}

/// Действующие и полные (сертификат из header.key); из дублей — основной. Ставятся только в «Локальный компьютер»;
/// уже стоящие там со ссылкой на эту папку и папки с неразводимым общим именем (см. журнал имён) пропускаются. Хранилище компьютера не прочитано — ничего не ставим.
pub fn plan_install(w: &World) -> Vec<Action> {
    let Some((_, lm)) = w.stores.iter().find(|(l, _)| l == LOCAL_MACHINE) else { return vec![] };
    let dups = duplicates(&w.containers);
    let mut out = vec![];
    for (i, c) in w.containers.iter().enumerate() {
        let Some(ci) = &c.cert else { continue };
        if c.cert_from_cer || c.name.is_empty() || !ci.gost || w.revoked.contains(&ci.thumbprint) || !matches!(status(c, w.now, 0, false), Status::Valid | Status::Soon) {
            continue;
        }
        if dups.get(&ci.thumbprint).is_some_and(|g| primary_of(&w.containers, g) != i) { continue; }
        let installed = lm.iter().any(|s| s.cert.thumbprint == ci.thumbprint && s.prov.as_ref().is_some_and(|p| w.points_to(&w.target(&p.container), c)));
        if installed || w.foreign_copy(LOCAL_MACHINE, &ci.thumbprint) || w.name_stuck(c) { continue; }
        out.push(Action::Install { thumb: ci.thumbprint, fqcn: reader_fqcn(&w.root, &c.name) });
    }
    out
}

/// Кому проверять отзыв: неистёкшие сертификаты контейнеров K и сертификаты в хранилищах без папки на K
/// (не на токене, флешке, HDIMAGE), каждый отпечаток один раз.
pub fn revocation_candidates(w: &World) -> Vec<&CertInfo> {
    let on_k: HashSet<[u8; 20]> = w.containers.iter().filter_map(|c| c.cert.as_ref()).map(|c| c.thumbprint).collect();
    let stored = w.stores.iter().flat_map(|(_, cs)| cs)
        .filter(|s| !on_k.contains(&s.cert.thumbprint) && s.prov.as_ref().is_some_and(|p| !w.foreign(&p.container)))
        .map(|s| &s.cert);
    let mut seen = HashSet::new();
    w.containers.iter().filter_map(|c| c.cert.as_ref()).chain(stored)
        .filter(|c| c.gost && c.expires() >= w.now && seen.insert(c.thumbprint)).collect()
}

/// Проверить отзыв у `revocation_candidates` и записать отозванные в `w.revoked`. `check(der)` — true только для
/// подтверждённого отзыва (в тестах — подделка без сети). `out_of_time()` спрашивается перед каждым: true —
/// остальные не проверяются (остаются «не проверен»). Возвращает (проверено, всего).
pub fn mark_revoked(w: &mut World, check: &mut dyn FnMut(&[u8]) -> bool, out_of_time: &mut dyn FnMut() -> bool) -> (usize, usize) {
    let all = revocation_candidates(w);
    let total = all.len();
    let mut hit = vec![];
    let mut done = 0;
    for c in all {
        if out_of_time() { break; }
        done += 1;
        if check(&c.der) { hit.push(c.thumbprint); }
    }
    w.revoked.extend(hit);
    (done, total)
}

/// Правила «Откуда удаляем истёкший или отозванный ключ». Порядок: DeleteStoreCert, DeleteDir, DeleteRegContainer.
pub fn plan_delete_expired(w: &World, log: &mut dyn FnMut(&str)) -> Vec<Action> {
    let doomed: Vec<bool> = w.containers.iter().map(|c| w.deletable(c)).collect();
    let reg_doomed: Vec<bool> = w.reg.iter().map(|r| w.reg_deletable(r)).collect();
    let survives = |t: &Target| match t {
        Target::KName(_) | Target::KFolder(_) => w.containers.iter().zip(&doomed).any(|(c, d)| !d && w.points_to(t, c)),
        Target::Reg(n) => w.reg.iter().zip(&reg_doomed).any(|(r, d)| !d && r.name.to_lowercase() == *n),
        Target::Foreign => true,
    };
    let mut out = vec![];
    for (loc, certs) in &w.stores {
        for s in certs {
            let ci = &s.cert;
            if !ci.gost || !w.dead(ci) { continue; }
            let Some(p) = &s.prov else { continue }; // без привязки — не наш
            if survives(&w.target(&p.container)) { continue; }
            let a = Action::DeleteStoreCert { loc: loc.clone(), thumb: ci.thumbprint };
            if !out.contains(&a) { out.push(a); }
        }
    }
    // истёкший сертификат из хранилищ убираем, а сам ключ с действующей привязкой — нет
    let mut key = |keep: Option<String>, a: Action| match keep { Some(why) => log(&why), None => out.push(a) };
    for (c, _) in w.containers.iter().zip(&doomed).filter(|(_, d)| **d) { key(w.keep_dir(c), Action::DeleteDir { dir: c.dir.clone() }); }
    for (r, _) in w.reg.iter().zip(&reg_doomed).filter(|(_, d)| **d) {
        key(w.keep_reg(r), Action::DeleteRegContainer { key_path: r.key_path.clone() });
    }
    out
}

fn line(w: &World, a: &Action) -> String {
    match a {
        Action::Rename { dir, new_folder, new_name, old_name } =>
            format!("Переименовать {} → {new_folder}, имя «{old_name}» → «{new_name}», ссылки в хранилищах перевести", dir.display()),
        Action::Install { thumb, fqcn } => format!("Установить {} ({fqcn}) в «Личное»: {}", hex(thumb), w.loc_name(LOCAL_MACHINE)),
        Action::DeleteDir { dir } => format!("Удалить папку {}", dir.display()),
        Action::DeleteStoreCert { loc, thumb } => format!("Удалить сертификат {} из «Личное»: {}", hex(thumb), w.loc_name(loc)),
        Action::DeleteRegContainer { key_path } => format!("Удалить контейнер в реестре {key_path}"),
    }
}

/// Имя пользователя для людей: папка профиля, SID — только если профиль неизвестен.
pub fn user_name(w: &World, loc: &str) -> String {
    w.profiles.iter().find(|p| p.sid.eq_ignore_ascii_case(loc)).and_then(|p| p.path.file_name())
        .map_or_else(|| loc.to_string(), |n| n.to_string_lossy().into_owned())
}

/// «Примеров И. П., ООО «Ромашка» — до 08.08.2026»; сертификат на организацию — по организации.
fn owner(c: &CertInfo) -> String {
    let initials: String = c.given.as_deref().unwrap_or("").split_whitespace()
        .filter_map(|p| p.chars().next()).map(|ch| format!(" {ch}.")).collect();
    let who = match (c.surname.as_deref(), c.org.as_deref()) {
        (Some(sn), Some(org)) if !sn.is_empty() => format!("{sn}{initials}, {org}"),
        (Some(sn), None) if !sn.is_empty() => format!("{sn}{initials}"),
        (_, Some(org)) => org.to_string(),
        _ => c.cn.clone(),
    };
    format!("{who} — до {}", crate::view::date(c.expires()))
}

/// Отпечаток, к которому относится действие (для группировки), и папка, если отпечатка нет.
fn group_key(w: &World, a: &Action) -> ([u8; 20], Option<PathBuf>) {
    let by_dir = |dir: &PathBuf| match w.containers.iter().find(|c| &c.dir == dir).and_then(|c| c.cert.as_ref()) {
        Some(ci) => (ci.thumbprint, None),
        None => ([0; 20], Some(dir.clone())),
    };
    match a {
        Action::Rename { dir, .. } | Action::DeleteDir { dir } => by_dir(dir),
        Action::Install { thumb, .. } | Action::DeleteStoreCert { thumb, .. } => (*thumb, None),
        Action::DeleteRegContainer { key_path } => match w.reg.iter().find(|r| &r.key_path == key_path).and_then(|r| r.cert.as_ref()) {
            Some(ci) => (ci.thumbprint, None),
            None => ([0; 20], Some(PathBuf::from(key_path))),
        },
    }
}

fn cert_by_thumb<'a>(w: &'a World, t: &[u8; 20]) -> Option<&'a CertInfo> {
    w.containers.iter().filter_map(|c| c.cert.as_ref())
        .chain(w.stores.iter().flat_map(|(_, cs)| cs.iter().map(|s| &s.cert)))
        .chain(w.reg.iter().filter_map(|r| r.cert.as_ref()))
        .find(|c| c.thumbprint == *t)
}

fn users_text(names: &[String]) -> String {
    match names {
        [one] => format!("у пользователя {one}"),
        _ => {
            let shown: Vec<&str> = names.iter().take(3).map(String::as_str).collect();
            let more = if names.len() > 3 { format!(", … (+{})", names.len() - 3) } else { String::new() };
            format!("у {}: {}{more}", crate::view::plural(names.len(), "пользователя", "пользователей", "пользователей"), shown.join(", "))
        }
    }
}

/// Для людей (окно подтверждения, начало manifest.txt): по сертификату — владелец, срок и что с ним будет.
/// Полные отпечатки и SID — только в `describe_manifest`.
pub fn describe(w: &World, a: &[Action]) -> String {
    let mut keys: Vec<([u8; 20], Option<PathBuf>)> = vec![];
    for x in a { let k = group_key(w, x); if !keys.contains(&k) { keys.push(k); } }
    keys.iter().map(|k| {
        let acts: Vec<&Action> = a.iter().filter(|x| group_key(w, x) == *k).collect();
        let head = match (&k.1, cert_by_thumb(w, &k.0)) {
            (None, Some(ci)) if w.revoked.contains(&ci.thumbprint) => format!("{}, отозван", owner(ci)),
            (None, Some(ci)) => owner(ci),
            (None, None) => format!("Сертификат {}…", &hex(&k.0)[..8]),
            (Some(p), _) => format!("Без сертификата: {}", p.display()),
        };
        let mut lines = vec![head];
        let mut users = vec![];
        let mut machine = false;
        for x in &acts {
            match x {
                Action::DeleteStoreCert { loc, .. } if loc == LOCAL_MACHINE => machine = true,
                Action::DeleteStoreCert { loc, .. } => users.push(user_name(w, loc)),
                _ => {}
            }
        }
        if !users.is_empty() { lines.push(format!("удалить сертификат {}", users_text(&users))); }
        if machine { lines.push("удалить сертификат из «Локального компьютера»".into()); }
        for x in &acts {
            lines.push(match x {
                Action::Rename { dir, new_folder, new_name, .. } => format!("{} → {new_folder} (контейнер: {new_name})",
                    dir.file_name().map_or_else(|| dir.display().to_string(), |n| n.to_string_lossy().into_owned())),
                Action::Install { .. } => "установить на компьютер (для всех пользователей)".into(),
                Action::DeleteDir { dir } => format!("удалить папку {}", dir.display()),
                Action::DeleteRegContainer { key_path } => format!("удалить контейнер в реестре {}", key_path.rsplit('\\').next().unwrap_or(key_path)),
                Action::DeleteStoreCert { .. } => continue,
            });
        }
        lines.iter().enumerate().map(|(i, l)| if i == 0 { l.clone() } else { format!("   {l}") }).collect::<Vec<_>>().join("\n")
    }).collect::<Vec<_>>().join("\n\n")
}

/// manifest.txt: текст для людей и в конце — по строке на действие с полными отпечатками и SID.
pub fn describe_manifest(w: &World, a: &[Action]) -> String {
    format!("{}\n\nПо действиям (полные отпечатки и SID):\n{}", describe(w, a), a.iter().map(|x| line(w, x)).collect::<Vec<_>>().join("\n"))
}

/// Настоящие хранилища, профили и реестр.
pub fn execute(w: &World, a: &[Action], action_name: &str, log: &mut dyn FnMut(&str)) -> Result<PathBuf, String> {
    let mut eff = RealEffects::new();
    for l in &eff.leftovers { log(&format!("Куст HKU\\{l} после прошлого сбоя не выгружен")); }
    execute_with(w, a, action_name, log, &mut eff)
}

pub fn execute_with(w: &World, a: &[Action], action_name: &str, log: &mut dyn FnMut(&str), eff: &mut dyn Effects) -> Result<PathBuf, String> {
    if a.is_empty() { return Err("нет действий".into()); }
    // что заведомо не сделать, пропускаем: одна занятая папка не мешает остальным. Не осталось ничего — и zip не нужен
    let mut blocked = vec![];
    let todo: Vec<Action> = a.iter().filter(|act| {
        let e = match act {
            Action::Rename { dir, .. } | Action::DeleteDir { dir } => tree(dir, "").err().map(|e| format!("папка не читается: {e}")),
            Action::Install { fqcn, .. } => w.by_name(fqcn).and_then(|c| match &c.cert {
                Some(ci) => eff.unique_name(fqcn, prov_type(ci)).map(|_| ()),
                None => Err("нет сертификата".into()),
            }).err(),
            _ => None,
        };
        let Some(e) = e else { return true };
        log(&format!("Ошибка: {}: {e}", line(w, act)));
        blocked.push(e);
        false
    }).cloned().collect();
    if todo.is_empty() { return Err(format!("{} ошибок, ничего не менялось: {}", blocked.len(), blocked[0])); }
    let a = &todo[..];
    // что изменится
    let mut dirs: Vec<&PathBuf> = vec![];
    let mut locs: BTreeSet<String> = BTreeSet::new();
    let mut keys: Vec<&str> = vec![];
    let mut cers: Vec<(&[u8; 20], &[u8])> = vec![];
    let linked_locs = |c: &Container| -> Vec<String> {
        w.stores.iter().filter(|(_, cs)| cs.iter().any(|s| s.prov.as_ref().is_some_and(|p| w.may_link(&p.container, c))))
            .map(|(l, _)| l.clone()).collect()
    };
    for act in a {
        match act {
            Action::Rename { dir, .. } | Action::DeleteDir { dir } => {
                if !dirs.contains(&dir) { dirs.push(dir); }
                if let (Action::Rename { .. }, Some(c)) = (act, w.containers.iter().find(|c| &c.dir == dir)) { locs.extend(linked_locs(c)); }
            }
            Action::Install { .. } => { locs.insert(LOCAL_MACHINE.into()); }
            Action::DeleteStoreCert { loc, thumb } => {
                locs.insert(loc.clone());
                // один и тот же сертификат обычно стоит в нескольких хранилищах: в zip — один раз
                if cers.iter().any(|(t, _)| *t == thumb) {
                } else if let Some(s) = w.stores.iter().filter(|(l, _)| l == loc).flat_map(|(_, cs)| cs).find(|s| s.cert.thumbprint == *thumb) {
                    cers.push((thumb, &s.cert.der));
                }
            }
            Action::DeleteRegContainer { key_path } => keys.push(key_path),
        }
    }

    let mut b = Backup::begin(&w.root, action_name, w.now).map_err(|e| format!("копия не создана, ничего не менялось: {e}"))?;
    let fail = |e: std::io::Error| format!("копия не собрана, ничего не менялось: {e}");
    for d in &dirs {
        let f = d.file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_default();
        b.add_dir(d, &format!("keys/{f}")).map_err(fail)?;
    }
    let mut map = vec![];
    let mut backed: HashSet<String> = HashSet::new();
    for (n, what) in locs.iter().map(String::as_str).chain(keys.iter().copied()).enumerate() {
        match eff.export_branch(what) {
            Ok(parts) => {
                for (name, bytes) in &parts { b.add_bytes(&format!("reg/{n}{name}"), bytes).map_err(fail)?; }
                map.push(format!("reg/{n}.reg{} = {}", if parts.len() > 1 { format!(", reg/{n}/") } else { String::new() }, w.loc_name(what)));
                backed.insert(what.to_string());
            }
            // занятый куст пользователя, контейнер в реестре: пропускаем (без копии их шаг не пройдёт), остальное делаем
            Err(e) if what != LOCAL_MACHINE => log(&format!("{what} пропущен: {e}")),
            Err(e) => return Err(format!("выгрузка {what} не удалась, ничего не менялось: {e}")),
        }
    }
    for (t, der) in &cers {
        b.add_bytes(&format!("certs/{}.cer", hex(t)), der).map_err(fail)?;
    }
    let manifest = format!("{}\n\nВ копии:\n{}\n", describe_manifest(w, a), map.join("\n"));
    let zip = b.finish(&manifest).map_err(fail)?;
    log(&format!("Копия: {}", zip.display()));

    let mut errors = blocked.len();
    for act in a {
        let r = match act {
            Action::Rename { dir, new_folder, new_name, old_name } => rename(w, eff, dir, new_folder, new_name, old_name, &backed, log),
            Action::Install { thumb, fqcn } => install(w, eff, thumb, fqcn, &backed, log),
            Action::DeleteDir { dir } => delete_dir(w, dir),
            Action::DeleteStoreCert { loc, thumb } => {
                let ok = w.stores.iter().filter(|(l, _)| l == loc).flat_map(|(_, cs)| cs)
                    .any(|s| s.cert.thumbprint == *thumb && w.dead(&s.cert));
                if !ok { Err("сертификат не истёк и не отозван или его нет в списке — не удаляю".into()) }
                else if !backed.contains(loc) { Err("ветки нет в копии".into()) }
                else { eff.store_remove(loc, thumb) }
            }
            Action::DeleteRegContainer { key_path } => {
                let r = w.reg.iter().find(|r| &r.key_path == key_path && w.reg_deletable(r));
                if r.is_none() { Err("контейнер не истёк и не отозван или чужой путь — не удаляю".into()) }
                else if let Some(why) = r.and_then(|r| w.keep_reg(r)) { Err(why) }
                else if !backed.contains(key_path.as_str()) { Err("ветки нет в копии".into()) }
                else { eff.reg_remove(key_path) }
            }
        };
        match r {
            Ok(()) => log(&format!("Готово: {}", line(w, act))),
            Err(e) => { errors += 1; log(&format!("Ошибка: {}: {e}", line(w, act))); }
        }
    }
    if errors > 0 { Err(format!("{errors} ошибок при выполнении, копия: {}", zip.display())) } else { Ok(zip) }
}

fn check_child(w: &World, dir: &Path) -> Result<(), String> {
    let name = dir.file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_default();
    if dir.parent() != Some(w.root.as_path()) || name.is_empty() || name.eq_ignore_ascii_case("_RCF") || !dir.is_dir() || crate::winsys::is_reparse(dir) {
        return Err(format!("{} — не папка контейнера в {}", dir.display(), w.root.display()));
    }
    Ok(())
}

fn delete_dir(w: &World, dir: &Path) -> Result<(), String> {
    check_child(w, dir)?;
    let c = w.containers.iter().find(|c| c.dir == dir).ok_or("контейнера нет в списке")?;
    if !w.deletable(c) { return Err("ключ не истёк и не отозван (или сертификат не из header.key) — не удаляю".into()); }
    if let Some(why) = w.keep_dir(c) { return Err(why); }
    // снимок мог устареть: перед удалением сверяем header.key на диске
    let thumb = c.cert.as_ref().map(|ci| ci.thumbprint);
    let fresh = fs::read(dir.join("header.key")).ok().and_then(|h| find_in_header(&h));
    if !fresh.is_some_and(|f| Some(f.thumbprint) == thumb && w.dead(&f)) {
        return Err("header.key на диске не тот или ключ не истёк и не отозван — не удаляю".into());
    }
    // сначала убираем папку целиком: занятый файл не даст, и она останется нетронутой, а не удалённой наполовину
    let tmp = w.root.join("_RCF").join("tmp");
    let gone = tmp.join(format!("import-del-{}", c.folder));
    let _ = fs::remove_dir_all(&gone); // остаток прошлого раза
    fs::create_dir_all(&tmp).and_then(|()| fs::rename(dir, &gone)).map_err(|e| format!("папка занята: {e}"))?;
    fs::remove_dir_all(&gone).map_err(|e| format!("папка убрана в {}, но удалена не до конца: {e}", gone.display()))
}

fn prov_type(ci: &CertInfo) -> u32 { prov_for(ci, "").prov_type }

/// Вернуть папке старое имя и name.key — старое содержимое; что не вернулось — в тексте ошибки.
fn undo(dir: &Path, new_dir: &Path, moved: bool, old_key: Option<&[u8]>) -> Result<(), String> {
    let mut errs = vec![];
    let nk = new_dir.join("name.key");
    if let Some(b) = old_key && fs::read(&nk).ok().as_deref() != Some(b) && let Err(e) = fs::write(&nk, b) {
        errs.push(format!("старый name.key не восстановлен ({e})"));
    }
    if moved && let Err(e) = fs::rename(new_dir, dir) {
        errs.push(format!("папку не вернуть ({e}): она теперь {}", new_dir.display()));
    }
    if errs.is_empty() { Ok(()) } else { Err(errs.join(", ")) }
}

/// Ссылки на контейнер `c` с отпечатком `thumb`: все в копии и каждую КриптоПро узнаёт по `old_fqcn`/`old_unique`.
/// Возвращает их число; иначе Err — ничего ещё не менялось.
fn check_links(w: &World, c: &Container, thumb: &[u8; 20], old_fqcn: &str, old_unique: &str, backed: &HashSet<String>) -> Result<usize, String> {
    let links: Vec<(&str, &StoredCert)> = w.stores.iter().flat_map(|(l, cs)| cs.iter().map(move |s| (l.as_str(), s)))
        .filter(|(_, s)| s.cert.thumbprint == *thumb && s.prov.as_ref().is_some_and(|p| w.links_to(&p.container, c))).collect();
    if let Some((l, _)) = links.iter().find(|(l, _)| !backed.contains(*l)) {
        return Err(format!("хранилища {} нет в копии", w.loc_name(l)));
    }
    let hit = |s: &StoredCert| s.cert.thumbprint == *thumb && s.prov.as_ref().is_some_and(|p| same_container(&p.container, old_fqcn, old_unique));
    let found = w.stores.iter().flat_map(|(_, cs)| cs).filter(|s| hit(s)).count();
    if found != links.len() || links.iter().any(|(_, s)| !hit(s)) {
        return Err(format!("ссылок на контейнер {}, по имени КриптоПро {old_unique} узнаётся {found}", links.len()));
    }
    Ok(links.len())
}

#[allow(clippy::too_many_arguments)]
fn rename(w: &World, eff: &mut dyn Effects, dir: &Path, new_folder: &str, new_name: &str, old_name: &str,
          backed: &HashSet<String>, log: &mut dyn FnMut(&str)) -> Result<(), String> {
    if !valid_folder(new_folder) || !valid_name(new_name) { return Err("недопустимое новое имя".into()); }
    let key = encode_name_key(new_name).ok_or("имя не ASCII")?;
    check_child(w, dir)?;
    let c = w.containers.iter().find(|c| c.dir == dir).ok_or("контейнера нет в списке")?;
    let ci = c.cert.as_ref().ok_or("нет сертификата")?;
    let old_fqcn = reader_fqcn(&w.root, old_name);
    if let Some(why) = w.rename_block(c) { return Err(why); }
    let old_unique = if w.linked(|p| w.links_to(p, c)).next().is_some() {
        let u = eff.unique_name(&old_fqcn, prov_type(ci))?;
        check_links(w, c, &ci.thumbprint, &old_fqcn, &u, backed).map_err(|e| format!("{e} — не переименовываю"))?;
        Some(u)
    } else { None };
    let new_dir = w.root.join(new_folder);
    let moved = new_folder != c.folder;
    if moved {
        if new_dir.exists() && !new_folder.eq_ignore_ascii_case(&c.folder) { return Err(format!("{} уже есть", new_dir.display())); }
        fs::rename(dir, &new_dir).map_err(|e| format!("папка не переименована: {e}"))?;
    }
    let nk = new_dir.join("name.key");
    let old_bytes = fs::read(&nk).ok();
    let back = |why: String| match undo(dir, &new_dir, moved, old_bytes.as_deref()) {
        Ok(()) => format!("{why}, переименование отменено"),
        Err(e2) => format!("{why}; откат не удался: {e2}"),
    };
    // «только чтение» остаётся на файлах, скопированных с диска или из архива
    if let Ok(mut p) = fs::metadata(&nk).map(|m| m.permissions()) {
        #[allow(clippy::permissions_set_readonly_false)] // это про Unix
        p.set_readonly(false);
        let _ = fs::set_permissions(&nk, p);
    }
    if let Err(e) = fs::write(&nk, &key) {
        return Err(back(format!("name.key не записан ({e})")));
    }
    let Some(old_unique) = old_unique else { return Ok(()) };
    let new_unique = eff.unique_name(&reader_fqcn(&w.root, new_name), prov_type(ci))
        .map_err(|e| back(format!("новое имя КриптоПро не открыл ({e})")))?;
    relink(w, eff, &ci.thumbprint, &old_fqcn, &old_unique, &new_unique, backed, log).map_err(back)
}

/// Во всех известных хранилищах перевести ссылки сертификата `thumb` со старого контейнера на новый.
/// Если хоть одна не перевелась — уже переведённые возвращаются на старую привязку, Err.
#[allow(clippy::too_many_arguments)]
fn relink(w: &World, eff: &mut dyn Effects, thumb: &[u8; 20], old_fqcn: &str, old_unique: &str, new_unique: &str,
          backed: &HashSet<String>, log: &mut dyn FnMut(&str)) -> Result<(), String> {
    let mut done: Vec<(&str, &StoredCert, &ProvInfo)> = vec![];
    let mut bad = 0;
    for (loc, certs) in &w.stores {
        for s in certs {
            let Some(p) = &s.prov else { continue };
            if *thumb != s.cert.thumbprint || !same_container(&p.container, old_fqcn, old_unique) { continue; }
            let np = ProvInfo { container: new_unique.into(), prov_name: p.prov_name.clone(), prov_type: p.prov_type, key_spec: p.key_spec };
            let r = if backed.contains(loc) { eff.store_add(loc, &s.cert.der, &np) } else { Err("ветки нет в копии".into()) };
            match r {
                Ok(()) => done.push((loc, s, p)),
                Err(e) => { bad += 1; log(&format!("Ссылка {} в {} не обновлена: {e}", hex(thumb), w.loc_name(loc))); }
            }
        }
    }
    if done.is_empty() && bad == 0 { return Err("ни одной ссылки на старый контейнер не нашлось".into()); }
    if bad == 0 { return Ok(()); }
    let mut lost = 0;
    for (loc, s, p) in done {
        if let Err(e) = eff.store_add(loc, &s.cert.der, p) {
            lost += 1;
            log(&format!("Ссылка {} в {} не возвращена на старую: {e}", hex(thumb), w.loc_name(loc)));
        }
    }
    Err(if lost == 0 { format!("{bad} ссылок не обновлено, обновлённые возвращены") } else { format!("{bad} ссылок не обновлено, {lost} не возвращено") })
}

fn install(w: &World, eff: &mut dyn Effects, thumb: &[u8; 20], fqcn: &str,
           backed: &HashSet<String>, log: &mut dyn FnMut(&str)) -> Result<(), String> {
    let c = w.by_name(fqcn)?;
    let ci = c.cert.as_ref().filter(|ci| ci.thumbprint == *thumb).ok_or("у контейнера другой сертификат")?;
    if w.foreign_copy(LOCAL_MACHINE, thumb) {
        log(&format!("{}: сертификат уже стоит с ключом на другом носителе — не трогаю", w.loc_name(LOCAL_MACHINE)));
        return Ok(());
    }
    let prov = prov_for(ci, &eff.unique_name(fqcn, prov_type(ci))?);
    if !backed.contains(LOCAL_MACHINE) { return Err("ветки нет в копии".into()); }
    eff.store_add(LOCAL_MACHINE, &ci.der, &prov)
}

/// Настоящие хранилища и реестр. При создании выгружает остатки `HKU\RCF_*`.
pub struct RealEffects {
    profiles: Vec<crate::profiles::Profile>,
    /// Кусты, которые выгрузить не удалось (для журнала).
    pub leftovers: Vec<String>,
}

impl RealEffects {
    pub fn new() -> Self {
        let leftovers = crate::profiles::sweep_leftovers();
        RealEffects { profiles: crate::profiles::list(), leftovers }
    }

    /// `f(хранилище, путь «Личного» для reg export)`; занятый куст — Err, профиль пропускается.
    fn on<T>(&self, loc: &str, f: impl FnOnce(&crate::store::StoreLoc, &str) -> Result<T, String>) -> Result<T, String> {
        use crate::store::StoreLoc;
        if loc == LOCAL_MACHINE {
            return f(&StoreLoc::LocalMachine, r"HKLM\SOFTWARE\Microsoft\SystemCertificates\My");
        }
        let p = self.profiles.iter().find(|p| p.sid.eq_ignore_ascii_case(loc)).ok_or(format!("профиль {loc} не найден"))?;
        crate::profiles::with_hive(p, |l, path| f(l, &format!(r"{path}\Software\Microsoft\SystemCertificates\My")))?
    }
}

impl Default for RealEffects {
    fn default() -> Self { Self::new() }
}

impl Effects for RealEffects {
    fn unique_name(&mut self, fqcn: &str, prov_type: u32) -> Result<String, String> { crate::store::unique_name(fqcn, prov_type) }
    fn store_add(&mut self, loc: &str, der: &[u8], prov: &ProvInfo) -> Result<(), String> {
        self.on(loc, |l, _| crate::store::add(l, der, prov))
    }
    fn store_remove(&mut self, loc: &str, thumb: &[u8; 20]) -> Result<(), String> {
        self.on(loc, |l, _| crate::store::remove(l, thumb))
    }
    fn reg_remove(&mut self, key_path: &str) -> Result<(), String> {
        crate::cpreg::remove(&RegContainer { key_path: key_path.into(), name: String::new(), cert: None })
    }
    /// reg.exe пишет в новую папку под `ProgramData\RCF\tmp` (не в общий Temp под угадываемым именем).
    fn export_branch(&mut self, loc_or_key: &str) -> Result<Vec<(String, Vec<u8>)>, String> {
        let dir = crate::winsys::fresh_tmp("reg")?;
        let out = dir.join("export.reg");
        let r = self.export_to(loc_or_key, &out).and_then(|mut files| {
            files.push((".reg".into(), crate::backup::reg_for_sid(&fs::read(&out).map_err(|e| e.to_string())?, loc_or_key)));
            Ok(files)
        });
        let _ = fs::remove_dir_all(&dir);
        r
    }
}

impl RealEffects {
    /// Пишет .reg в `out`, возвращает файлы сертификатов пользователя.
    fn export_to(&self, loc_or_key: &str, out: &Path) -> Result<Vec<(String, Vec<u8>)>, String> {
        if loc_or_key.starts_with(r"HKLM\") {
            return crate::backup::export_reg(loc_or_key, out).map(|()| vec![]).map_err(|e| e.to_string());
        }
        self.on(loc_or_key, |l, my| {
            use windows_sys::Win32::System::Registry::KEY_READ;
            let mut files = vec![];
            if let crate::store::StoreLoc::UserHive(h, dir) = l {
                for (name, path, _) in crate::store::cert_files(dir)?.into_iter().filter(|f| !f.2) {
                    files.push((name, fs::read(path).map_err(|e| e.to_string())?));
                }
                // у пользователя ещё нет «Личного» в реестре: выгружать нечего, кладём пустой .reg
                if let Err(2) = crate::winsys::reg_open(*h, r"Software\Microsoft\SystemCertificates\My", KEY_READ) {
                    fs::write(out, "Windows Registry Editor Version 5.00\r\n").map_err(|e| e.to_string())?;
                    return Ok(files);
                }
            }
            crate::backup::export_reg(my, out).map_err(|e| e.to_string())?;
            Ok(files)
        })
    }
}
