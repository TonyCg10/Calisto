//! Handing files over through the document portal without taking them from the applications that already
//! had them.
//!
//! `AddFull` with an existing document drops every other application's permissions on it (measured on
//! xdg-desktop-portal 1.22.2). What they had is read before and given back after.

use std::collections::HashMap;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

/// Application id to its permissions on one document.
pub type Permissions = HashMap<String, Vec<String>>;

/// The calls of `org.freedesktop.portal.Documents` a hand-over makes.
pub trait Documents {
    /// Every document: its id and its path, which may end in NUL.
    ///
    /// # Errors
    /// The portal refused or did not answer.
    fn list(&mut self) -> Result<HashMap<String, Vec<u8>>, String>;

    /// # Errors
    /// The portal refused or did not answer.
    fn permissions(&mut self, id: &str) -> Result<Permissions, String>;

    /// Hands `files` to `app`; one id for each, in order.
    ///
    /// # Errors
    /// The portal refused or did not answer.
    fn add(&mut self, app: &str, files: &[PathBuf]) -> Result<Vec<String>, String>;

    /// # Errors
    /// The portal refused or did not answer.
    fn grant(&mut self, id: &str, app: &str, permissions: &[String]) -> Result<(), String>;
}

/// Hands `files` to `app` and gives back what the others lost. The second value says what could not be
/// kept; the files are handed over all the same.
///
/// # Errors
/// The portal did not take the files.
pub fn hand_over(
    portal: &mut dyn Documents,
    app: &str,
    files: &[PathBuf],
) -> Result<(Vec<String>, Vec<String>), String> {
    let mut trouble = Vec::new();
    let held = holders(portal, files, &mut trouble);
    let ids = portal.add(app, files)?;
    for (id, before) in held.iter().filter(|(id, _)| ids.contains(id)) {
        let now = match portal.permissions(id) {
            Ok(now) => now,
            Err(e) => {
                trouble.push(e);
                continue;
            }
        };
        for (other, permissions) in before {
            if other == app || now.contains_key(other) {
                continue;
            }
            if let Err(e) = portal.grant(id, other, permissions) {
                trouble.push(format!("{other}: {e}"));
            }
        }
    }
    Ok((ids, trouble))
}

/// Who has each document that already exists for one of `files`.
fn holders(
    portal: &mut dyn Documents,
    files: &[PathBuf],
    trouble: &mut Vec<String>,
) -> Vec<(String, Permissions)> {
    let all = match portal.list() {
        Ok(all) => all,
        Err(e) => {
            trouble.push(e);
            return Vec::new();
        }
    };
    all.into_iter()
        .filter(|(_, path)| {
            let path = path.strip_suffix(b"\0").unwrap_or(path);
            files.iter().any(|f| f.as_os_str().as_bytes() == path)
        })
        .filter_map(|(id, _)| match portal.permissions(&id) {
            Ok(before) => Some((id, before)),
            Err(e) => {
                trouble.push(e);
                None
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The portal as measured: one document for each path, and `add` leaves only the new application on it.
    #[derive(Default)]
    struct Fake {
        docs: HashMap<String, (Vec<u8>, Permissions)>,
        mute: bool,
        granted: Vec<String>,
    }

    impl Documents for Fake {
        fn list(&mut self) -> Result<HashMap<String, Vec<u8>>, String> {
            if self.mute {
                return Err("silent".into());
            }
            let with_nul = |p: &Vec<u8>| [p.as_slice(), b"\0"].concat();
            Ok(self
                .docs
                .iter()
                .map(|(id, (path, _))| (id.clone(), with_nul(path)))
                .collect())
        }

        fn permissions(&mut self, id: &str) -> Result<Permissions, String> {
            self.docs
                .get(id)
                .map(|d| d.1.clone())
                .ok_or_else(|| "gone".into())
        }

        fn add(&mut self, app: &str, files: &[PathBuf]) -> Result<Vec<String>, String> {
            Ok(files
                .iter()
                .map(|f| {
                    let id = format!("id{}", f.display());
                    let only = HashMap::from([(app.to_owned(), rw())]);
                    self.docs
                        .insert(id.clone(), (f.as_os_str().as_bytes().to_vec(), only));
                    id
                })
                .collect())
        }

        fn grant(&mut self, id: &str, app: &str, permissions: &[String]) -> Result<(), String> {
            self.granted.push(app.to_owned());
            let doc = self.docs.get_mut(id).ok_or("gone")?;
            doc.1.insert(app.to_owned(), permissions.to_vec());
            Ok(())
        }
    }

    fn rw() -> Vec<String> {
        vec!["read".into(), "write".into()]
    }

    #[test]
    fn a_second_application_does_not_take_the_file_from_the_first() {
        let mut portal = Fake::default();
        let (photo, other) = (PathBuf::from("/p/a.jpg"), PathBuf::from("/p/b.jpg"));
        hand_over(&mut portal, "one", &[photo.clone(), other.clone()]).unwrap();
        let read = vec!["read".to_owned()];
        portal.grant("id/p/a.jpg", "reader", &read).unwrap();
        portal.granted.clear();

        let (ids, trouble) = hand_over(&mut portal, "two", &[photo]).unwrap();
        assert_eq!(ids, ["id/p/a.jpg"]);
        assert!(trouble.is_empty(), "{trouble:?}");
        let on = &portal.docs["id/p/a.jpg"].1;
        assert_eq!(on["one"], rw());
        assert_eq!(on["reader"], read, "no more than it had");
        assert_eq!(on["two"], rw());
        assert_eq!(
            portal.docs["id/p/b.jpg"].1.len(),
            1,
            "another file is left alone"
        );
    }

    #[test]
    fn handing_it_again_to_the_same_application_grants_nothing_else() {
        let mut portal = Fake::default();
        let photo = [PathBuf::from("/p/a.jpg")];
        hand_over(&mut portal, "one", &photo).unwrap();
        hand_over(&mut portal, "one", &photo).unwrap();
        assert!(portal.granted.is_empty());
    }

    #[test]
    fn a_failed_reading_is_told_and_does_not_stop_the_hand_over() {
        let mut portal = Fake {
            mute: true,
            ..Fake::default()
        };
        let (ids, trouble) = hand_over(&mut portal, "one", &[PathBuf::from("/p/a.jpg")]).unwrap();
        assert_eq!(ids.len(), 1);
        assert_eq!(trouble, ["silent"]);
    }
}
