//! Bounds for free text and inner lists (512 UTF-16 units, 32 entries).

use crate::{MAX_LIST, MAX_TEXT_UNITS};

/// Cuts `text` to at most 512 UTF-16 code units, on a character boundary.
#[must_use]
pub fn bound_text(text: &str) -> String {
    let mut units = 0;
    let mut end = text.len();
    for (index, ch) in text.char_indices() {
        units += ch.len_utf16();
        if units > MAX_TEXT_UNITS {
            end = index;
            break;
        }
    }
    text[..end].to_owned()
}

/// Keeps the first 32 entries; returns them and how many were left out.
#[must_use]
pub fn bound_list<T>(mut list: Vec<T>) -> (Vec<T>, u32) {
    if list.len() <= MAX_LIST {
        return (list, 0);
    }
    let left_out = u32::try_from(list.len() - MAX_LIST).unwrap_or(u32::MAX);
    list.truncate(MAX_LIST);
    (list, left_out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bound_text_cuts_at_a_character_boundary() {
        let text = "é".repeat(600);
        let cut = bound_text(&text);
        assert_eq!(cut.encode_utf16().count(), 512);

        // 511 units then a surrogate pair: the pair would reach 513, so it goes.
        let text = format!("{}😀tail", "a".repeat(511));
        let cut = bound_text(&text);
        assert_eq!(cut, "a".repeat(511));

        // 510 units then a pair ends exactly at 512 and stays whole.
        let text = format!("{}😀tail", "a".repeat(510));
        let cut = bound_text(&text);
        assert_eq!(cut.encode_utf16().count(), 512);
        assert!(cut.ends_with('😀'));
    }

    #[test]
    fn short_text_is_unchanged() {
        assert_eq!(bound_text("hola"), "hola");
    }

    #[test]
    fn bound_list_reports_what_it_left_out() {
        let (kept, more) = bound_list((0..40).collect::<Vec<_>>());
        assert_eq!(kept.len(), 32);
        assert_eq!(more, 8);
        let (kept, more) = bound_list(vec![1, 2]);
        assert_eq!((kept.len(), more), (2, 0));
    }
}
