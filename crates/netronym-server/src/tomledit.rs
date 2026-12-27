//! Writing settings changed through the API back into `netronym.toml` (decision of 2026-12-24),
//! keeping what a person wrote: comments, order, formatting and inline tables survive for
//! every value that did not change.
//!
//! The new value of a section is serialized and merged into the document: unchanged values are
//! left alone, changed ones get the new value with their old comments, removed ones go, new
//! ones are appended.

use toml_edit::{ArrayOfTables, DocumentMut, InlineTable, Item, Table, Value};

/// Replaces `doc[key]` with `new`, keeping what did not change.
pub fn merge_section(doc: &mut DocumentMut, key: &str, new: Table) {
    let root = doc.as_table_mut();
    match root.get_mut(key) {
        Some(old) if !old.is_none() => merge_item(old, Item::Table(new)),
        _ => {
            if !new.is_empty() {
                root.insert(key, Item::Table(new));
            }
        }
    }
}

/// Replaces the whole document with `new`, keeping what did not change, except the top-level
/// keys in `skip`, which stay as they are.
pub fn merge_document(doc: &mut DocumentMut, mut new: Table, skip: &[&str]) {
    let root = doc.as_table_mut();
    for key in skip {
        new.remove(key);
        if let Some(item) = root.get(key) {
            new.insert(key, item.clone());
        }
    }
    merge_table(root, new);
}

/// Writes the arrays under `keys` as `[[section.key]]` tables, as people write lists of
/// clients or groups. A dotted key (`dhcp.scope`) names an array inside a section, which then
/// becomes a `[section]` table.
pub fn as_array_of_tables(table: &mut Table, keys: &[&str]) {
    for key in keys {
        if let Some((section, rest)) = key.split_once('.') {
            if let Some(Item::Value(Value::InlineTable(t))) = table.get(section) {
                let t = t.clone().into_table();
                table.insert(section, Item::Table(t));
            }
            if let Some(Item::Table(t)) = table.get_mut(section) {
                as_array_of_tables(t, &[rest]);
            }
            continue;
        }
        if let Some(Item::Value(Value::Array(a))) = table.get(key)
            && let Some(aot) = inline_to_aot(a)
        {
            table.insert(key, Item::ArrayOfTables(aot));
        }
    }
}

fn inline_to_aot(a: &toml_edit::Array) -> Option<ArrayOfTables> {
    let mut aot = ArrayOfTables::new();
    for v in a.iter() {
        aot.push(v.as_inline_table()?.clone().into_table());
    }
    Some(aot)
}

/// Serializes `value` as a table.
pub fn to_table<T: serde::Serialize>(value: &T) -> Result<Table, String> {
    let doc = toml_edit::ser::to_document(value).map_err(|e| e.to_string())?;
    Ok(doc.as_table().clone())
}

/// Compares content, not formatting or comments.
fn same_value(a: &Value, b: &Value) -> bool {
    let parse = |v: &Value| {
        let mut v = v.clone();
        v.decor_mut().clear();
        toml::from_str::<toml::Table>(&format!("v = {v}")).ok()
    };
    match (parse(a), parse(b)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

fn merge_item(old: &mut Item, new: Item) {
    match (old, new) {
        (Item::Table(o), Item::Table(n)) => merge_table(o, n),
        // The serializer writes nested tables inline; a `[table]` in the file stays one.
        (Item::Table(o), Item::Value(Value::InlineTable(n))) => merge_table(o, n.into_table()),
        (Item::ArrayOfTables(o), Item::ArrayOfTables(n)) => merge_array(o, n),
        (Item::ArrayOfTables(o), Item::Value(Value::Array(n))) => match inline_to_aot(&n) {
            Some(n) => merge_array(o, n),
            None => *o = ArrayOfTables::new(),
        },
        (Item::Value(Value::InlineTable(o)), Item::Table(n)) => {
            let n = n.into_inline_table();
            merge_inline(o, n);
        }
        (Item::Value(Value::InlineTable(o)), Item::Value(Value::InlineTable(n))) => {
            merge_inline(o, n)
        }
        (Item::Value(o), Item::Value(n)) => {
            if !same_value(o, &n) {
                let decor = o.decor().clone();
                *o = n;
                *o.decor_mut() = decor;
            }
        }
        // An array of tables written as an inline array, or a type change: replaced.
        (Item::Value(Value::Array(o)), Item::ArrayOfTables(n)) => {
            let arr: toml_edit::Array = n
                .into_iter()
                .map(|t| Value::InlineTable(t.into_inline_table()))
                .collect();
            let v = Value::Array(arr);
            if !same_value(&Value::Array(o.clone()), &v) {
                let decor = o.decor().clone();
                *o = match v {
                    Value::Array(a) => a,
                    _ => unreachable_array(),
                };
                *o.decor_mut() = decor;
            }
        }
        (o, n) => *o = n,
    }
}

fn unreachable_array() -> toml_edit::Array {
    toml_edit::Array::new()
}

fn merge_table(old: &mut Table, new: Table) {
    let gone: Vec<String> = old
        .iter()
        .filter(|(k, _)| !new.contains_key(k))
        .map(|(k, _)| k.to_string())
        .collect();
    for k in gone {
        old.remove(&k);
    }
    for (k, v) in new {
        match old.get_mut(&k) {
            Some(o) => merge_item(o, v),
            None => {
                // New nested tables are written inline when the parent holds plain values,
                // as a person would write `blocking_mode = { mode = "refused" }`.
                let v = match v {
                    Item::Table(t) if !t.iter().any(|(_, i)| i.is_array_of_tables()) => {
                        Item::Value(Value::InlineTable(t.into_inline_table()))
                    }
                    other => other,
                };
                old.insert(&k, v);
            }
        }
    }
}

fn merge_inline(old: &mut InlineTable, new: InlineTable) {
    let gone: Vec<String> = old
        .iter()
        .filter(|(k, _)| !new.contains_key(k))
        .map(|(k, _)| k.to_string())
        .collect();
    for k in gone {
        old.remove(&k);
    }
    for (k, v) in new {
        match old.get_mut(&k) {
            Some(o) => {
                let mut item = Item::Value(o.clone());
                merge_item(&mut item, Item::Value(v));
                if let Item::Value(v) = item {
                    *o = v;
                }
            }
            None => {
                old.insert(&k, v);
            }
        }
    }
}

fn merge_array(old: &mut ArrayOfTables, new: ArrayOfTables) {
    let new: Vec<Table> = new.into_iter().collect();
    while old.len() > new.len() {
        old.remove(old.len() - 1);
    }
    for (i, n) in new.into_iter().enumerate() {
        match old.get_mut(i) {
            Some(o) => merge_table(o, n),
            None => old.push(n),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn merged(text: &str, key: &str, new: &str) -> String {
        let mut doc: DocumentMut = text.parse().unwrap_or_default();
        let new: DocumentMut = new.parse().unwrap_or_default();
        let table = new
            .as_table()
            .get(key)
            .and_then(Item::as_table)
            .cloned()
            .unwrap_or_default();
        merge_section(&mut doc, key, table);
        doc.to_string()
    }

    #[test]
    fn keeps_comments_and_unchanged_values() {
        let text = r#"# My server
listen = ["0.0.0.0:53"]   # all interfaces

[filtering]
# hours
update_interval_hours = 12  # twice a day
rules = [
  "||ads.example^",   # ads
  "||track.example^",
]
blocking_mode = { mode = "refused" }

[[filtering.filter_list]]
id = 1   # the big one
url = "https://example.com/list.txt"

[[filtering.filter_list]]
id = 2
url = "https://example.com/two.txt"

[cache]
save = true
"#;
        // Same content: nothing changes at all.
        let same = r#"[filtering]
update_interval_hours = 12
rules = ["||ads.example^", "||track.example^"]
blocking_mode = { mode = "refused" }
[[filtering.filter_list]]
id = 1
url = "https://example.com/list.txt"
[[filtering.filter_list]]
id = 2
url = "https://example.com/two.txt"
"#;
        assert_eq!(merged(text, "filtering", same), text);

        // One value changed, one list removed, a key added: the rest keeps its comments.
        let changed = r#"[filtering]
update_interval_hours = 6
rules = ["||ads.example^", "||track.example^"]
blocking_mode = { mode = "nxdomain" }
blocked_response_ttl = 60
[[filtering.filter_list]]
id = 1
url = "https://example.com/list.txt"
"#;
        let out = merged(text, "filtering", changed);
        assert!(out.contains("# My server\nlisten = [\"0.0.0.0:53\"]   # all interfaces"));
        assert!(
            out.contains("# hours\nupdate_interval_hours = 6  # twice a day"),
            "{out}"
        );
        assert!(out.contains("\"||ads.example^\",   # ads"), "{out}");
        assert!(
            out.contains("blocking_mode = { mode = \"nxdomain\" }"),
            "{out}"
        );
        assert!(out.contains("blocked_response_ttl = 60"), "{out}");
        assert!(out.contains("id = 1   # the big one"), "{out}");
        assert!(!out.contains("two.txt"), "{out}");
        assert!(out.contains("[cache]\nsave = true"), "{out}");
        let reparsed: toml::Table = toml::from_str(&out).unwrap_or_default();
        assert_eq!(
            reparsed["filtering"]["update_interval_hours"].as_integer(),
            Some(6)
        );
    }

    #[test]
    fn tables_stay_tables_when_the_new_value_is_inline() {
        let text = "listen = [\"127.0.0.1:53\"]\n\n# how to resolve\n[recursion]\nmode = \"allow\"   # anyone\n\n[[zone]]\nname = \"a.test\"\nfile = \"a.zone\"\n";
        let mut doc: DocumentMut = text.parse().unwrap_or_default();
        let new = to_table(&toml::from_str::<toml::Table>(
            "listen = [\"127.0.0.1:53\"]\nrecursion = { mode = \"allow\" }\nzone = [{ name = \"a.test\", file = \"a.zone\" }]\nextra = 1\n",
        ).unwrap_or_default())
        .unwrap_or_default();
        let mut new = new;
        as_array_of_tables(&mut new, &["zone"]);
        merge_document(&mut doc, new, &[]);
        let out = doc.to_string();
        assert!(
            out.contains("# how to resolve\n[recursion]\nmode = \"allow\"   # anyone"),
            "{out}"
        );
        assert!(out.contains("[[zone]]\nname = \"a.test\""), "{out}");
        assert!(out.contains("extra = 1"), "{out}");
        let reparsed: toml::Table = toml::from_str(&out).unwrap_or_default();
        assert_eq!(reparsed["extra"].as_integer(), Some(1));
    }

    #[test]
    fn adds_a_missing_section_and_nested_tables() {
        let out = merged(
            "listen = [\"127.0.0.1:53\"]\n",
            "filtering",
            "[filtering]\nrules = [\"||x^\"]\n[filtering.safe_search]\nenabled = true\n[[filtering.group]]\nname = \"kids\"\n",
        );
        let reparsed: toml::Table = toml::from_str(&out).unwrap_or_default();
        assert_eq!(reparsed["filtering"]["rules"][0].as_str(), Some("||x^"));
        assert_eq!(
            reparsed["filtering"]["safe_search"]["enabled"].as_bool(),
            Some(true)
        );
        assert_eq!(
            reparsed["filtering"]["group"][0]["name"].as_str(),
            Some("kids")
        );
        // Into an existing section, a new nested table is written inline.
        let out = merged(
            "[filtering]\nrules = []\n",
            "filtering",
            "[filtering]\nrules = []\n[filtering.safe_search]\nenabled = true\n",
        );
        assert!(out.contains("safe_search = { enabled = true }"), "{out}");
    }
}
