//! What an import did, for people.

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// Carried over as it was.
    Mapped,
    /// Carried over with a different meaning or shape.
    Approximated,
    /// Not carried over.
    Skipped,
}

impl fmt::Display for Level {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Level::Mapped => "mapped",
            Level::Approximated => "approximated",
            Level::Skipped => "skipped",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub level: Level,
    /// The source area (`dns.config`, `zones/example.com.zone`, ...).
    pub area: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    pub entries: Vec<Entry>,
}

impl Report {
    fn push(&mut self, level: Level, area: &str, message: impl Into<String>) {
        self.entries.push(Entry {
            level,
            area: area.to_string(),
            message: message.into(),
        });
    }

    pub fn mapped(&mut self, area: &str, message: impl Into<String>) {
        self.push(Level::Mapped, area, message);
    }

    pub fn approximated(&mut self, area: &str, message: impl Into<String>) {
        self.push(Level::Approximated, area, message);
    }

    pub fn skipped(&mut self, area: &str, message: impl Into<String>) {
        self.push(Level::Skipped, area, message);
    }

    pub fn count(&self, level: Level) -> usize {
        self.entries.iter().filter(|e| e.level == level).count()
    }

    /// Whether an entry at `level` mentions `text` (for tests).
    pub fn has(&self, level: Level, text: &str) -> bool {
        self.entries
            .iter()
            .any(|e| e.level == level && e.message.contains(text))
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "{} mapped, {} approximated, {} skipped",
            self.count(Level::Mapped),
            self.count(Level::Approximated),
            self.count(Level::Skipped)
        )?;
        for level in [Level::Skipped, Level::Approximated, Level::Mapped] {
            let entries: Vec<&Entry> = self.entries.iter().filter(|e| e.level == level).collect();
            if entries.is_empty() {
                continue;
            }
            writeln!(f, "\n{level}:")?;
            for e in entries {
                writeln!(f, "  [{}] {}", e.area, e.message)?;
            }
        }
        Ok(())
    }
}
