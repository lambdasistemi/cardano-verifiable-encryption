//! The committed settings of the setup, read from `setup/settings.txt`.

/// One line of the settings is `name value`; a line starting with `#` is a comment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    lines: Vec<(String, String)>,
}

impl Settings {
    pub fn parse(text: &str) -> Result<Settings, String> {
        let mut lines = Vec::new();
        for line in text
            .lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
        {
            let (name, value) = line
                .split_once(' ')
                .ok_or_else(|| format!("a setting without a value: {line}"))?;
            lines.push((name.to_string(), value.to_string()));
        }
        Ok(Settings { lines })
    }

    pub fn get(&self, name: &str) -> Result<&str, String> {
        self.lines
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
            .ok_or_else(|| format!("no setting {name}"))
    }

    /// The supported degree, as the log2 of the evaluation domain size phase 1 covers.
    pub fn degree_log2(&self) -> Result<u32, String> {
        self.get("supported-degree-log2")?
            .parse()
            .map_err(|e| format!("supported-degree-log2: {e}"))
    }
}
