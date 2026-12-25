//! Lists of links (CoRE Link Format, RFC 6690), as in `/.well-known/core`. Needs no heap.
//!
//! ```
//! use coap_verified::link::{links, Filter};
//!
//! let list = r#"</temp>;rt="temperature-c heat";if="sensor",</lock>;ct=60"#;
//! let first = links(list).next().unwrap().unwrap();
//! assert_eq!(first.target, "/temp");
//!
//! // GET /.well-known/core?rt=heat
//! let filter = Filter::parse("rt=heat").unwrap();
//! let found = links(list).filter(|l| l.is_ok_and(|l| filter.matches(&l)));
//! assert_eq!(found.count(), 1);
//! ```

use core::fmt;

/// The text is not a list of links, or it cannot be written as one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkError;

impl fmt::Display for LinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not a valid link")
    }
}

impl core::error::Error for LinkError {}

/// One link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Link<'a> {
    /// The text between `<` and `>`.
    pub target: &'a str,
    /// The rest, with its first `;`. [`links`] has checked it.
    attributes: &'a str,
}

/// The value of an attribute. Compare it with `==`, or read its characters.
#[derive(Debug, Clone, Copy)]
pub struct Value<'a> {
    raw: &'a str,
    quoted: bool,
}

impl<'a> Value<'a> {
    /// The characters, without the quotes and the backslashes before quoted characters.
    pub fn chars(self) -> impl Iterator<Item = char> + 'a {
        let mut rest = self.raw.chars();
        core::iter::from_fn(move || match rest.next() {
            Some('\\') if self.quoted => rest.next(),
            c => c,
        })
    }
}

impl PartialEq<&str> for Value<'_> {
    fn eq(&self, other: &&str) -> bool {
        self.chars().eq(other.chars())
    }
}

impl fmt::Display for Value<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.chars().try_for_each(|c| fmt::Write::write_char(f, c))
    }
}

/// An attribute with its value, if it has one, and the text after it.
type Attribute<'a> = (&'a str, Option<Value<'a>>, &'a str);

/// Reads `;name`, `;name=token` or `;name="text"`.
fn attribute(text: &str) -> Option<Attribute<'_>> {
    let text = text.strip_prefix(';')?;
    let end = text.find(['=', ';', ',']).unwrap_or(text.len());
    let (name, rest) = text.split_at_checked(end)?;
    if !is_name(name) {
        return None;
    }
    let Some(rest) = rest.strip_prefix('=') else {
        return Some((name, None, rest));
    };
    if let Some(text) = rest.strip_prefix('"') {
        let mut escaped = false;
        let end = text.find(|c| {
            let end = c == '"' && !escaped;
            escaped = c == '\\' && !escaped;
            end
        })?;
        let (raw, rest) = text.split_at_checked(end)?;
        let value = Value { raw, quoted: true };
        return Some((name, Some(value), rest.strip_prefix('"')?));
    }
    let end = rest.find([';', ',']).unwrap_or(rest.len());
    let (raw, rest) = rest.split_at_checked(end)?;
    let token = |c: char| c.is_ascii_graphic() && !"\"\\".contains(c);
    if raw.is_empty() || !raw.chars().all(token) {
        return None;
    }
    Some((name, Some(Value { raw, quoted: false }), rest))
}

impl<'a> Link<'a> {
    /// The names and values, in their order. A name can be there more than one time.
    pub fn attributes(&self) -> impl Iterator<Item = (&'a str, Option<Value<'a>>)> {
        let mut rest = self.attributes;
        core::iter::from_fn(move || {
            let (name, value, after) = attribute(rest)?;
            rest = after;
            Some((name, value))
        })
    }

    /// The first value with this name.
    pub fn get(&self, name: &str) -> Option<Value<'a>> {
        self.attributes().find(|(n, _)| *n == name)?.1
    }
}

/// Reads a list of links. After an error, the iterator ends.
///
/// Spaces and line ends are permitted between links only, because lists that people write often
/// have them.
pub fn links(list: &str) -> impl Iterator<Item = Result<Link<'_>, LinkError>> {
    let mut rest = Some(list.trim_ascii()).filter(|l| !l.is_empty());
    core::iter::from_fn(move || {
        let text = rest.take()?;
        let Some((link, after)) = link(text) else {
            return Some(Err(LinkError));
        };
        let after = after.trim_ascii_start();
        if !after.is_empty() {
            let Some(next) = after.strip_prefix(',') else {
                return Some(Err(LinkError));
            };
            rest = Some(next.trim_ascii_start());
        }
        Some(Ok(link))
    })
}

fn link(text: &str) -> Option<(Link<'_>, &str)> {
    let (target, start) = text.strip_prefix('<')?.split_once('>')?;
    if !target.chars().all(is_target) {
        return None;
    }
    let mut rest = start;
    while rest.starts_with(';') {
        rest = attribute(rest)?.2;
    }
    let attributes = start.get(..start.len().checked_sub(rest.len())?)?;
    Some((Link { target, attributes }, rest))
}

/// "href" is the name of the target in a filter, so it cannot be an attribute (section 2).
fn is_name(name: &str) -> bool {
    let valid = |c: char| c.is_ascii_alphanumeric() || "!#$&+-.^_`|~*".contains(c);
    !name.is_empty() && name.chars().all(valid) && name != "href"
}

fn is_target(c: char) -> bool {
    !c.is_whitespace() && !c.is_control() && !"<>\"".contains(c)
}

/// Writes one link. Write a `,` between two links.
///
/// Refuses a target or a name that would change the meaning of the list. Quotes in a value are
/// escaped.
pub fn write_link(
    out: &mut impl fmt::Write,
    target: &str,
    attributes: &[(&str, Option<&str>)],
) -> Result<(), LinkError> {
    if !target.chars().all(is_target) {
        return Err(LinkError);
    }
    let failed = |_| LinkError;
    write!(out, "<{target}>").map_err(failed)?;
    for (name, value) in attributes {
        if !is_name(name) {
            return Err(LinkError);
        }
        write!(out, ";{name}").map_err(failed)?;
        let Some(value) = value else { continue };
        // A number, such as ct=40, has no quotes (section 2).
        if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
            write!(out, "={value}").map_err(failed)?;
            continue;
        }
        out.write_str("=\"").map_err(failed)?;
        for c in value.chars() {
            if c == '"' || c == '\\' {
                out.write_char('\\').map_err(failed)?;
            }
            out.write_char(c).map_err(failed)?;
        }
        out.write_char('"').map_err(failed)?;
    }
    Ok(())
}

/// A filter from the query of `/.well-known/core` (section 4.1): `rt=light*` or `href=/sensors*`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Filter<'a> {
    name: &'a str,
    value: &'a str,
    prefix: bool,
}

impl<'a> Filter<'a> {
    /// Reads one Uri-Query option. `None` means that it is not a filter: answer with the full
    /// list, or do not answer if the request came by multicast.
    pub fn parse(query: &'a str) -> Option<Self> {
        let (name, value) = query.split_once('=')?;
        let (value, prefix) = match value.strip_suffix('*') {
            Some(start) => (start, true),
            None => (value, false),
        };
        (!name.is_empty()).then_some(Self {
            name,
            value,
            prefix,
        })
    }

    fn fits(&self, mut value: impl Iterator<Item = char>) -> bool {
        self.value.chars().all(|c| value.next() == Some(c))
            && (self.prefix || value.next().is_none())
    }

    /// Does the link match? Values of `rt`, `if`, `rel` and `rev` are lists: one part is enough.
    pub fn matches(&self, link: &Link) -> bool {
        if self.name == "href" {
            return self.fits(link.target.chars());
        }
        let list = ["rt", "if", "rel", "rev"].contains(&self.name);
        link.attributes()
            .filter(|(name, _)| *name == self.name)
            .any(|(_, value)| {
                // An attribute without a value exists, so it has the prefix "".
                let Some(value) = value else {
                    return self.fits(core::iter::empty());
                };
                match list {
                    true => self.fits_a_part(value),
                    false => self.fits(value.chars()),
                }
            })
    }

    /// Compares each part of a value that has spaces, in one pass.
    fn fits_a_part(&self, value: Value) -> bool {
        let mut chars = value.chars();
        let mut empty = true;
        loop {
            let mut want = self.value.chars();
            let (mut equal, mut part) = (true, false);
            let end = loop {
                match chars.next() {
                    None => break true,
                    Some(' ') => break false,
                    Some(c) => {
                        (part, empty) = (true, false);
                        equal &= want.next().map_or(self.prefix, |w| w == c);
                    }
                }
            };
            if equal && want.next().is_none() && (part || end && empty) {
                return true;
            }
            if end {
                return false;
            }
        }
    }
}
