//! Strict lossless spans for an already-valid JSON document.
use serde_json::Value;
use std::{collections::BTreeMap, ops::Range};

struct Node {
    span: Range<usize>,
    fields: BTreeMap<String, Node>,
    array: Vec<Node>,
}
struct Parser<'a> {
    raw: &'a [u8],
    pos: usize,
}
type Result<T> = std::result::Result<T, ()>;

impl Parser<'_> {
    fn ws(&mut self) {
        while self
            .raw
            .get(self.pos)
            .is_some_and(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        {
            self.pos += 1;
        }
    }
    fn eat(&mut self, b: u8) -> bool {
        self.ws();
        if self.raw.get(self.pos) == Some(&b) {
            self.pos += 1;
            true
        } else {
            false
        }
    }
    fn expect(&mut self, b: u8) -> Result<()> {
        self.eat(b).then_some(()).ok_or(())
    }
    fn string(&mut self) -> Result<Range<usize>> {
        self.ws();
        let start = self.pos;
        self.expect(b'"')?;
        loop {
            let b = *self.raw.get(self.pos).ok_or(())?;
            self.pos += 1;
            match b {
                b'"' => return Ok(start..self.pos),
                b'\\' => {
                    self.raw.get(self.pos).ok_or(())?;
                    self.pos += 1;
                }
                _ => {}
            }
        }
    }
    fn node(&mut self, depth: usize) -> Result<Node> {
        if depth >= 128 {
            return Err(());
        }
        self.ws();
        let start = self.pos;
        let mut fields = BTreeMap::new();
        let mut array = Vec::new();
        match self.raw.get(self.pos).copied().ok_or(())? {
            b'{' => {
                self.pos += 1;
                if !self.eat(b'}') {
                    loop {
                        let span = self.string()?;
                        let key: String =
                            serde_json::from_slice(&self.raw[span]).map_err(|_| ())?;
                        self.expect(b':')?;
                        let child = self.node(depth + 1)?;
                        if fields.insert(key, child).is_some() {
                            return Err(());
                        }
                        if self.eat(b'}') {
                            break;
                        }
                        self.expect(b',')?;
                    }
                }
            }
            b'[' => {
                self.pos += 1;
                if !self.eat(b']') {
                    loop {
                        array.push(self.node(depth + 1)?);
                        if self.eat(b']') {
                            break;
                        }
                        self.expect(b',')?;
                    }
                }
            }
            b'"' => {
                self.string()?;
            }
            _ => {
                while self.raw.get(self.pos).is_some_and(|b| {
                    !matches!(b, b',' | b']' | b'}' | b' ' | b'\t' | b'\r' | b'\n')
                }) {
                    self.pos += 1;
                }
                if self.pos == start {
                    return Err(());
                }
            }
        }
        Ok(Node {
            span: start..self.pos,
            fields,
            array,
        })
    }
}
fn parse(raw: &[u8]) -> Result<(Value, Node)> {
    // serde validates all JSON syntax/UTF-8/numeric representability first;
    // spans additionally reject duplicate decoded keys at every depth.
    let value = serde_json::from_slice(raw).map_err(|_| ())?;
    let mut p = Parser { raw, pos: 0 };
    let root = p.node(0)?;
    p.ws();
    if p.pos != raw.len() {
        return Err(());
    }
    Ok((value, root))
}

pub(super) fn validated(raw: &[u8]) -> Result<Value> {
    parse(raw).map(|(value, _)| value)
}

fn encode(v: &Value) -> Result<Vec<u8>> {
    serde_json::to_vec(v).map_err(|_| ())
}

fn splice(
    raw: &[u8],
    start: usize,
    end: usize,
    mut edits: Vec<(Range<usize>, Vec<u8>)>,
) -> Result<Vec<u8>> {
    edits.sort_by_key(|(span, _)| span.start);
    let mut cursor = start;
    let mut out = Vec::new();
    for (span, bytes) in edits {
        if span.start < cursor || span.end > end {
            return Err(());
        }
        out.extend_from_slice(&raw[cursor..span.start]);
        out.extend(bytes);
        cursor = span.end;
    }
    out.extend_from_slice(&raw[cursor..end]);
    Ok(out)
}

fn row(raw: &[u8], node: &Node, old: &Value, new: &Value) -> Result<Vec<u8>> {
    let old = old.as_object().ok_or(())?;
    let new = new.as_object().ok_or(())?;
    if old.keys().any(|key| !new.contains_key(key)) {
        return Err(());
    }
    let mut edits = Vec::new();
    let mut appended = Vec::new();
    for (key, value) in new {
        match old.get(key) {
            Some(previous) if previous == value => {}
            Some(_) => edits.push((node.fields.get(key).ok_or(())?.span.clone(), encode(value)?)),
            None => {
                if !old.is_empty() || !appended.is_empty() {
                    appended.push(b',')
                }
                appended.extend(serde_json::to_vec(key).map_err(|_| ())?);
                appended.push(b':');
                appended.extend(encode(value)?);
            }
        }
    }
    if !appended.is_empty() {
        let end = node.span.end - 1;
        edits.push((end..end, appended));
    }
    splice(raw, node.span.start, node.span.end, edits)
}

/// The pure VPS planner is allowed to change only the vps_list field. Preserve
/// all other root bytes, and exact unchanged fields within retained rows.
pub(super) fn replace_vps_list(raw: &[u8], candidate: &Value) -> Result<Vec<u8>> {
    let (old, root) = parse(raw)?;
    let old_obj = old.as_object().ok_or(())?;
    let new_obj = candidate.as_object().ok_or(())?;
    if old_obj
        .iter()
        .filter(|(k, _)| k.as_str() != "vps_list")
        .any(|(k, v)| new_obj.get(k) != Some(v))
        || new_obj
            .keys()
            .any(|k| k != "vps_list" && !old_obj.contains_key(k))
    {
        return Err(());
    }
    let new_rows = new_obj
        .get("vps_list")
        .and_then(Value::as_array)
        .ok_or(())?;
    let old_rows = old_obj.get("vps_list").and_then(Value::as_array);
    let mut list = vec![b'['];
    for (i, new_row) in new_rows.iter().enumerate() {
        if i > 0 {
            list.push(b',')
        }
        let old_index =
            old_rows.and_then(|rows| rows.iter().position(|v| v.get("id") == new_row.get("id")));
        if let Some(index) = old_index {
            let old_row = &old_rows.ok_or(())?[index];
            let node = root
                .fields
                .get("vps_list")
                .and_then(|n| n.array.get(index))
                .ok_or(())?;
            list.extend(row(raw, node, old_row, new_row)?);
        } else {
            list.extend(encode(new_row)?);
        }
    }
    list.push(b']');
    let edit = if let Some(field) = root.fields.get("vps_list") {
        (field.span.clone(), list)
    } else {
        let end = root.span.end - 1;
        let mut append = if old_obj.is_empty() {
            Vec::new()
        } else {
            vec![b',']
        };
        append.extend_from_slice(br#""vps_list":"#);
        append.extend(list);
        (end..end, append)
    };
    let result = splice(raw, 0, raw.len(), vec![edit])?;
    if validated(&result)? != *candidate {
        return Err(());
    }
    Ok(result)
}

/// Exact reviewed narrow operator decision. A configured Firefox fingerprint is
/// a no-op just as the legacy Python operator; any other non-reviewed baseline
/// is rejected before a protected write. No unrelated raw bytes are encoded.
pub(super) fn fingerprint_patch(raw: &[u8]) -> Result<Option<Vec<u8>>> {
    let (mut value, root) = parse(raw)?;
    let rows = value.get("nodes").and_then(Value::as_array).ok_or(())?;
    if rows
        .iter()
        .any(|row| row.get("id").and_then(Value::as_str).is_none())
    {
        return Err(());
    }
    let mut matched = rows
        .iter()
        .enumerate()
        .filter(|(_, r)| r["id"] == "de-xhttp-h2");
    let (index, row) = matched.next().ok_or(())?;
    if matched.next().is_some() {
        return Err(());
    }
    let q = row.get("query").and_then(Value::as_object).ok_or(())?;
    let fp = q.get("fp").and_then(Value::as_str).ok_or(())?;
    if fp == "firefox" {
        return Ok(None);
    }
    if row["port"].as_f64() != Some(28443.0)
        || q.get("type").and_then(Value::as_str) != Some("xhttp")
        || q.get("security").and_then(Value::as_str) != Some("tls")
        || fp != "chrome"
    {
        return Err(());
    }
    let span = root
        .fields
        .get("nodes")
        .and_then(|n| n.array.get(index))
        .and_then(|n| n.fields.get("query"))
        .and_then(|n| n.fields.get("fp"))
        .ok_or(())?
        .span
        .clone();
    value["nodes"][index]["query"]["fp"] = Value::String("firefox".into());
    let next = splice(raw, 0, raw.len(), vec![(span, br#""firefox""#.to_vec())])?;
    if validated(&next)? != value {
        return Err(());
    }
    Ok(Some(next))
}
#[cfg(test)]
mod fingerprint_tests {
    use super::*;
    #[test]
    fn exact_fingerprint_span_only() {
        let raw=br#"{"keep":{"n":123456789012345678901},"nodes":[{"id":"de-xhttp-h2","port":28443,"query":{"type":"xhttp","security":"tls","fp":"chrome","x":1.2300e+4}},{"id":"other","query":{"fp":"chrome"}}]}"#;
        let next = fingerprint_patch(raw).unwrap().unwrap();
        let expected = String::from_utf8(raw.to_vec()).unwrap().replacen(
            r#""fp":"chrome""#,
            r#""fp":"firefox""#,
            1,
        );
        assert_eq!(next, expected.as_bytes());
        assert_eq!(fingerprint_patch(&next), Ok(None));
        let wrong = String::from_utf8(raw.to_vec())
            .unwrap()
            .replace("28443", "9");
        assert!(fingerprint_patch(wrong.as_bytes()).is_err());
        let duplicate = String::from_utf8(raw.to_vec())
            .unwrap()
            .replace(r#""id":"other""#, r#""id":"de-xhttp-h2""#);
        assert!(fingerprint_patch(duplicate.as_bytes()).is_err());
    }
}

#[path = "raw_json_fleet.rs"]
mod fleet;
pub(super) use fleet::fleet_patch;
