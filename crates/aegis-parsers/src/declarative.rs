//! Tier A: declarative output parsing.
//!
//! Most scanners emit one shape — a JSON object per line, a JSON document, a
//! CSV or one record per line of text — and differ only in field names. This
//! module turns a manifest's `parser.map` into domain records without a line
//! of Rust per tool, which is what keeps the catalog scalable.
//!
//! ```text
//! parser:
//!   kind: jsonl
//!   emits: service_http
//!   map:
//!     url: "$.url"
//!     host: "$.host"
//!     port: "$.port"
//!     status: "$.status_code"
//!     title: "$.title"
//! ```
//!
//! The mapping is data, so it is validated with the manifest (see
//! `ParserSpec::validate`) before any output exists and applied here with a
//! closed set of expressions:
//!
//! * `jsonl` / `json` — `$.field`, `$.nested.field`, `$.items[0].name`; a
//!   `json` mapping may also name a `record` path to select a repeated array.
//! * `csv` — a column name from the header line.
//! * `regex_lines` — `pattern` holds a regex with named groups; the other
//!   entries name a group (or a numeric index).
//! * `xml_xpath` — `record` selects the repeated element; values are relative
//!   paths such as `address/@addr` or `hostnames/hostname/text()`.

use std::collections::BTreeMap;

use aegis_core::model::{AssetKind, Finding, Service, Severity};
use aegis_core::registry::{EmitKind, ParserKind, ParserSpec};
use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader, XmlVersion};
use serde_json::Value;

use crate::{cap_field, check_record_count, classify_asset, ParseContext, ParseError, ParseOutput};

/// Parses one output document with a manifest's declarative mapping.
pub fn parse_declarative(
    spec: &ParserSpec,
    text: &str,
    context: &ParseContext,
) -> Result<ParseOutput, ParseError> {
    let emits = spec.emits.ok_or_else(|| ParseError::Mapping {
        line: 0,
        message: format!("parser kind {} has no `emits`", spec.kind.as_str()),
    })?;
    let records = match spec.kind {
        ParserKind::Jsonl => json_records(text, &spec.map, true)?,
        ParserKind::Json => json_records(text, &spec.map, false)?,
        ParserKind::Csv => csv_records(text, &spec.map)?,
        ParserKind::RegexLines => regex_records(text, &spec.map)?,
        ParserKind::XmlXpath => xml_records(text, &spec.map)?,
        ParserKind::External => {
            return Err(ParseError::Mapping {
                line: 0,
                message: "kind: external is parsed by the external process tier".to_string(),
            })
        }
    };
    check_record_count(records.len())?;
    let mut output = ParseOutput::default();
    for record in records {
        emit_record(emits, &record, context, &mut output);
    }
    Ok(output)
}

type Record = BTreeMap<String, String>;

/// Extracts one record per line (`jsonl`) or per JSON document (`json`).
fn json_records(
    text: &str,
    map: &BTreeMap<String, String>,
    per_line: bool,
) -> Result<Vec<Record>, ParseError> {
    if per_line {
        let mut records = Vec::new();
        for (index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let value: Value = serde_json::from_str(line).map_err(|source| ParseError::Json {
                line: index + 1,
                source,
            })?;
            records.extend(json_record(&value, map));
            check_record_count(records.len())?;
        }
        return Ok(records);
    }
    let value: Value =
        serde_json::from_str(text).map_err(|source| ParseError::Json { line: 1, source })?;
    let items = match value {
        Value::Array(items) => items,
        other => vec![other],
    };
    let record_path = map.get("record").map(String::as_str);
    let mut records = Vec::with_capacity(items.len());
    for item in &items {
        // A `record` entry selects the repeated array inside each document,
        // for example `results` in a dirsearch report or `vulnerabilities`
        // inside every host of a nikto report. Without it the document itself
        // is the record, which is what a plain object or array wants.
        let selected: Vec<&Value> = match record_path {
            Some(path) => match json_lookup(item, path) {
                Some(Value::Array(entries)) => entries.iter().collect(),
                Some(other) => vec![other],
                None => Vec::new(),
            },
            None => vec![item],
        };
        for entry in selected {
            records.extend(json_record(entry, map));
            check_record_count(records.len())?;
        }
    }
    Ok(records)
}

/// Maps one JSON value to one or more records.
///
/// An expression ending in `[*]` expands an array into one record per element,
/// while every other expression contributes one scalar to each record. The
/// plain form joins an array with `, ` on purpose: an httpx `tech` list is
/// evidence, not three separate findings, so expansion is opt-in.
fn json_record(value: &Value, map: &BTreeMap<String, String>) -> Vec<Record> {
    let mut rows = vec![Record::new()];
    for (field, expression) in map {
        if field == "record" {
            continue;
        }
        let (path, expand) = match expression.strip_suffix("[*]") {
            Some(base) => (base, true),
            None => (expression.as_str(), false),
        };
        let Some(found) = json_lookup(value, path) else {
            continue;
        };
        if expand {
            if let Value::Array(items) = found {
                let width = items.len().max(1);
                while rows.len() < width {
                    let template = rows[0].clone();
                    rows.push(template);
                }
                for (index, row) in rows.iter_mut().enumerate() {
                    if let Some(item) = items.get(index).or_else(|| items.last()) {
                        if let Some(text) = scalar(item) {
                            row.insert(field.clone(), text);
                        }
                    }
                }
                continue;
            }
            // `[*]` on a scalar is just the scalar.
        }
        if let Some(text) = scalar(found) {
            for row in &mut rows {
                row.insert(field.clone(), text.clone());
            }
        }
    }
    rows
}

/// Resolves `$.a.b[0]` style paths against a JSON value.
fn json_lookup<'a>(value: &'a Value, expression: &str) -> Option<&'a Value> {
    let path = expression
        .strip_prefix("$.")
        .or_else(|| expression.strip_prefix('$'))
        .unwrap_or(expression)
        .trim();
    if path.is_empty() {
        return Some(value);
    }
    let mut current = value;
    for segment in path.split('.') {
        let (name, index) = split_index(segment)?;
        if !name.is_empty() {
            current = current.get(name)?;
        }
        if let Some(index) = index {
            current = current.get(index)?;
        }
    }
    Some(current)
}

/// Splits `items[0]` into `("items", Some(0))`.
fn split_index(segment: &str) -> Option<(&str, Option<usize>)> {
    let Some(open) = segment.find('[') else {
        return Some((segment, None));
    };
    let close = segment.find(']')?;
    if close < open {
        return None;
    }
    let index = segment[open + 1..close].trim().parse::<usize>().ok()?;
    Some((&segment[..open], Some(index)))
}

fn scalar(value: &Value) -> Option<String> {
    let text = match value {
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        Value::Bool(flag) => flag.to_string(),
        Value::Null => return None,
        Value::Array(items) => {
            let joined: Vec<String> = items.iter().filter_map(scalar).collect();
            if joined.is_empty() {
                return None;
            }
            joined.join(", ")
        }
        Value::Object(_) => return None,
    };
    Some(cap_field(text))
}

/// Reads a delimited document whose first line names the columns.
fn csv_records(text: &str, map: &BTreeMap<String, String>) -> Result<Vec<Record>, ParseError> {
    let mut lines = text.lines().filter(|line| !line.trim().is_empty());
    let Some(header) = lines.next() else {
        return Ok(Vec::new());
    };
    let columns = split_csv_line(header);
    let mut records = Vec::new();
    for (index, line) in lines.enumerate() {
        let values = split_csv_line(line);
        if values.len() != columns.len() {
            return Err(ParseError::Mapping {
                line: index + 2,
                message: format!("expected {} columns, found {}", columns.len(), values.len()),
            });
        }
        let mut record = Record::new();
        for (field, expression) in map {
            let Some(position) = columns.iter().position(|column| column == expression) else {
                return Err(ParseError::Mapping {
                    line: 1,
                    message: format!("unknown column {expression:?} in the header"),
                });
            };
            record.insert(field.clone(), cap_field(values[position].clone()));
        }
        records.push(record);
        check_record_count(records.len())?;
    }
    Ok(records)
}

/// Splits a CSV line, honouring double quotes and doubled quotes.
fn split_csv_line(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(character) = chars.next() {
        match character {
            '"' if quoted && chars.peek() == Some(&'"') => {
                current.push('"');
                chars.next();
            }
            '"' => quoted = !quoted,
            ',' if !quoted => fields.push(std::mem::take(&mut current)),
            other => current.push(other),
        }
    }
    fields.push(current);
    fields
        .into_iter()
        .map(|field| field.trim().to_string())
        .collect()
}

/// Extracts one record per matching line with a named-group regex.
fn regex_records(text: &str, map: &BTreeMap<String, String>) -> Result<Vec<Record>, ParseError> {
    let Some(pattern) = map.get("pattern") else {
        return Err(ParseError::Mapping {
            line: 0,
            message: "regex_lines needs a `pattern` entry".to_string(),
        });
    };
    let regex = regex::Regex::new(pattern)
        .map_err(|source| ParseError::Pattern(format!("{pattern:?}: {source}")))?;
    let mut records = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let Some(captures) = regex.captures(line) else {
            continue;
        };
        let mut record = Record::new();
        for (field, group) in map {
            if field == "pattern" {
                continue;
            }
            let value = match group.parse::<usize>() {
                Ok(position) => captures.get(position),
                Err(_) => captures.name(group),
            };
            if let Some(value) = value {
                record.insert(field.clone(), cap_field(value.as_str().to_string()));
            }
        }
        if !record.is_empty() {
            records.push(record);
            check_record_count(records.len())?;
        }
        if index > 10_000 {
            // A pathological pattern must not turn one capture file into an
            // unbounded parse; the runner already caps the input size.
            break;
        }
    }
    Ok(records)
}

/// A minimal XML tree: enough for `record` plus relative paths.
struct Node {
    name: String,
    attrs: BTreeMap<String, String>,
    text: String,
    children: Vec<Node>,
}

fn parse_xml(text: &str) -> Result<Node, ParseError> {
    let mut reader = Reader::from_str(text);
    reader.config_mut().trim_text(true);
    let mut stack = vec![Node {
        name: "#root".to_string(),
        attrs: BTreeMap::new(),
        text: String::new(),
        children: Vec::new(),
    }];
    loop {
        match reader.read_event() {
            Ok(Event::Start(element)) => stack.push(Node::from_element(&element)),
            Ok(Event::Empty(element)) => {
                let node = Node::from_element(&element);
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(node);
                }
            }
            Ok(Event::Text(element)) => {
                if let Some(parent) = stack.last_mut() {
                    parent.text.push_str(element.as_ref());
                }
            }
            Ok(Event::End(_)) => {
                if stack.len() > 1 {
                    if let Some(node) = stack.pop() {
                        if let Some(parent) = stack.last_mut() {
                            parent.children.push(node);
                        }
                    }
                }
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(source) => return Err(ParseError::Xml(source)),
        }
    }
    Ok(stack.remove(0))
}

impl Node {
    fn from_element(element: &BytesStart<'_>) -> Self {
        let mut node = Node {
            name: element.name().as_ref().to_string(),
            attrs: BTreeMap::new(),
            text: String::new(),
            children: Vec::new(),
        };
        for attribute in element.attributes().flatten() {
            let key = attribute.key.as_ref().to_string();
            let value = attribute
                .normalized_value(XmlVersion::Implicit1_0)
                .map(|value| value.into_owned())
                .unwrap_or_else(|_| attribute.value.as_ref().to_string());
            node.attrs.insert(key, value);
        }
        node
    }
}

/// Selects every descendant matching an absolute path like `/nmaprun/host`.
fn select<'a>(root: &'a Node, path: &str) -> Vec<&'a Node> {
    let segments: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
    let mut current = vec![root];
    for segment in segments {
        let mut next = Vec::new();
        for node in current {
            for child in &node.children {
                if child.name == segment {
                    next.push(child);
                }
            }
        }
        current = next;
    }
    current
}

/// Resolves one relative expression against a record element.
fn xml_value(node: &Node, expression: &str) -> Option<String> {
    let expression = expression.trim();
    if expression == "." || expression == "text()" {
        return non_empty(node.text.clone());
    }
    if let Some(attribute) = expression.strip_prefix('@') {
        return node.attrs.get(attribute).cloned().and_then(non_empty);
    }
    if let Some(attribute) = expression.strip_prefix("@.") {
        return node.attrs.get(attribute).cloned().and_then(non_empty);
    }
    if let Some((path, attribute)) = expression.rsplit_once("/@") {
        return select(node, path)
            .first()
            .and_then(|found| found.attrs.get(attribute).cloned())
            .and_then(non_empty);
    }
    if let Some(path) = expression.strip_suffix("/text()") {
        return select(node, path)
            .first()
            .map(|found| found.text.clone())
            .and_then(non_empty);
    }
    select(node, expression)
        .first()
        .map(|found| found.text.clone())
        .and_then(non_empty)
}

fn non_empty(value: String) -> Option<String> {
    let trimmed = value.trim();
    (!trimmed.is_empty()).then(|| cap_field(trimmed.to_string()))
}

/// Reads XML records named by the `record` mapping entry.
fn xml_records(text: &str, map: &BTreeMap<String, String>) -> Result<Vec<Record>, ParseError> {
    let Some(record_path) = map.get("record") else {
        return Err(ParseError::Mapping {
            line: 0,
            message: "xml_xpath needs a `record` entry".to_string(),
        });
    };
    let document = parse_xml(text)?;
    let mut records = Vec::new();
    for node in select(&document, record_path) {
        let mut record = Record::new();
        for (field, expression) in map {
            if field == "record" {
                continue;
            }
            if let Some(value) = xml_value(node, expression) {
                record.insert(field.clone(), value);
            }
        }
        if !record.is_empty() {
            records.push(record);
            check_record_count(records.len())?;
        }
    }
    Ok(records)
}

/// Turns one mapped record into the domain objects named by `emits`.
fn emit_record(emits: EmitKind, record: &Record, context: &ParseContext, output: &mut ParseOutput) {
    match emits {
        EmitKind::ServiceHttp => emit_http(record, context, output),
        EmitKind::Service => emit_service(record, context, output),
        EmitKind::Asset => emit_asset(record, context, output),
        EmitKind::Host => emit_host(record, context, output),
        EmitKind::Finding => emit_finding(record, context, output),
    }
}

fn field(record: &Record, name: &str) -> Option<String> {
    record.get(name).and_then(|value| non_empty(value.clone()))
}

/// Resolves a path a tool printed against the target it was run for.
///
/// Some tools (`gobuster` is one) print only the path they appended to the URL
/// they were given. Recording `/admin` as an asset would lose the host, so the
/// path is joined to the target the parser was given. A value that is already
/// absolute, or that is not a path, is left alone.
fn absolute_reported(value: &str, target: &str) -> Option<String> {
    let value = value.trim();
    let target = target.split(['?', '#']).next().unwrap_or_default().trim();
    if value.is_empty()
        || target.is_empty()
        || target.chars().any(char::is_whitespace)
        || !value.starts_with('/')
    {
        return None;
    }
    if value.contains("://") {
        return None;
    }
    let base = target.trim_end_matches('/');
    let base = if base.contains("://") {
        base.to_string()
    } else {
        format!("http://{base}")
    };
    Some(format!("{base}{value}"))
}

fn emit_http(record: &Record, context: &ParseContext, output: &mut ParseOutput) {
    let url =
        field(record, "url").map(|url| absolute_reported(&url, &context.target).unwrap_or(url));
    let host = field(record, "host").or_else(|| url.as_deref().and_then(host_of_url));
    let Some(host) = host else {
        return;
    };
    let port = field(record, "port")
        .and_then(|port| port.parse::<u16>().ok())
        .or_else(|| url.as_deref().and_then(port_of_url))
        .unwrap_or(443);
    let scheme = field(record, "scheme")
        .or_else(|| url.as_deref().and_then(scheme_of_url))
        .unwrap_or_else(|| {
            if port == 443 {
                "https".to_string()
            } else {
                "http".to_string()
            }
        });

    if let Some(url) = &url {
        output.push_asset(AssetKind::Url, url, &context.tool_id);
    }
    if let Some(kind) = classify_asset(&host) {
        output.push_asset(kind, &host, &context.tool_id);
    }

    let mut service = Service::new(host.clone(), port, "tcp");
    service.name = Some(if scheme == "https" { "https" } else { "http" }.to_string());
    service.product = field(record, "server");
    output.services.push(service);

    let status = field(record, "status").unwrap_or_else(|| "unknown".to_string());
    let mut details = vec![format!("{scheme} {host}:{port} -> {status}")];
    if let Some(title) = field(record, "title") {
        details.push(format!("title {title:?}"));
    }
    if let Some(tech) = field(record, "tech") {
        details.push(format!("tech {tech}"));
    }
    let label = url.unwrap_or_else(|| format!("{host}:{port}"));
    let finding = Finding::new(
        format!("HTTP endpoint {label}"),
        Severity::Info,
        context.tool_id.clone(),
        context.target.clone(),
    )
    .with_description(format!("Reachable HTTP endpoint ({status})."))
    .with_evidence(details.join("; "));
    output.findings.push(finding);
}

fn emit_service(record: &Record, context: &ParseContext, output: &mut ParseOutput) {
    let asset = field(record, "asset").or_else(|| field(record, "host"));
    let Some(asset) = asset else {
        return;
    };
    let Some(port) = field(record, "port").and_then(|port| port.parse::<u16>().ok()) else {
        if let Some(kind) = classify_asset(&asset) {
            output.push_asset(kind, &asset, &context.tool_id);
        }
        return;
    };
    let protocol = field(record, "protocol").unwrap_or_else(|| "tcp".to_string());
    let mut service = Service::new(asset.clone(), port, protocol);
    service.name = field(record, "name");
    service.product = field(record, "product");
    service.version = field(record, "version");
    output.services.push(service);
    if let Some(kind) = classify_asset(&asset) {
        output.push_asset(kind, &asset, &context.tool_id);
    }
}

fn emit_asset(record: &Record, context: &ParseContext, output: &mut ParseOutput) {
    let value = field(record, "value")
        .map(|value| absolute_reported(&value, &context.target).unwrap_or(value));
    let Some(value) = value else {
        return;
    };
    let kind = field(record, "kind")
        .and_then(|kind| asset_kind(&kind))
        .or_else(|| classify_asset(&value));
    if let Some(kind) = kind {
        output.push_asset(kind, &value, &context.tool_id);
    }
}

fn emit_host(record: &Record, context: &ParseContext, output: &mut ParseOutput) {
    if let Some(address) = field(record, "ip") {
        let kind = classify_asset(&address).unwrap_or(AssetKind::Ip);
        output.push_asset(kind, &address, &context.tool_id);
    }
    if let Some(hostname) = field(record, "hostname") {
        output.push_asset(AssetKind::Domain, &hostname, &context.tool_id);
    }
}

fn emit_finding(record: &Record, context: &ParseContext, output: &mut ParseOutput) {
    let title = field(record, "title")
        .unwrap_or_else(|| format!("Observation reported by {}", context.tool_id));
    let severity = field(record, "severity")
        .and_then(|severity| Severity::parse(&severity))
        .unwrap_or(Severity::Info);
    let mut finding = Finding::new(
        title,
        severity,
        context.tool_id.clone(),
        context.target.clone(),
    );
    if let Some(description) = field(record, "description") {
        finding = finding.with_description(description);
    }
    if let Some(evidence) = field(record, "evidence") {
        finding = finding.with_evidence(evidence);
    }
    if let Some(references) = field(record, "references") {
        let references: Vec<String> = references
            .split(['|', ','])
            .map(str::trim)
            .filter(|reference| !reference.is_empty())
            .map(str::to_string)
            .collect();
        finding = finding.with_references(references);
    }
    output.findings.push(finding);
}

fn asset_kind(value: &str) -> Option<AssetKind> {
    match value.trim() {
        "host" => Some(AssetKind::Host),
        "ip" => Some(AssetKind::Ip),
        "domain" => Some(AssetKind::Domain),
        "url" => Some(AssetKind::Url),
        _ => None,
    }
}

fn scheme_of_url(url: &str) -> Option<String> {
    url.split_once("://")
        .map(|(scheme, _)| scheme.to_ascii_lowercase())
}

fn authority_of_url(url: &str) -> Option<&str> {
    let (_, rest) = url.split_once("://")?;
    Some(rest.split(['/', '?', '#']).next().unwrap_or_default())
}

fn host_of_url(url: &str) -> Option<String> {
    let authority = authority_of_url(url)?;
    let host = authority
        .rsplit_once('@')
        .map(|(_, host)| host)
        .unwrap_or(authority);
    let host = match host.rsplit_once(':') {
        Some((left, right)) if right.chars().all(|c| c.is_ascii_digit()) => left,
        _ => host,
    };
    (!host.is_empty()).then(|| host.to_string())
}

fn port_of_url(url: &str) -> Option<u16> {
    let authority = authority_of_url(url)?;
    let (_, port) = authority.rsplit_once(':')?;
    let port = port.split(['/', '?', '#']).next().unwrap_or(port);
    port.parse::<u16>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(kind: ParserKind, emits: EmitKind, map: &[(&str, &str)]) -> ParserSpec {
        ParserSpec {
            kind,
            emits: Some(emits),
            map: map
                .iter()
                .map(|(field, expression)| (field.to_string(), expression.to_string()))
                .collect(),
            command: None,
            args: Vec::new(),
            timeout_secs: None,
        }
    }

    fn context() -> ParseContext {
        ParseContext::new("httpx", "https://example.com")
    }

    #[test]
    fn jsonl_mapping_emits_a_http_endpoint() {
        let text = r#"{"url":"https://example.com","host":"example.com","port":443,"status_code":200,"title":"Home","server":"nginx"}
{"url":"http://example.com:8080/admin","status_code":403}
"#;
        let parser = spec(
            ParserKind::Jsonl,
            EmitKind::ServiceHttp,
            &[
                ("url", "$.url"),
                ("host", "$.host"),
                ("port", "$.port"),
                ("status", "$.status_code"),
                ("title", "$.title"),
                ("server", "$.server"),
            ],
        );
        let output = parse_declarative(&parser, text, &context()).expect("parse");
        assert_eq!(output.services.len(), 2);
        assert_eq!(output.findings.len(), 2);
        assert_eq!(output.services[0].port, 443);
        assert_eq!(output.services[0].name.as_deref(), Some("https"));
        assert_eq!(output.services[0].product.as_deref(), Some("nginx"));
        assert_eq!(output.services[1].port, 8080);
        assert_eq!(output.services[1].name.as_deref(), Some("http"));
        assert!(output
            .assets
            .iter()
            .any(|asset| asset.kind == AssetKind::Url && asset.value == "https://example.com"));
    }

    #[test]
    fn json_arrays_and_nested_paths_are_supported() {
        let object = r#"{"info":{"name":"Log4Shell","severity":"critical"},"host":"example.com"}"#;
        let parser = spec(
            ParserKind::Json,
            EmitKind::Finding,
            &[
                ("title", "$.info.name"),
                ("severity", "$.info.severity"),
                ("evidence", "$.host"),
            ],
        );
        let output = parse_declarative(&parser, object, &context()).expect("parse");
        assert_eq!(output.findings.len(), 1);
        assert_eq!(output.findings[0].severity, Severity::Critical);
        assert_eq!(output.findings[0].title, "Log4Shell");

        let array = r#"[{"url":"https://a.example"},{"url":"https://b.example"}]"#;
        let parser = spec(ParserKind::Json, EmitKind::Asset, &[("value", "$.url")]);
        let output = parse_declarative(&parser, array, &context()).expect("parse");
        assert_eq!(output.assets.len(), 2);

        let indexed = r#"{"items":[{"name":"first"},{"name":"second"}]}"#;
        let parser = spec(
            ParserKind::Json,
            EmitKind::Finding,
            &[("title", "$.items[1].name")],
        );
        let output = parse_declarative(&parser, indexed, &context()).expect("parse");
        assert_eq!(output.findings[0].title, "second");
    }

    #[test]
    fn csv_mapping_uses_the_header() {
        let text = "ip,port,service\n192.0.2.10,22,ssh\n192.0.2.10,443,\"https, alt\"\n";
        let parser = spec(
            ParserKind::Csv,
            EmitKind::Service,
            &[("asset", "ip"), ("port", "port"), ("name", "service")],
        );
        let output = parse_declarative(&parser, text, &context()).expect("parse");
        assert_eq!(output.services.len(), 2);
        assert_eq!(output.services[0].name.as_deref(), Some("ssh"));
        assert_eq!(output.services[1].name.as_deref(), Some("https, alt"));
    }

    #[test]
    fn regex_lines_mapping_uses_named_groups() {
        let text = "10.0.0.5 open 22 ssh\nnot a match\n10.0.0.5 open 443 https\n";
        let parser = spec(
            ParserKind::RegexLines,
            EmitKind::Service,
            &[
                (
                    "pattern",
                    r"^(?P<asset>\S+) open (?P<port>\d+) (?P<name>\S+)$",
                ),
                ("asset", "asset"),
                ("port", "port"),
                ("name", "name"),
            ],
        );
        let output = parse_declarative(&parser, text, &context()).expect("parse");
        assert_eq!(output.services.len(), 2);
        assert_eq!(output.services[1].port, 443);
    }

    #[test]
    fn a_reported_path_is_joined_to_the_target() {
        let text =
            "/admin                (Status: 301) [Size: 0]\n/login (Status: 200) [Size: 512]\n";
        let parser = spec(
            ParserKind::RegexLines,
            EmitKind::Asset,
            &[
                (
                    "pattern",
                    r"^\s*(?P<value>/\S+)\s+\(Status:\s*(?P<status>\d{3})\)",
                ),
                ("value", "value"),
            ],
        );
        let output = parse_declarative(
            &parser,
            text,
            &ParseContext::new("gobuster", "http://10.10.11.24"),
        )
        .expect("parse");
        let values: Vec<&str> = output
            .assets
            .iter()
            .map(|asset| asset.value.as_str())
            .collect();
        assert_eq!(
            values,
            ["http://10.10.11.24/admin", "http://10.10.11.24/login"]
        );
        assert!(output
            .assets
            .iter()
            .all(|asset| asset.kind == AssetKind::Url));
    }

    #[test]
    fn a_reported_path_keeps_a_target_path_and_scheme() {
        let parser = spec(
            ParserKind::RegexLines,
            EmitKind::Asset,
            &[
                ("pattern", r"^(?P<value>/\S+)\s+\(Status:"),
                ("value", "value"),
            ],
        );
        let text = "/admin (Status: 200)\n";
        let output = parse_declarative(
            &parser,
            text,
            &ParseContext::new("gobuster", "https://shop.lab.example/base/"),
        )
        .expect("parse");
        assert_eq!(
            output.assets[0].value,
            "https://shop.lab.example/base/admin"
        );

        let bare = parse_declarative(
            &parser,
            text,
            &ParseContext::new("gobuster", "shop.lab.example"),
        )
        .expect("parse");
        assert_eq!(bare.assets[0].value, "http://shop.lab.example/admin");
    }

    #[test]
    fn an_absolute_reported_url_is_left_alone() {
        let parser = spec(ParserKind::Jsonl, EmitKind::Asset, &[("value", "$.url")]);
        let text = r#"{"url":"https://example.com/admin"}"#;
        let output = parse_declarative(&parser, text, &context()).expect("parse");
        assert_eq!(output.assets[0].value, "https://example.com/admin");
    }

    #[test]
    fn a_page_label_is_not_used_as_a_base_url() {
        let parser = spec(
            ParserKind::RegexLines,
            EmitKind::Asset,
            &[
                ("pattern", r"^(?P<value>/\S+)\s+\(Status:"),
                ("value", "value"),
            ],
        );
        let output = parse_declarative(
            &parser,
            "/admin (Status: 200)\n",
            &ParseContext::new("gobuster", "page of 2 targets"),
        )
        .expect("parse");
        assert!(output.is_empty());
    }

    #[test]
    fn xml_xpath_mapping_reads_attributes_and_text() {
        let text = r#"<nmaprun><host><address addr="192.0.2.10"/><hostnames><hostname>web.example.com</hostname></hostnames></host></nmaprun>"#;
        let parser = spec(
            ParserKind::XmlXpath,
            EmitKind::Host,
            &[
                ("record", "/nmaprun/host"),
                ("ip", "address/@addr"),
                ("hostname", "hostnames/hostname/text()"),
            ],
        );
        let output = parse_declarative(&parser, text, &context()).expect("parse");
        assert_eq!(output.assets.len(), 2);
        assert!(output
            .assets
            .iter()
            .any(|asset| asset.kind == AssetKind::Ip && asset.value == "192.0.2.10"));
        assert!(output
            .assets
            .iter()
            .any(|asset| asset.kind == AssetKind::Domain && asset.value == "web.example.com"));
    }

    #[test]
    fn array_expansion_emits_one_record_per_element() {
        let text = r#"{"host":"www.example.com","a":["192.0.2.1","192.0.2.2"]}"#;
        let parser = spec(
            ParserKind::Jsonl,
            EmitKind::Host,
            &[("hostname", "$.host"), ("ip", "$.a[*]")],
        );
        let output = parse_declarative(&parser, text, &context()).expect("parse");
        assert_eq!(output.assets.len(), 3, "{:?}", output.assets);
        assert!(output
            .assets
            .iter()
            .any(|asset| asset.kind == AssetKind::Ip && asset.value == "192.0.2.2"));
        assert_eq!(
            output
                .assets
                .iter()
                .filter(|asset| asset.kind == AssetKind::Domain)
                .count(),
            1,
            "the repeated hostname is deduplicated"
        );
    }

    #[test]
    fn a_json_record_path_selects_a_repeated_array() {
        let text = r#"{"info":{"args":"-u https://example.com"},"results":[{"url":"https://example.com/admin","status":301},{"url":"https://example.com/login","status":200}]}"#;
        let parser = spec(
            ParserKind::Json,
            EmitKind::Asset,
            &[("record", "$.results"), ("value", "$.url")],
        );
        let output = parse_declarative(&parser, text, &context()).expect("parse");
        assert_eq!(output.assets.len(), 2);
        assert!(output
            .assets
            .iter()
            .any(|asset| asset.value == "https://example.com/login"));
    }

    #[test]
    fn a_json_record_path_walks_a_top_level_array() {
        let text = r#"[{"host":"example.com","vulnerabilities":[{"msg":"header missing","url":"https://example.com/"}]},{"host":"api.example.com","vulnerabilities":[{"msg":"outdated server","url":"https://api.example.com/"}]}]"#;
        let parser = spec(
            ParserKind::Json,
            EmitKind::Finding,
            &[
                ("record", "$.vulnerabilities"),
                ("title", "$.msg"),
                ("evidence", "$.url"),
            ],
        );
        let output = parse_declarative(&parser, text, &context()).expect("parse");
        assert_eq!(output.findings.len(), 2);
        assert_eq!(output.findings[0].title, "header missing");
        assert_eq!(
            output.findings[1].evidence.as_deref(),
            Some("https://api.example.com/")
        );
    }

    #[test]
    fn a_missing_json_record_path_yields_no_records() {
        let parser = spec(
            ParserKind::Json,
            EmitKind::Asset,
            &[("record", "$.results"), ("value", "$.url")],
        );
        let output = parse_declarative(&parser, r#"{"info":{}}"#, &context()).expect("parse");
        assert!(output.is_empty());
    }

    #[test]
    fn a_plain_array_field_stays_one_joined_value() {
        let text = r#"{"url":"https://example.com","tech":["nginx","hsts"]}"#;
        let parser = spec(
            ParserKind::Jsonl,
            EmitKind::ServiceHttp,
            &[("url", "$.url"), ("tech", "$.tech")],
        );
        let output = parse_declarative(&parser, text, &context()).expect("parse");
        assert_eq!(
            output.findings.len(),
            1,
            "one endpoint, not one per technology"
        );
        assert!(output.findings[0]
            .evidence
            .as_deref()
            .unwrap_or_default()
            .contains("nginx, hsts"));
    }

    #[test]
    fn empty_output_is_empty_not_an_error() {
        let parser = spec(ParserKind::Jsonl, EmitKind::Asset, &[("value", "$.url")]);
        let output = parse_declarative(&parser, "\n\n", &context()).expect("parse");
        assert!(output.is_empty());
    }

    #[test]
    fn a_bad_json_line_reports_its_number() {
        let parser = spec(ParserKind::Jsonl, EmitKind::Asset, &[("value", "$.url")]);
        let error = parse_declarative(&parser, "{\"url\":\"https://x\"}\nnot json\n", &context())
            .expect_err("must fail");
        match error {
            ParseError::Json { line, .. } => assert_eq!(line, 2),
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn a_runaway_record_count_is_refused() {
        let parser = spec(ParserKind::Jsonl, EmitKind::Asset, &[("value", "$.url")]);
        let text = "{\"url\":\"https://x\"}\n".repeat(crate::MAX_PARSER_RECORDS + 1);
        let error = parse_declarative(&parser, &text, &context()).expect_err("must fail");
        assert!(matches!(error, ParseError::Limit(_)), "{error:?}");
    }

    #[test]
    fn an_oversized_field_is_truncated_to_the_cap() {
        let parser = spec(ParserKind::Jsonl, EmitKind::Asset, &[("value", "$.url")]);
        let long = "a".repeat(crate::MAX_PARSER_FIELD_CHARS + 64);
        let text = format!("{{\"url\":\"https://example.com/{long}\"}}");
        let output = parse_declarative(&parser, &text, &context()).expect("parse");
        assert_eq!(
            output.assets[0].value.chars().count(),
            crate::MAX_PARSER_FIELD_CHARS
        );
    }
}
