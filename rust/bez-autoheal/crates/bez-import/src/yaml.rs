//! YAML into the same value type as JSON, so the formats share one reader.
use serde_json::{Map, Value};
use yaml_rust2::{Yaml, YamlLoader};

pub fn read(text: &str) -> Option<Value> {
    // Aliases can make a small file expand without limit.
    (text.matches('*').count() <= 10_000)
        .then(|| YamlLoader::load_from_str(text).ok())
        .flatten()?
        .first()
        .map(value)
}

fn value(node: &Yaml) -> Value {
    match node {
        // Passwords and short ids may look like numbers, keep their spelling.
        Yaml::Real(text) | Yaml::String(text) => Value::String(text.clone()),
        Yaml::Integer(number) => Value::from(*number),
        Yaml::Boolean(flag) => Value::Bool(*flag),
        Yaml::Array(items) => Value::Array(items.iter().map(value).collect()),
        Yaml::Hash(items) => Value::Object(
            items
                .iter()
                .filter_map(|(name, item)| match name {
                    Yaml::String(name) => Some((name.clone(), value(item))),
                    Yaml::Integer(name) => Some((name.to_string(), value(item))),
                    _ => None,
                })
                .collect::<Map<_, _>>(),
        ),
        _ => Value::Null,
    }
}
