use serde_json::Value;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SchemaError {
    #[error("missing required field {0}")]
    MissingField(String),
    #[error("field {0} must be a string")]
    WrongType(String),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Validate an event object against the minimal AgentDFIR event schema.
pub fn validate_event(value: &Value) -> Result<(), SchemaError> {
    let object = value
        .as_object()
        .ok_or_else(|| SchemaError::MissingField("object".into()))?;
    for field in ["id", "event_type"] {
        match object.get(field) {
            None => return Err(SchemaError::MissingField(field.to_string())),
            Some(v) if !v.is_string() => return Err(SchemaError::WrongType(field.to_string())),
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validates_event() {
        assert!(
            validate_event(&serde_json::json!({"id": "e1", "event_type": "tool_call"})).is_ok()
        );
        assert!(validate_event(&serde_json::json!({"id": "e1"})).is_err());
    }
}
