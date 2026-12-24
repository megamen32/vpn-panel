//! Pure validation for the VPN measurement event's reported dimensions.
//!
//! This wire vocabulary is separate from autoheal's NetworkKind: the server
//! distinguishes internal and external wired observations and has no 5G label.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WireMethod {
    InternalWired,
    ExternalWired,
    Wifi,
    Cellular4g,
    Unknown,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NetworkClass {
    Lan,
    ExternalWired,
    ExternalWireless,
    ExternalMobile,
    ExternalUnknown,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExecutionLocality {
    Local,
    NonLocal,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Evidence<'a> {
    Absent,
    Text(&'a str),
    Other,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Input<'a> {
    pub wire_method: &'a str,
    pub network_class: &'a str,
    pub execution_host_address: Evidence<'a>,
    pub execution_locality: Evidence<'a>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Dimensions {
    pub wire_method: WireMethod,
    pub network_class: NetworkClass,
    pub execution_locality: Option<ExecutionLocality>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DimensionError {
    UnknownNetworkClass,
    UnknownWireMethod,
    InvalidExecutionAddress,
    InvalidExecutionLocality,
    WireClassMismatch { expected: NetworkClass },
    IncompleteExecutionEvidence,
    ExecutionLocalityMismatch { expected: ExecutionLocality },
}

impl WireMethod {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "wire-internal" => Some(Self::InternalWired),
            "wire-external" => Some(Self::ExternalWired),
            "wifi" => Some(Self::Wifi),
            "4g" => Some(Self::Cellular4g),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }

    pub const fn network_class(self) -> NetworkClass {
        match self {
            Self::InternalWired => NetworkClass::Lan,
            Self::ExternalWired => NetworkClass::ExternalWired,
            Self::Wifi => NetworkClass::ExternalWireless,
            Self::Cellular4g => NetworkClass::ExternalMobile,
            Self::Unknown => NetworkClass::ExternalUnknown,
        }
    }
}

impl NetworkClass {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "lan" => Some(Self::Lan),
            "external-wired" => Some(Self::ExternalWired),
            "external-wireless" => Some(Self::ExternalWireless),
            "external-mobile" => Some(Self::ExternalMobile),
            "external-unknown" => Some(Self::ExternalUnknown),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lan => "lan",
            Self::ExternalWired => "external-wired",
            Self::ExternalWireless => "external-wireless",
            Self::ExternalMobile => "external-mobile",
            Self::ExternalUnknown => "external-unknown",
        }
    }
}

impl ExecutionLocality {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::NonLocal => "non-local",
        }
    }
}

pub fn validate(
    input: Input<'_>,
    configured_local_host: &str,
) -> Result<Dimensions, DimensionError> {
    // Match the source parser: validate field shapes before the ordered checks
    // of wire/class coherence and optional paired execution evidence.
    let network_class =
        NetworkClass::parse(input.network_class).ok_or(DimensionError::UnknownNetworkClass)?;
    let wire_method =
        WireMethod::parse(input.wire_method).ok_or(DimensionError::UnknownWireMethod)?;
    if input.execution_host_address == Evidence::Other {
        return Err(DimensionError::InvalidExecutionAddress);
    }
    let locality = match input.execution_locality {
        Evidence::Absent => None,
        Evidence::Text("local") => Some(ExecutionLocality::Local),
        Evidence::Text("non-local") => Some(ExecutionLocality::NonLocal),
        _ => return Err(DimensionError::InvalidExecutionLocality),
    };
    let expected_class = wire_method.network_class();
    if network_class != expected_class {
        return Err(DimensionError::WireClassMismatch {
            expected: expected_class,
        });
    }
    match (input.execution_host_address, locality) {
        (Evidence::Absent, None) => {}
        (Evidence::Text(address), Some(locality)) => {
            let expected = if address == configured_local_host {
                ExecutionLocality::Local
            } else {
                ExecutionLocality::NonLocal
            };
            if locality != expected {
                return Err(DimensionError::ExecutionLocalityMismatch { expected });
            }
        }
        _ => return Err(DimensionError::IncompleteExecutionEvidence),
    }
    Ok(Dimensions {
        wire_method,
        network_class,
        execution_locality: locality,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn evidence(value: &str) -> Evidence<'_> {
        match value {
            "-" => Evidence::Absent,
            "!null" | "!bool" => Evidence::Other,
            _ => Evidence::Text(value),
        }
    }

    fn result_code(result: Result<Dimensions, DimensionError>) -> String {
        match result {
            Ok(valid) => format!(
                "ok:{}/{}",
                valid.network_class.as_str(),
                valid
                    .execution_locality
                    .map_or("-", ExecutionLocality::as_str)
            ),
            Err(DimensionError::UnknownNetworkClass) => "bad-network-class".into(),
            Err(DimensionError::UnknownWireMethod) => "bad-wire-method".into(),
            Err(DimensionError::InvalidExecutionAddress) => "bad-address-type".into(),
            Err(DimensionError::InvalidExecutionLocality) => "bad-locality-value".into(),
            Err(DimensionError::WireClassMismatch { expected }) => {
                format!("wire-class:{}", expected.as_str())
            }
            Err(DimensionError::IncompleteExecutionEvidence) => "incomplete-pair".into(),
            Err(DimensionError::ExecutionLocalityMismatch { expected }) => {
                format!("locality:{}", expected.as_str())
            }
        }
    }

    #[test]
    fn exact_typescript_measurement_dimensions_shared_corpus() {
        let cases = include_str!("../../../fixtures/server-measurement-dimensions.tsv");
        for line in cases.lines().skip(1) {
            let columns: Vec<_> = line.split('\t').collect();
            let input = Input {
                wire_method: columns[1],
                network_class: columns[2],
                execution_host_address: evidence(columns[3]),
                execution_locality: evidence(columns[4]),
            };
            assert_eq!(
                result_code(validate(input, "fake-local")),
                columns[5],
                "{}",
                columns[0]
            );
        }
    }
}
