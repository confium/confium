//! Human-readable summary rendering.

use crate::model::{AlgorithmProperties, Component};

/// Looks up an extension property value by name.
fn property<'a>(component: &'a Component, name: &str) -> Option<&'a str> {
    component
        .properties
        .iter()
        .find(|property| property.name == name)
        .map(|property| property.value.as_str())
}

/// Renders BOM components as an aligned summary table.
///
/// Columns: manifest, dependency, resolved version, algorithm, PQ flag,
/// classical security level, NIST quantum security level, and OID. `-`
/// marks values that crate-granularity detection cannot know. The table
/// is a view of the emitted BOM, so it shows exactly what the JSON
/// output contains.
#[must_use]
pub fn render_table(components: &[Component]) -> String {
    let rows: Vec<[String; 8]> = components
        .iter()
        .map(|component| {
            let algorithm = component.crypto_properties.as_ref();
            let classical = algorithm
                .and_then(|crypto| crypto.algorithm_properties.as_ref())
                .and_then(|properties| properties.classical_security_level)
                .map_or_else(|| "-".to_owned(), |level| level.to_string());
            let quantum = algorithm
                .and_then(|crypto| crypto.algorithm_properties.as_ref())
                .and_then(|properties| properties.nist_quantum_security_level)
                .map_or_else(|| "-".to_owned(), |level| level.to_string());
            [
                property(component, "confium:cbom:manifest")
                    .unwrap_or("-")
                    .to_owned(),
                property(component, "confium:cbom:dependency")
                    .unwrap_or("-")
                    .to_owned(),
                component.version.clone().unwrap_or_else(|| "-".to_owned()),
                component.name.clone(),
                property(component, "confium:cbom:post-quantum")
                    .map_or_else(|| "-".to_owned(), str::to_owned),
                classical,
                quantum,
                algorithm
                    .and_then(|crypto| crypto.oid.clone())
                    .unwrap_or_else(|| "-".to_owned()),
            ]
        })
        .collect();

    const HEADERS: [&str; 8] = [
        "MANIFEST",
        "DEPENDENCY",
        "VERSION",
        "ALGORITHM",
        "PQ",
        "CLASSICAL",
        "QUANTUM",
        "OID",
    ];
    let mut widths: [usize; 8] = HEADERS.map(str::len);
    for row in &rows {
        for (index, cell) in row.iter().enumerate() {
            widths[index] = widths[index].max(cell.len());
        }
    }

    let mut out = String::new();
    let push_row = |out: &mut String, cells: [&str; 8]| {
        for (index, cell) in cells.iter().enumerate() {
            out.push_str(cell);
            out.push_str(&" ".repeat(widths[index].saturating_sub(cell.len()) + 2));
        }
        while out.ends_with(' ') {
            out.pop();
        }
        out.push('\n');
    };
    push_row(&mut out, HEADERS);
    let separator: String = widths
        .iter()
        .map(|width| "-".repeat(*width) + "  ")
        .collect();
    out.push_str(separator.trim_end());
    out.push('\n');
    for row in &rows {
        let cells: [String; 8] = row.clone();
        let refs: [&str; 8] = std::array::from_fn(|i| cells[i].as_str());
        push_row(&mut out, refs);
    }
    out
}

/// Whether an algorithm component is post-quantum per its properties.
#[must_use]
pub fn is_post_quantum(component: &Component) -> bool {
    property(component, "confium:cbom:post-quantum") == Some("true")
}

/// Convenience accessor for an algorithm component's properties block.
#[must_use]
pub fn algorithm_properties(component: &Component) -> Option<&AlgorithmProperties> {
    component
        .crypto_properties
        .as_ref()
        .and_then(|crypto| crypto.algorithm_properties.as_ref())
}

#[cfg(test)]
mod tests {
    use super::{algorithm_properties, is_post_quantum, render_table};
    use crate::scanner::{DetectedAlgorithm, component_from};
    use crate::table::lookup;

    fn sample_entry() -> DetectedAlgorithm {
        DetectedAlgorithm {
            manifest: "crates/demo/Cargo.toml".to_owned(),
            crate_name: "p256".to_owned(),
            requirement: Some("0.14".to_owned()),
            version: Some("0.14.7".to_owned()),
            algorithm: &lookup("p256").unwrap()[0],
        }
    }

    #[test]
    fn table_has_header_row_and_aligned_columns() {
        let table = render_table(&[component_from(&sample_entry())]);
        let lines: Vec<&str> = table.lines().collect();
        assert_eq!(lines.len(), 3, "header, separator, one row");
        assert!(lines[0].starts_with("MANIFEST"));
        assert!(lines[0].contains("ALGORITHM"));
        assert!(lines[1].starts_with("---"));
        assert!(lines[2].contains("P-256"));
        assert!(lines[2].contains("crates/demo/Cargo.toml"));
        assert!(lines[2].contains("0.14.7"));
        // Every data line is at least as long as the header line: the
        // columns are width-aligned to the widest cell.
        assert!(lines[2].len() >= lines[0].len());
    }

    #[test]
    fn empty_components_render_header_only() {
        let table = render_table(&[]);
        let lines: Vec<&str> = table.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("DEPENDENCY"));
    }

    #[test]
    fn pq_and_level_accessors_read_component_properties() {
        let component = component_from(&sample_entry());
        assert!(!is_post_quantum(&component));
        assert_eq!(
            algorithm_properties(&component)
                .unwrap()
                .classical_security_level,
            Some(128)
        );
        assert!(
            algorithm_properties(&component)
                .unwrap()
                .nist_quantum_security_level
                .is_none()
        );
    }

    #[test]
    fn library_components_render_without_algorithm_columns() {
        let entry = DetectedAlgorithm {
            manifest: "a/Cargo.toml".to_owned(),
            crate_name: "botan".to_owned(),
            requirement: None,
            version: Some("3.6.0".to_owned()),
            algorithm: &lookup("botan").unwrap()[0],
        };
        let table = render_table(&[component_from(&entry)]);
        assert!(table.contains("Botan"));
        assert!(table.lines().nth(2).unwrap().contains("-"));
    }
}
