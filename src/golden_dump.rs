//! Golden-baseline dump for engine parity. Run explicitly:
//! GOLDEN_IN=samples.jsonl GOLDEN_OUT=out.jsonl cargo test --release golden_dump -- --ignored
//! Optional GOLDEN_EXT=<dir> adds that directory's external YAML patterns.

use crate::classify::{Engine, Sensitivity, result::PARSE_BUDGET_ID};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, BufWriter, Write};

#[test]
#[ignore = "needs GOLDEN_IN / GOLDEN_OUT"]
fn golden_dump() {
    let input = std::env::var("GOLDEN_IN").expect("GOLDEN_IN");
    let output = std::env::var("GOLDEN_OUT").expect("GOLDEN_OUT");
    let levels = [
        ("low", Sensitivity::Low),
        ("medium", Sensitivity::Medium),
        ("high", Sensitivity::High),
    ];
    let extra = std::env::var("GOLDEN_EXT").ok().map(|dir| {
        crate::classify::external::load_external_patterns(std::path::Path::new(&dir))
            .unwrap()
            .expect("GOLDEN_EXT has no pattern files")
    });
    let engines: Vec<_> = levels
        .iter()
        .map(|(n, s)| (*n, Engine::with_patterns(*s, extra.clone())))
        .collect();
    let mut out = BufWriter::new(std::fs::File::create(output).unwrap());
    let mut budget_trips = Vec::new();

    for line in BufReader::new(std::fs::File::open(input).unwrap()).lines() {
        let sample: Value = serde_json::from_str(&line.unwrap()).unwrap();
        let id = sample["id"].as_str().unwrap();
        let texts: Vec<&str> = sample["texts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t.as_str().unwrap())
            .collect();
        for (sens, engine) in &engines {
            let results: Vec<Value> = texts
                .iter()
                .map(|t| {
                    let r = engine.classify(t);
                    if r.matches.iter().any(|m| m.pattern_id == PARSE_BUDGET_ID) {
                        budget_trips.push(format!("{id}@{sens}"));
                    }
                    let matches: Vec<Value> = r
                        .matches
                        .iter()
                        .map(|m| {
                            json!([
                                m.pattern_id,
                                m.category,
                                m.severity.to_string(),
                                m.text,
                                m.offset,
                                m.from_decoded
                            ])
                        })
                        .collect();
                    json!({"verdict": r.verdict.to_string(), "score": r.score,
                           "stage": r.stage, "matches": matches})
                })
                .collect();
            let row = json!({"id": id, "sens": sens, "results": results});
            writeln!(out, "{row}").unwrap();
        }
    }
    out.flush().unwrap();
    assert!(
        budget_trips.is_empty(),
        "parse budget tripped (wall-clock dependent): {budget_trips:?}"
    );
}
