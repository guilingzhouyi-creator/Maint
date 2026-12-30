use std::{hint::black_box, time::Instant};

fn equal(name: &[u16], marker: &str) -> bool {
    name.len() == marker.len()
        && name
            .iter()
            .zip(marker.bytes())
            .all(|(&w, b)| w <= 127 && (w as u8).eq_ignore_ascii_case(&b))
}

type Rule = (String, String);
fn linear(name: &[u16], rules: &[Rule], out: &mut Vec<usize>) {
    out.clear();
    for (id, (marker, ext)) in rules.iter().enumerate() {
        let suffix = !ext.is_empty()
            && name.len() > ext.len() + 1
            && name[name.len() - ext.len() - 1] == 46
            && equal(&name[name.len() - ext.len()..], ext);
        if equal(name, marker) || suffix {
            out.push(id);
        }
    }
}
fn time(mut f: impl FnMut(&[u16], &mut Vec<usize>), names: &[Vec<u16>]) -> (usize, Vec<u128>) {
    let mut hits = Vec::new();
    let mut count = 0;
    let mut samples = Vec::new();
    for n in 0..10 {
        let start = Instant::now();
        count = 0;
        for _ in 0..10 {
            for name in names {
                f(black_box(name), &mut hits);
                count += black_box(hits.as_slice()).len();
            }
        }
        if n > 0 {
            samples.push(start.elapsed().as_micros());
        }
    }
    (count, samples)
}
#[test]
fn matches_linear_utf16_reference() {
    let mut rules: Vec<Rule> = (0..48)
        .map(|i| {
            (
                format!("marker-{i}.conf"),
                if i < 5 {
                    format!("ext{i}")
                } else {
                    String::new()
                },
            )
        })
        .collect();
    rules.push(("Marker-1.conf".into(), String::new()));
    rules.push(("double.ext0".into(), "ext0".into()));
    let names: Vec<Vec<u16>> = (0..10_000)
        .map(|i| match i % 100 {
            0 => "MARKER-1.CONF".into(),
            1 => "文件.Ext0".into(),
            2 => ".ext0".into(),
            3 => "double.ext0".into(),
            4 => "m0123456.conf".into(),
            5 => "不匹配".into(),
            _ => format!("unit-{i}.object"),
        })
        .map(|name: String| name.encode_utf16().collect())
        .collect();
    let (count, baseline) = time(|s, h| linear(s, &rules, h), &names);
    eprintln!("linear_us={baseline:?} hits={count}");
    assert_eq!(count, 6000);
    let mut index = maint_observe::marker_index::MarkerIndex::default();
    for (id, (name, ext)) in rules.iter().enumerate() {
        index.add_name(name, id);
        index.add_extension(ext, id);
    }
    let (mut expected, mut got) = (Vec::new(), Vec::new());
    for name in &names {
        linear(name, &rules, &mut expected);
        index.resolve(name, &mut got);
        assert_eq!(expected, got);
    }
    let (indexed_count, samples) = time(|s, h| index.resolve(s, h), &names);
    assert_eq!(count, indexed_count);
    eprintln!("indexed_us={samples:?} hits={indexed_count}");
}
