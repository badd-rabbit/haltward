//! Tuning aid: judges each line of standard input and prints the ones that are not clear.
use haltward_engine::{Verdict, analyze_command};
use std::io::BufRead;

fn main() {
    let (mut total, mut unsure, mut dangerous) = (0, 0, 0);
    for line in std::io::stdin().lock().split(b'\n').map_while(Result::ok) {
        let line = String::from_utf8_lossy(&line);
        let report = analyze_command(&line);
        total += 1;
        match report.verdict() {
            Verdict::Clear => continue,
            Verdict::Unsure => unsure += 1,
            Verdict::Dangerous => dangerous += 1,
        }
        let rules: Vec<_> = report.findings.iter().map(|f| f.rule.as_ref()).collect();
        let shown: String = line.chars().take(160).collect();
        println!("{:?} {rules:?} {shown}", report.verdict());
    }
    println!("lines {total}, unsure {unsure}, dangerous {dangerous}");
}
