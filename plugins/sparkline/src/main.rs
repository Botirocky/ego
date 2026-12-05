use std::process::exit;

const BARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];

fn fail(msg: &str) -> ! {
    eprintln!("{msg}");
    exit(1)
}

fn main() {
    let raw = std::env::var("EGO_NUMBERS").unwrap_or_default();
    let mut nums = Vec::new();
    for part in raw.split(|c: char| c.is_whitespace() || c == ',' || c == ';').filter(|p| !p.is_empty()) {
        match part.parse::<f64>() {
            Ok(n) if n.is_finite() => nums.push(n),
            _ => fail(&format!("Not a number: {part}")),
        }
    }
    if nums.is_empty() {
        fail("Missing: numbers");
    }
    let min = nums.iter().cloned().fold(f64::INFINITY, f64::min);
    let max = nums.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
    let span = max - min;
    let line: String = nums
        .iter()
        .map(|n| if span == 0.0 { BARS[3] } else { BARS[(((n - min) / span) * 7.0).round() as usize] })
        .collect();
    let mut sorted = nums.clone();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let mid = sorted.len() / 2;
    let median = if sorted.len() % 2 == 0 { (sorted[mid - 1] + sorted[mid]) / 2.0 } else { sorted[mid] };
    let mean = nums.iter().sum::<f64>() / nums.len() as f64;
    println!("{line}\n");
    println!("count   {}", nums.len());
    println!("min     {min}");
    println!("max     {max}");
    println!("mean    {mean:.4}");
    println!("median  {median}");
}
