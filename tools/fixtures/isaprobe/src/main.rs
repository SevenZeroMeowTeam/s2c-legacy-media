use std::collections::HashMap;

fn main() {
    let mut m: HashMap<String, u64> = HashMap::new();
    for w in ("the quick brown fox jumps over the lazy dog").split_whitespace() {
        *m.entry(w.to_string()).or_insert(0) += 1;
    }
    let mut v: Vec<u64> = m.values().copied().collect();
    v.sort_unstable();
    let x = v.iter().fold(0u64, |a, b| a.wrapping_add(*b ^ (b.trailing_zeros() as u64)));
    let mut s = String::new();
    for b in &v {
        s.push_str(&format!("{};", b));
    }
    let has_avx = std::arch::is_x86_feature_detected!("avx");
    println!("{} {} {} {}", x, s.len(), m.len(), has_avx);
}
