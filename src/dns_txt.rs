//! 从 DNS TXT 记录解析 RustDesk 服务器地址。
//!
//! 服务器字段填一个普通域名；若该域名有 TXT 记录且内容是一个合法地址，
//! 则优先使用；否则保持原行为（A 记录 + 默认端口）。
//!
//! 接受的 TXT 内容（按顺序匹配）：
//!   "1.2.3.4:54321"
//!   "[2001:db8::1]:54321"
//!   "v=1;addr=1.2.3.4:54321"
//!   "v=1;id=1.2.3.4:54321"  /  "v=1;relay=1.2.3.4:54321"
//!
//! 其余一律忽略，因此 SPF、站点验证之类的无关 TXT 不可能劫持地址。

use std::{
    collections::HashMap,
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};

/// 缓存有效期。端口每变一次就要重新解析，不宜过长。
pub const CACHE_TTL: Duration = Duration::from_secs(60);
/// 单次查询上限，超过即回退 A 记录，绝不阻塞连接流程。
const QUERY_TIMEOUT: Duration = Duration::from_secs(3);
/// 建连（含 TLS 握手）单独限时，避免把慢握手算进总预算。
const CONNECT_TIMEOUT: Duration = Duration::from_millis(1500);

type Cache = Mutex<HashMap<String, (String, Instant)>>;

fn cache() -> &'static Cache {
    static C: OnceLock<Cache> = OnceLock::new();
    C.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 是否值得为这个值查 TXT：空值、已带端口、裸 IP、IPv6 字面量都不查。
pub fn should_query(addr: &str) -> bool {
    let s = addr.trim();
    if s.is_empty() || s.starts_with('[') {
        return false;
    }
    if s.contains(':') {
        return false;
    }
    s.parse::<std::net::IpAddr>().is_err()
}

/// 把 TXT 里的地址规范化成 `host:port`；不合法返回 None。
fn normalize(v: &str, default_port: i32) -> Option<String> {
    let s = v.trim();
    if s.is_empty() || s.chars().any(|c| c.is_whitespace()) {
        return None;
    }
    if let Some(rest) = s.strip_prefix('[') {
        let (h, p) = rest.split_once("]:")?;
        let port: u16 = p.trim().parse().ok()?;
        if port == 0 || h.trim().is_empty() {
            return None;
        }
        return Some(format!("[{}]:{}", h.trim(), port));
    }
    match s.matches(':').count() {
        0 => Some(format!("{s}:{default_port}")),
        1 => {
            let (h, p) = s.rsplit_once(':')?;
            let port: u16 = p.trim().parse().ok()?;
            if port == 0 || h.trim().is_empty() {
                return None;
            }
            Some(format!("{}:{}", h.trim(), port))
        }
        // 裸 IPv6，没有方括号也没有端口
        _ => Some(format!("[{s}]:{default_port}")),
    }
}

/// TXT 文本 → 地址。只接受严格形态，避免误吃无关记录。
pub fn parse_payload(raw: &str, want: &str, default_port: i32) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if !s.contains('=') {
        return normalize(s, default_port);
    }
    let mut addr = None;
    for kv in s.split([';', ',']).map(str::trim).filter(|x| !x.is_empty()) {
        let Some((k, v)) = kv.split_once('=') else {
            continue;
        };
        let k = k.trim().to_ascii_lowercase();
        // 注意：这里只认 "addr" 与目标字段名，v=1 之类的版本标记被忽略，
        // 但整个 payload 必须能取出一个合法地址，否则判为无效。
        if k == "addr" || k == want {
            addr = normalize(v, default_port);
        }
    }
    addr
}

/// 通过 DoH（DNS over HTTPS）取 TXT。
///
/// 刻意不用 hickory-resolver：它会拉进 idna → icu_normalizer，而该 crate 最新版
/// 要求 edition2024，RustDesk 的 CI 用 Cargo 1.75，会直接解析失败。
/// 这里复用工程里已有的 reqwest + serde_json，不新增任何依赖，Cargo.lock 不变。
///
/// 附带三个好处：走 SOCKS5 代理（reqwest 原生支持）、53 端口被封也能用、
/// 不受本地 DNS 劫持影响。
/// 复用同一个 Client，保持 TLS 连接池，避免每次查询都重新握手。
fn http_client() -> Option<&'static reqwest::blocking::Client> {
    static C: OnceLock<reqwest::blocking::Client> = OnceLock::new();
    if let Some(c) = C.get() {
        return Some(c);
    }
    let c = reqwest::blocking::Client::builder()
        .timeout(QUERY_TIMEOUT)
        .connect_timeout(CONNECT_TIMEOUT)
        .build()
        .ok()?;
    let _ = C.set(c);
    C.get()
}

fn fetch(name: &str, want: &str, default_port: i32) -> Option<String> {
    // 依次尝试，任一成功即返回。前两个是国内可达的公共 DoH。
    const ENDPOINTS: &[&str] = &[
        "https://dns.alidns.com/resolve",
        "https://doh.pub/dns-query",
        "https://cloudflare-dns.com/dns-query",
    ];
    let client = http_client()?;
    for &ep in ENDPOINTS {
        let Ok(resp) = client
            .get(ep)
            .query(&[("name", name), ("type", "TXT")])
            .header("accept", "application/dns-json")
            .send()
        else {
            continue;
        };
        let Ok(v) = resp.json::<serde_json::Value>() else {
            continue;
        };
        let Some(answers) = v.get("Answer").and_then(|a| a.as_array()) else {
            continue;
        };
        for ans in answers {
            // type 16 = TXT
            if ans.get("type").and_then(|t| t.as_i64()) != Some(16) {
                continue;
            }
            let Some(data) = ans.get("data").and_then(|d| d.as_str()) else {
                continue;
            };
            // DoH 返回的字符串带外层引号，直接去掉
            let data = data.trim().trim_matches('"');
            if let Some(addr) = parse_payload(data, want, default_port) {
                return Some(addr);
            }
        }
    }
    None
}

fn store(addr: &str, v: &str) {
    if let Ok(mut c) = cache().lock() {
        c.insert(addr.trim().to_owned(), (v.to_owned(), Instant::now()));
    }
}

/// 只读缓存，绝不做网络 IO。未命中返回 None。
pub fn resolve_cached(addr: &str, _default_port: i32) -> Option<String> {
    let c = cache().lock().ok()?;
    c.get(addr.trim()).map(|(v, _)| v.clone())
}

/// 缓存里的值是否已过期（过期仍可用，只是应当刷新）。
pub fn is_stale(addr: &str) -> bool {
    match cache().lock() {
        Ok(c) => match c.get(addr.trim()) {
            Some((_, at)) => at.elapsed() >= CACHE_TTL,
            None => true,
        },
        Err(_) => true,
    }
}

/// 同步阻塞解析，带超时。可在任意上下文调用（内部起独立线程）。
pub fn resolve_blocking(addr: &str, default_port: i32, want: &str) -> Option<String> {
    if let Some(v) = resolve_cached(addr, default_port) {
        return Some(v);
    }
    if !should_query(addr) {
        return None;
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let name = addr.trim().to_owned();
    let want = want.to_owned();
    std::thread::spawn(move || {
        let _ = tx.send(fetch(&name, &want, default_port));
    });
    let r = rx.recv_timeout(QUERY_TIMEOUT).ok().flatten();
    if let Some(v) = &r {
        store(addr, v);
    }
    r
}

/// 异步刷新一个地址（内部用阻塞线程池，不占 tokio worker）。
/// 查询失败时退回缓存里的旧值，宁可连旧地址也不要断。
pub async fn refresh(addr: &str, default_port: i32, want: &str) -> Option<String> {
    if !should_query(addr) {
        return resolve_cached(addr, default_port);
    }
    if !is_stale(addr) {
        if let Some(v) = resolve_cached(addr, default_port) {
            return Some(v);
        }
    }
    let name = addr.trim().to_owned();
    let want = want.to_owned();
    let fresh = hbb_common::tokio::task::spawn_blocking(move || fetch(&name, &want, default_port))
        .await
        .ok()
        .flatten();
    if let Some(v) = &fresh {
        store(addr, v);
    }
    fresh.or_else(|| resolve_cached(addr, default_port))
}

/// 服务器列表：逐个解析，失败的保留原值（下游会按 A 记录 + 默认端口处理）。
pub async fn rendezvous_servers(raw: Vec<String>, default_port: i32) -> Vec<String> {
    let mut out = Vec::with_capacity(raw.len());
    for s in raw {
        let v = refresh(&s, default_port, "id")
            .await
            .unwrap_or_else(|| s.clone());
        out.push(v);
    }
    out
}

/// 同上，但只读缓存，供同步调用点使用。
pub fn rendezvous_servers_cached(raw: Vec<String>, default_port: i32) -> Vec<String> {
    raw.into_iter()
        .map(|s| effective(&s, default_port))
        .collect()
}

/// 连接循环每轮开始前调用：刷新 hbbs 与 hbbr 两个地址。
pub async fn warm_up(id: &str, relay: &str, id_port: i32, relay_port: i32) {
    if should_query(id) {
        let _ = refresh(id, id_port, "id").await;
    }
    if should_query(relay) {
        let _ = refresh(relay, relay_port, "relay").await;
    }
}

/// 读缓存；未命中就返回原值，让下游继续走 A 记录 + 默认端口。
pub fn effective(addr: &str, default_port: i32) -> String {
    if !should_query(addr) {
        return addr.to_owned();
    }
    resolve_cached(addr, default_port).unwrap_or_else(|| addr.to_owned())
}
