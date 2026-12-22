//! Saved projects on the owner's own server (SQLite). Only used when a data folder is set;
//! otherwise each visitor's browser keeps its own records and the server stores nothing.
//!
//! There are no accounts. A browser makes a random 256-bit owner key and sends it with each call;
//! only its hash is stored, so the database file can't be used to impersonate anyone.
use rusqlite::{params, Connection};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::sync::Mutex;

pub const MAX_BODY: usize = 256 * 1024;
const MAX_PER_OWNER: i64 = 50;
const MAX_TOTAL: i64 = 20_000;

pub struct Store(Mutex<Connection>);

pub fn owner_hash(key: &str) -> Option<String> {
    (key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit())).then(|| Sha256::digest(key.to_lowercase().as_bytes()).iter().map(|b| format!("{b:02x}")).collect())
}

impl Store {
    pub fn open(dir: &str) -> Result<Store, String> {
        std::fs::create_dir_all(dir).map_err(|e| format!("{dir}: {e}"))?;
        let path = std::path::Path::new(dir).join("helperbot.db");
        let c = Connection::open(&path).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
        }
        c.execute_batch("CREATE TABLE IF NOT EXISTS records (owner TEXT NOT NULL, repo TEXT NOT NULL, updated INTEGER NOT NULL DEFAULT (unixepoch()), body TEXT NOT NULL, PRIMARY KEY (owner, repo))").map_err(|e| e.to_string())?;
        Ok(Store(Mutex::new(c)))
    }

    pub fn all(&self, owner: &str) -> Result<Vec<Value>, String> {
        let c = self.0.lock().unwrap();
        let mut q = c.prepare("SELECT body FROM records WHERE owner = ?1 ORDER BY updated DESC, rowid DESC").map_err(|e| e.to_string())?;
        let rows = q.query_map([owner], |r| r.get::<_, String>(0)).map_err(|e| e.to_string())?;
        Ok(rows.flatten().filter_map(|b| serde_json::from_str(&b).ok()).collect())
    }

    pub fn put(&self, owner: &str, repo: &str, body: &str) -> Result<(), String> {
        let c = self.0.lock().unwrap();
        let count = |sql: &str, p: &[&dyn rusqlite::ToSql]| c.query_row(sql, p, |r| r.get::<_, i64>(0)).unwrap_or(0);
        if count("SELECT count(*) FROM records WHERE owner = ?1 AND repo = ?2", &[&owner, &repo]) == 0
            && (count("SELECT count(*) FROM records WHERE owner = ?1", &[&owner]) >= MAX_PER_OWNER || count("SELECT count(*) FROM records", &[]) >= MAX_TOTAL) {
            return Err("Storage is full. Remove a saved project first.".into());
        }
        c.execute("INSERT INTO records (owner, repo, body) VALUES (?1, ?2, ?3) ON CONFLICT (owner, repo) DO UPDATE SET body = excluded.body, updated = unixepoch()", params![owner, repo, body]).map(|_| ()).map_err(|e| e.to_string())
    }

    pub fn remove(&self, owner: &str, repo: &str) -> Result<(), String> {
        self.0.lock().unwrap().execute("DELETE FROM records WHERE owner = ?1 AND repo = ?2", params![owner, repo]).map(|_| ()).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn owners_only_see_their_own_records() {
        let dir = std::env::temp_dir().join(format!("hb-store-{}", std::process::id()));
        let st = Store::open(dir.to_str().unwrap()).unwrap();
        let (a, b) = (owner_hash(&"a".repeat(64)).unwrap(), owner_hash(&"b".repeat(64)).unwrap());
        st.put(&a, "x/y", r#"{"v":1}"#).unwrap();
        st.put(&a, "x/y", r#"{"v":2}"#).unwrap();
        assert_eq!(st.all(&a).unwrap(), vec![serde_json::json!({"v": 2})]);
        assert!(st.all(&b).unwrap().is_empty());
        st.remove(&b, "x/y").unwrap();
        assert_eq!(st.all(&a).unwrap().len(), 1);
        st.remove(&a, "x/y").unwrap();
        assert!(st.all(&a).unwrap().is_empty());
        assert!(owner_hash("short").is_none() && owner_hash(&"g".repeat(64)).is_none());
        let _ = std::fs::remove_dir_all(dir);
    }
}
