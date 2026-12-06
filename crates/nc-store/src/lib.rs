//! PostgreSQL persistence. Uses runtime-checked queries (no DATABASE_URL needed to compile).

use std::time::Duration;

use chrono::{Datelike, NaiveDate, Utc};
use sqlx::postgres::{PgConnectOptions, PgPool, PgPoolOptions};

pub mod findings;
pub mod graph;
pub mod inventory;
pub mod lab;
pub mod privacy;
pub mod repo;
pub mod settings;

pub use repo::{SessionError, to_ulid, to_uuid};
pub use sqlx;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
    #[error("migration error: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),
}

#[derive(Debug, Clone)]
pub struct DbConfig {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: String,
    pub database: String,
}

#[derive(Clone)]
pub struct Store {
    pool: PgPool,
}

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

impl Store {
    /// Connect to an existing database.
    pub async fn connect(cfg: &DbConfig) -> Result<Self, StoreError> {
        let opts = PgConnectOptions::new()
            .host(&cfg.host)
            .port(cfg.port)
            .username(&cfg.user)
            .password(&cfg.password)
            .database(&cfg.database)
            .application_name("network-cartographer");
        let pool = PgPoolOptions::new().max_connections(8).acquire_timeout(Duration::from_secs(5)).connect_with(opts).await?;
        Ok(Self { pool })
    }

    /// Create the application database if missing (connects to the `postgres` maintenance DB).
    pub async fn ensure_database(cfg: &DbConfig) -> Result<(), StoreError> {
        let admin = PgConnectOptions::new().host(&cfg.host).port(cfg.port).username(&cfg.user).password(&cfg.password).database("postgres");
        let pool = PgPoolOptions::new().max_connections(1).acquire_timeout(Duration::from_secs(5)).connect_with(admin).await?;
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1)").bind(&cfg.database).fetch_one(&pool).await?;
        if !exists {
            // Identifier can't be bound as a parameter; database name comes from our own config.
            let name = cfg.database.replace('"', "");
            sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE \"{name}\""))).execute(&pool).await?;
        }
        pool.close().await;
        Ok(())
    }

    pub async fn migrate(&self) -> Result<(), StoreError> {
        MIGRATOR.run(&self.pool).await?;
        Ok(())
    }

    pub async fn server_version(&self) -> Result<String, StoreError> {
        Ok(sqlx::query_scalar("SHOW server_version").fetch_one(&self.pool).await?)
    }

    pub async fn ping(&self) -> bool {
        sqlx::query("SELECT 1").execute(&self.pool).await.is_ok()
    }

    /// Ensure monthly partitions exist for the current and next `months_ahead` months.
    pub async fn ensure_observation_partitions(&self, months_ahead: u32) -> Result<(), StoreError> {
        let today = Utc::now().date_naive();
        let mut start = NaiveDate::from_ymd_opt(today.year(), today.month(), 1).expect("valid date");
        for _ in 0..=months_ahead {
            let next = add_month(start);
            let name = format!("observation_{:04}_{:02}", start.year(), start.month());
            let sql = format!(
                "CREATE TABLE IF NOT EXISTS obs.{name} PARTITION OF obs.observation \
                 FOR VALUES FROM ('{start}') TO ('{next}')"
            );
            sqlx::query(sqlx::AssertSqlSafe(sql)).execute(&self.pool).await?;
            start = next;
        }
        Ok(())
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }
}

fn add_month(d: NaiveDate) -> NaiveDate {
    let (y, m) = if d.month() == 12 { (d.year() + 1, 1) } else { (d.year(), d.month() + 1) };
    NaiveDate::from_ymd_opt(y, m, 1).expect("valid date")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn month_rollover() {
        assert_eq!(add_month(NaiveDate::from_ymd_opt(2026, 12, 1).unwrap()), NaiveDate::from_ymd_opt(2027, 1, 1).unwrap());
        assert_eq!(add_month(NaiveDate::from_ymd_opt(2026, 5, 1).unwrap()), NaiveDate::from_ymd_opt(2026, 6, 1).unwrap());
    }
}
