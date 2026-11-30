CREATE TABLE IF NOT EXISTS payment_orders_v2 (
 id TEXT PRIMARY KEY,
 service TEXT NOT NULL,
 owner TEXT NOT NULL,
 provider TEXT NOT NULL CHECK(provider IN ('toss','paypal')),
 plan TEXT NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('created','pending','paid','revoked')),
 provider_order TEXT UNIQUE,
 payment_ref TEXT UNIQUE,
 issued INTEGER NOT NULL,
 expires INTEGER NOT NULL,
 access_expires INTEGER,
 paid_at INTEGER
);
CREATE INDEX IF NOT EXISTS orders_v2_owner ON payment_orders_v2(service,owner,status,access_expires);
CREATE TABLE IF NOT EXISTS payment_limits_v2 (
 key TEXT NOT NULL,
 bucket INTEGER NOT NULL,
 hits INTEGER NOT NULL,
 PRIMARY KEY(key,bucket)
);
