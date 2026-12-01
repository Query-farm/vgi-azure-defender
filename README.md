<p align="center">
  <a href="https://query.farm">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://query.farm/media-kit/logo/wordmark-dark.svg">
      <img src="https://query.farm/media-kit/logo/wordmark-light.svg" alt="Query.Farm" width="300">
    </picture>
  </a>
</p>

<h1 align="center">vgi-azure-defender</h1>

<p align="center">
  <a href="https://github.com/Query-farm/vgi-azure-defender/actions/workflows/ci.yml"><img src="https://github.com/Query-farm/vgi-azure-defender/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://github.com/Query-farm/vgi-azure-defender/releases/latest"><img src="https://img.shields.io/github/v/release/Query-farm/vgi-azure-defender?sort=semver&color=45632F" alt="Latest release"></a>
  <a href="https://query.farm/products/orchard/connectors/azure-defender/"><img src="https://img.shields.io/badge/docs-Orchard-D9A441" alt="Documentation on Orchard"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="License: MIT"></a>
  <a href="https://query.farm/vgi/"><img src="https://query.farm/media-kit/shields/vgi-worker.svg" alt="vgi worker: query.farm" height="20"></a>
</p>

<p align="center"><b>vgi-azure-defender</b> · a <a href="https://query.farm/vgi/">VGI</a> worker by <a href="https://query.farm">Query.Farm</a></p>

A [VGI](https://query.farm) worker (**Microsoft Defender Security**) for DuckDB. Microsoft 365 Defender / Microsoft Sentinel security incidents and alerts as incremental (watermark) DuckDB table functions over the Microsoft Graph security API: `security_incidents` (incidents with their correlated alerts) and `security_alerts` (the authoritative `alerts_v2` feed). Each scan returns the rows whose `lastUpdateDateTime` advanced since the last cursor plus a single marker row (`_row_kind = 'marker'`) whose `_watermark_next` is the cursor to persist and pass back as `since`. Call with no arguments for a bounded cold start (default 30 days). A credential-free `feeds` view lists the available feeds.

<p align="center">
  <a href="https://query.farm/products/orchard/connectors/azure-defender/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://query.farm/media-kit/products/orchard/orchard-banner-dark.png">
      <img src="https://query.farm/media-kit/products/orchard/orchard-banner-light.png" alt="Documentation and hosting on Orchard: every function and table with runnable examples; run it yourself or let Query.Farm host it" width="640">
    </picture>
  </a>
</p>

## Quick start

```sql
SET allow_extension_repositories = 'allowed';

CREATE EXTENSION REPOSITORY IF NOT EXISTS query_farm
    WITH PREFIX 'https://duckdb-extensions.query.farm';

INSTALL vgi FROM query_farm;
LOAD vgi FROM query_farm;

ATTACH 'azure' AS azure (
  TYPE vgi,
  LOCATION 'github-auto://Query-farm/vgi-azure-defender'
);

-- Bind security_incidents and expose its result columns (credential-free;
-- drop LIMIT 0 and attach an azure_graph secret to sync real incidents)
SELECT id, incident_id, display_name, status, severity, _row_kind,
  _watermark_next
FROM azure.main.security_incidents()
LIMIT 0;

-- Bind security_alerts and expose its result columns (credential-free;
-- attach an azure_graph secret to sync real alerts)
SELECT id, incident_id, title, status, severity, category, _row_kind,
  _watermark_next
FROM azure.main.security_alerts()
LIMIT 0;

-- List the catalog's security feeds from the credential-free manifest view
-- (runs with no secret)
SELECT feed, source_endpoint, requires_secret
FROM azure.main.feeds
ORDER BY feed;
```

## Documentation

- **[Orchard: vgi-azure-defender](https://query.farm/products/orchard/connectors/azure-defender/)**: every function and table, with examples you can run, and setup for each way to run the worker (release binary, signed Docker image, or your own server).
- [Catalog reference](https://query.farm/products/orchard/connectors/azure-defender/#catalog): the full list of functions and tables with their arguments and columns.
- [Executed notebooks](notebooks/README.md): worked analyses using the published worker.
- [What is VGI?](https://query.farm/vgi/): the protocol that connects workers like this one to DuckDB.

<p align="center">
  <a href="https://query.farm/vgi/"><img src="https://query.farm/media-kit/products/vgi/vgi-logo.png" alt="VGI: Vector Gateway Interface" width="160"></a>
</p>

## Development

```sh
make check   # everything CI runs: lint, unit tests, SQL tests, metadata lint
```

## License

MIT, see [LICENSE](LICENSE). Written by [Query.Farm](https://query.farm).

Copyright 2026 Query Farm LLC - https://query.farm
