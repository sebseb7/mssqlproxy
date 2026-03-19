# mssqlproxy

Lightweight TDS proxy for Microsoft SQL Server focused on capturing and logging SQL traffic. Clients connect with any MSSQL tool, and the proxy logs statements while injecting the real credentials from `.env`.

## Quick Start

```bash
npm install
cp .env.example .env
npm start
```

For auto-reload while developing:

```bash
npm run dev
```

## Connect

Point your client at the proxy port, not the upstream SQL Server:

```bash
sqlcmd -S localhost,1434 -U ignored -P ignored
```

Example connection string:

```text
Server=localhost,1434;User Id=ignored;Password=ignored;
```

The proxy injects `MSSQL_USER`, `MSSQL_PASSWORD`, and `MSSQL_DATABASE` from `.env` into every Login7 packet.

## Config

```env
MSSQL_HOST=localhost
MSSQL_PORT=1433
MSSQL_USER=sa
MSSQL_PASSWORD=YourStrong!Passw0rd
MSSQL_DATABASE=master
PORT=1434
LOG_FILE=queries.log
```

`PORT` is where clients connect. `LOG_FILE` stores captured SQL statements.

## How It Works

```text
Client -> Proxy -> SQL Server
```

During login, the proxy disables encryption negotiation, rewrites the username/password/database fields, removes integrated-auth data, then forwards all remaining traffic transparently.

## Limitation

The upstream SQL Server must allow unencrypted connections. If encryption is required, the login will fail.
