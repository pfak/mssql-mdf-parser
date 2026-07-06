# mssql-mdf-parser

A standalone parser for Microsoft SQL Server `.mdf` database files. It reads the
on-disk page format directly, so **no running SQL Server instance is required** —
useful for recovering schema and data from detached or orphaned database files.

Pure Python 3, standard library only. No dependencies.

## Installation

Nothing is required to run it — clone and invoke `./mdf_parser.py` directly.

To install it as a `mdf-parser` command on your `PATH`:

```bash
pip install .
```

That's optional. The script is self-contained and works as-is.

## Supported versions

| SQL Server        | Internal version |
|-------------------|------------------|
| SQL Server 2000   | 539              |
| SQL Server 2005   | 611 / 612        |
| SQL Server 2008   | 655              |
| SQL Server 2008 R2| 661              |

## What it extracts

- Table schemas (columns, types, lengths, precision/scale)
- Table data rows (decoded to CSV or SQLite)
- Stored procedure and view definitions (from `syscomments` / `sysobjvalues`)
- Index and foreign-key listings
- Full `CREATE TABLE` + procedure DDL

It parses the system catalog (`sysobjects`/`syscolumns` for 2000,
`sysschobjs`/`syscolpars` for 2005+) to discover the schema, then walks the data
pages for each object.

## Usage

```bash
# Inspect a file
./mdf_parser.py --info database.mdf
./mdf_parser.py --tables database.mdf
./mdf_parser.py --schema Customers database.mdf

# Export data
./mdf_parser.py --dump Customers database.mdf > customers.csv
./mdf_parser.py --dump-all database.mdf --outdir ./output/
./mdf_parser.py --sqlite database.mdf                 # → database.db

# Stored procedures / views
./mdf_parser.py --procs database.mdf
./mdf_parser.py --dump-proc GetCustomers database.mdf
./mdf_parser.py --dump-procs database.mdf --outdir ./procs/

# Full DDL
./mdf_parser.py --ddl database.mdf > schema.sql

# Batch a directory of MDFs into SQLite databases
./mdf_parser.py --scan-dir ./databases/ --sqlite --outdir ./dbs/

# Diff two SQLite exports (schema, row counts, procedures, row-level)
./mdf_parser.py --diff old.db new.db
./mdf_parser.py --diff old.db new.db --table Customers
./mdf_parser.py --diff old.db new.db --json
```

Run `./mdf_parser.py --help` for the full option list.

## SQLite export

`--sqlite` writes a `.db` containing every user table plus three metadata tables:

- `_metadata` — source file name, size, MDF version, page count
- `_schema` — per-column type information
- `_procedures` — stored procedure and view text

This format is what `--diff` compares.

## Limitations

- Read-only; it never modifies the source file.
- LOB columns (`text`/`ntext`/`image`) stored off-row are reported as pointers
  rather than reassembled.
- `decimal`/`numeric` scale is not applied to the returned integer value.
- Orphaned pages left by in-place UPDATEs are filtered out when a table has a
  linked page chain, but heap tables with no clustered index yield all pages.

## Requirements

Python 3.6+. No third-party packages.

## License

[MIT](LICENSE)
