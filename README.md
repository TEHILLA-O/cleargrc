# ClearGRC

ClearGRC is a self-hosted, open-source continuous compliance and GRC automation platform. It maps automated checks onto ISO 27001:2022, UK GDPR, SOC 2 Trust Services Criteria, and UK Cyber Essentials, stores tamper-evident evidence, and keeps a risk register, vendor inventory, and policy lifecycle in one place.

## Architecture

```
                 ┌──────────────┐     ┌─────────────────────┐
  CLI (Typer) ──►│              │     │ Framework catalogs  │
  Dashboard  ───►│  ClearGRC    │────►│ ISO 27001 / GDPR    │
  REST API   ───►│  engine      │     │ SOC 2 / CE + maps   │
                 └──────┬───────┘     └─────────────────────┘
                        │
          ┌─────────────┼──────────────┐
          ▼             ▼              ▼
   Check plugins   SQLite store    GRC records
   GitHub / HTTP   SHA-256        risks / vendors
   local / policy  evidence       policies
          │             │
          └──────► audit bundle (ZIP + manifest)
```

- **Control catalogs** live in `cleargrc/frameworks/data/` as YAML, including cross-framework mappings so one passing check can satisfy controls in more than one framework.
- **Checks** implement `BaseCheck` and return a structured `CheckResult` (`pass`, `fail`, `warn`, `error`) with evidence, remediation, timestamp, and a SHA-256 evidence hash.
- **Storage** uses SQLite by default, with a SQLAlchemy repository for check runs, hashed evidence snapshots, control status history, policies, risks, and vendors.
- **Interfaces**: `cleargrc` CLI, FastAPI REST API (`/api/v1/...`, OpenAPI at `/docs`), and a server-rendered dashboard at `/`.

## Quickstart

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e .
cleargrc init
cleargrc seed-demo
cleargrc scan
cleargrc status
cleargrc serve
```

Open [http://127.0.0.1:8080](http://127.0.0.1:8080) for the dashboard.

GitHub checks read `GITHUB_TOKEN` from the environment. HTTP checks refuse private, loopback, and link-local targets unless `http.allow_private_targets` is enabled.

Export an audit bundle:

```bash
cleargrc export --framework iso27001 --out bundle.zip
```

The archive contains JSON/CSV reports, evidence snapshots, and a SHA-256 `manifest.json`.

## CLI reference

| Command | Purpose |
| --- | --- |
| `cleargrc init` | Create config, data directory, and SQLite database |
| `cleargrc seed-demo` | Load sample risks, vendors, policies, and config |
| `cleargrc scan` | Run automated checks and store evidence |
| `cleargrc status` | Show readiness, findings, and alerts |
| `cleargrc frameworks` | List built-in frameworks |
| `cleargrc controls --framework iso27001` | List controls for a framework |
| `cleargrc risks` | List or manage the risk register (`add`, `update`, `delete`) |
| `cleargrc vendors` | List or manage third parties (`add`, `update`, `delete`) |
| `cleargrc policies` | List or manage policies (`add`, `update`, `delete`, `ack`) |
| `cleargrc export --framework iso27001 --out bundle.zip` | Write an audit-ready evidence bundle |
| `cleargrc serve` | Start the dashboard and REST API |

## REST API

- `GET /api/v1/status`
- `GET /api/v1/frameworks`
- `POST /api/v1/checks/run`
- `GET /api/v1/evidence`
- `GET/POST/PUT/DELETE /api/v1/risks`
- `GET/POST/PUT/DELETE /api/v1/vendors`
- `GET/POST/PUT/DELETE /api/v1/policies`
- `GET /api/v1/export.json` and `GET /api/v1/export.csv`

## Custom checks

Implement `BaseCheck` and register the plugin:

```python
from cleargrc.checks.base import BaseCheck, CheckContext
from cleargrc.checks.registry import register_check
from cleargrc.models import CheckResult, CheckStatus


class DiskEncryptionCheck(BaseCheck):
    id = "custom.disk_encryption"
    title = "Disk encryption enabled"
    description = "Confirms full-disk encryption is reported as enabled."
    suite = "custom"

    def run(self, context: CheckContext) -> CheckResult:
        enabled = True  # replace with a real probe
        if enabled:
            return self.result(
                CheckStatus.PASS,
                "Disk encryption is enabled.",
                evidence={"enabled": True},
                timestamp=context.now,
            )
        return self.result(
            CheckStatus.FAIL,
            "Disk encryption is not enabled.",
            evidence={"enabled": False},
            remediation="Enable full-disk encryption on managed endpoints.",
            timestamp=context.now,
        )


register_check(DiskEncryptionCheck())
```

Map the new check id onto controls in the YAML catalogs so a passing result contributes to framework readiness.

## Development

```bash
pip install -e ".[dev]"
ruff check .
ruff format --check .
pytest
```

## License

MIT. See [LICENSE](LICENSE).
