"""CLI command tests."""

from pathlib import Path

from typer.testing import CliRunner

from cleargrc.cli import app

runner = CliRunner()


def test_cli_init_frameworks_and_controls(workspace: Path):
    result = runner.invoke(app, ["init"])
    assert result.exit_code == 0, result.output
    listed = runner.invoke(app, ["frameworks"])
    assert listed.exit_code == 0
    assert "iso27001" in listed.output
    controls = runner.invoke(app, ["controls", "--framework", "soc2"])
    assert controls.exit_code == 0
    assert "CC6.1" in controls.output


def test_cli_seed_scan_status_export_and_crud(workspace: Path):
    seed = runner.invoke(app, ["seed-demo"])
    assert seed.exit_code == 0, seed.output
    scan = runner.invoke(app, ["scan", "--suite", "local", "--suite", "policy"])
    assert scan.exit_code == 0, scan.output
    status = runner.invoke(app, ["status"])
    assert status.exit_code == 0
    assert "Overall readiness" in status.output

    added = runner.invoke(app, ["risks", "add", "--title", "CLI risk", "--owner", "Tester"])
    assert added.exit_code == 0, added.output
    risks = runner.invoke(app, ["risks"])
    assert "CLI risk" in risks.output

    vendor = runner.invoke(app, ["vendors", "add", "--name", "CLI Vendor", "--dpa-status", "signed"])
    assert vendor.exit_code == 0, vendor.output
    policy = runner.invoke(app, ["policies", "add", "--title", "CLI Policy", "--status", "approved"])
    assert policy.exit_code == 0, policy.output

    out = workspace / "cli-bundle.zip"
    exported = runner.invoke(app, ["export", "--framework", "uk_gdpr", "--out", str(out)])
    assert exported.exit_code == 0, exported.output
    assert out.exists()
