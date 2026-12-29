"""Framework catalog and cross-mapping tests."""

from cleargrc.frameworks.loader import (
    controls_for_check,
    get_framework,
    list_frameworks,
    load_mappings,
    mapped_controls,
)


def test_all_frameworks_load():
    frameworks = {item.id: item for item in list_frameworks()}
    assert set(frameworks) == {"iso27001", "uk_gdpr", "soc2", "cyber_essentials"}
    assert len(frameworks["iso27001"].controls) == 93
    assert frameworks["iso27001"].controls[0].id == "A.5.1"
    assert any(control.id == "Art.32" for control in frameworks["uk_gdpr"].controls)
    assert any(control.id == "CC6.1" for control in frameworks["soc2"].controls)
    assert any(control.id == "CE.5" for control in frameworks["cyber_essentials"].controls)


def test_unknown_framework_raises():
    try:
        get_framework("nope")
    except KeyError as exc:
        assert "Unknown framework" in str(exc)
    else:
        raise AssertionError("expected KeyError")


def test_cross_mapping_links_frameworks():
    mappings = load_mappings()
    assert mappings
    related = mapped_controls("iso27001", "A.8.32")
    frameworks = {item[0] for item in related}
    assert "soc2" in frameworks
    assert "cyber_essentials" in frameworks


def test_one_check_maps_to_multiple_frameworks():
    matches = controls_for_check("github.branch_protection")
    frameworks = {item[0] for item in matches}
    assert {"iso27001", "soc2", "cyber_essentials"} <= frameworks
