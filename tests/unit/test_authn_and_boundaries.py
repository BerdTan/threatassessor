"""Layer headings are not segmentation, a model gateway is not an API gateway, and authentication is looked for."""
from chatbot.modules.control_detection import detect_controls_in_architecture, detect_controls_in_text, has_authentication


def test_layer_headings_are_not_segmentation():
    layers = [{"label": "Frontend Layer"}, {"label": "Data Layer"}]
    zones = [{"label": "DMZ"}, {"label": "Trusted Zone"}]
    assert "network segmentation" not in detect_controls_in_architecture([], [], layers)["controls_present"]
    assert "network segmentation" in detect_controls_in_architecture([], [], zones)["controls_present"]


def test_a_model_gateway_is_not_an_api_gateway():
    assert "api gateway" not in detect_controls_in_text("LLM API Gateway")
    assert "api gateway" in detect_controls_in_text("API Gateway")


def test_authentication_is_read_from_labels():
    def shows(label):
        return has_authentication([{"id": "a", "label": label}], [])
    assert all(shows(x) for x in ("Auth Service Cognito", "Identity Provider", "Entra ID", "Keycloak"))
    assert not any(shows(x) for x in ("Admin Panel (no authentication)", "Log Server (unauthenticated syslog)",
                                      "Credential Store", "Agent Orchestrator"))
