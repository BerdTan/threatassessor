"""Controls with an underscore in their name were not counted, so critics were told they were missing."""

from chatbot.modules.artifact_extractor import ArtifactExtractor


def test_every_new_control_node_is_counted():
    after = "\n".join([
        '    NEW_MFA["Mfa"]', '    NEW_ZERO_TRUST["Zero Trust"]', '    NEW_BACKUP[("Backup")]',
        '    NEW_LOGGING[/"Logging"/]', '    App --> NEW_MFA', '    style NEW_ZERO_TRUST fill:#fff',
    ])
    tier1 = {"artifact_1_attack_paths": {"node_to_paths": {}, "technique_to_paths": {}},
             "artifact_2_controls": {"control_to_paths": {}, "control_to_techniques": {}}}
    indexes = ArtifactExtractor._build_indexes(tier1, {"artifact_7_after_mmd": after})
    assert indexes["after_mmd_controls"] == 4
