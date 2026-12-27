from pydantic import BaseModel

# The confirmation-class logic and the canonical negative-control key reader now
# live in the lightweight ``src.pipeline.contracts.confirmation_rules`` module so
# the evidence-tier arbiter can consume them without importing this heavy
# ``reports`` package. Re-exported here for backward compatibility — every prior
# importer of these names from ``poc_validation`` keeps working unchanged.
from src.pipeline.contracts.confirmation_rules import (  # noqa: F401  (re-export)
    _NEGATIVE_CONTROL_KEYS,
    ClassRuleResult,
    ConfirmationClass,
    _has_negative_control,
    _negative_control_value,
    _poc_root,
    evaluate_class_confirmation,
    resolve_confirmation_class,
)


class XssValidationResult(BaseModel):
    reflection_context: str | None = None
    payload_entered: str | None = None
    payload_reflected: str | None = None
    verified_via_browser: bool | None = None
    browser_alert_text: str | None = None
    affected_parameter: str | None = None
    negative_control: str | None = None

    def is_validated(self) -> bool:
        required = [
            self.reflection_context,
            self.payload_entered,
            self.payload_reflected,
            self.verified_via_browser is not None,
            self.browser_alert_text,
            self.affected_parameter,
            self.negative_control,
        ]
        return all(required)


def validate_xss_poc(proof_of_concept: dict) -> XssValidationResult:
    poc_obj = proof_of_concept.get("proof_of_concept", proof_of_concept)
    xss_obj = poc_obj.get("xss", {})
    return XssValidationResult(
        reflection_context=xss_obj.get("reflection_context") or poc_obj.get("reflection_context"),
        payload_entered=xss_obj.get("payload_entered") or poc_obj.get("payload_entered"),
        payload_reflected=xss_obj.get("payload_reflected") or poc_obj.get("payload_reflected"),
        verified_via_browser=xss_obj.get("verified_via_browser")
        or poc_obj.get("verified_via_browser"),
        browser_alert_text=xss_obj.get("browser_alert_text") or poc_obj.get("browser_alert_text"),
        affected_parameter=xss_obj.get("affected_parameter") or poc_obj.get("affected_parameter"),
        negative_control=_negative_control_value(xss_obj) or _negative_control_value(poc_obj),
    )
