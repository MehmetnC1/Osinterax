"""Validation and cross-validation module for OSINT results.

Handles:
- Input validation for person identifiers
- Cross-source consistency checking
- Noise filtering and confidence scoring
- Privacy risk assessment
"""

from typing import Dict, Any, List, Optional
from dataclasses import dataclass


@dataclass
class ValidationResult:
    """Result of validating OSINT data."""
    is_valid: bool
    confidence: float  # 0.0 to 1.0
    sources: List[str]
    warnings: List[str]
    filtered_out: List[str]


def validate_identifier(value: str, id_type: str) -> ValidationResult:
    """Validate a person identifier based on type."""
    warnings = []
    filtered_out = []
    sources = [f"input_{id_type}"]

    if not value or not value.strip():
        return ValidationResult(is_valid=False, confidence=0.0, sources=sources, warnings=["Empty identifier"], filtered_out=filtered_out)

    value = value.strip()

    # Type-specific basic validation
    if id_type == "email":
        if "@" not in value:
            warnings.append("Email missing '@' symbol")
            return ValidationResult(is_valid=False, confidence=0.0, sources=sources, warnings=warnings, filtered_out=filtered_out)
        # Basic domain check
        parts = value.split("@")
        if len(parts) != 2 or not parts[1] or "." not in parts[1]:
            warnings.append("Email domain format invalid")
            return ValidationResult(is_valid=False, confidence=0.0, sources=sources, warnings=warnings, filtered_out=filtered_out)

    elif id_type == "phone":
        # Remove common formatting
        digits = "".join(c for c in value if c.isdigit())
        if len(digits) < 10:
            warnings.append("Phone number too short (may be incomplete)")
            # Don't reject, just flag
        # Could add country code detection here

    elif id_type == "domain":
        candidate = value
        if "://" in candidate:
            candidate = candidate.split("://", 1)[1]
        candidate = candidate.split("/", 1)[0].split(":", 1)[0]
        if " " in candidate or "." not in candidate:
            warnings.append("Domain format invalid")
            return ValidationResult(is_valid=False, confidence=0.0,
                                    sources=sources, warnings=warnings,
                                    filtered_out=filtered_out)

    elif id_type == "username":
        if " " in value:
            warnings.append("Username contains spaces - may be a display name rather than handle")
            filtered_out.append("username_with_spaces")

    elif id_type == "name":
        # Basic name format check - at least two alpha words
        name_parts = [p for p in value.split() if p.isalpha()]
        if len(name_parts) < 2:
            warnings.append("Name may be incomplete (expected first and last name)")

    # Cross-type consistency: if multiple types provided, check for logical connections
    # (e.g., email domain matching name, etc.)

    confidence = min(1.0, 0.5 + len(warnings) * 0.1) if warnings else 0.7

    return ValidationResult(
        is_valid=True,  # Warnings do not reject a usable identifier.
        confidence=confidence,
        sources=sources,
        warnings=warnings,
        filtered_out=filtered_out,
    )


def cross_validate_sources(
    results: Dict[str, Any],
    source_types: List[str],
) -> ValidationResult:
    """Cross-validate results across different OSINT source types.

    Checks for consistency between different data sources about the same person.
    """
    warnings = []
    filtered_out = []
    all_sources = []

    for source_type in source_types:
        if source_type in results:
            source_data = results[source_type]
            all_sources.append(source_type)

            # Check for empty/missing results
            if not source_data:
                warnings.append(f"{source_type}: No data returned")
                continue

            # Check for error states
            if isinstance(source_data, dict) and source_data.get("status", "").startswith("error"):
                warnings.append(f"{source_type}: API error - {source_data.get('status')}")
                continue

    # If we have results from multiple independent sources, increase confidence
    if len(all_sources) >= 2:
        confidence_boost = 0.2
    elif len(all_sources) == 1:
        confidence_boost = 0.05
    else:
        confidence_boost = 0.0

    # Deduplication logic: if multiple sources report same breach/findings, mark as verified
    # (simplified - real implementation would hash/fingerprint findings)

    base_confidence = 0.5
    final_confidence = min(1.0, base_confidence + confidence_boost)

    return ValidationResult(
        is_valid=len(warnings) == 0,
        confidence=final_confidence,
        sources=all_sources,
        warnings=warnings,
        filtered_out=filtered_out,
    )