"""Map each tool's own rule ids to the five vulnerability classes of the project, and to severity 1-4."""

from __future__ import annotations

from .schema import VulnClass

R, O, A, F, D, X = (
    VulnClass.REENTRANCY,
    VulnClass.INTEGER_OVERFLOW,
    VulnClass.ACCESS_CONTROL,
    VulnClass.FRONT_RUNNING,
    VulnClass.DENIAL_OF_SERVICE,
    VulnClass.OTHER,
)

SLITHER_CLASS: dict[str, VulnClass] = {
    # reentrancy
    "reentrancy-eth": R,
    "reentrancy-no-eth": R,
    "reentrancy-benign": R,
    "reentrancy-events": R,
    "reentrancy-unlimited-gas": R,
    "reentrancy-balance": R,
    "token-reentrancy": R,
    # access control
    "tx-origin": A,
    "arbitrary-send-eth": A,
    "arbitrary-send-erc20": A,
    "arbitrary-send-erc20-permit": A,
    "suicidal": A,
    "unprotected-upgrade": A,
    "controlled-delegatecall": A,
    "protected-vars": A,
    "events-access": A,
    "missing-zero-check": A,
    # denial of service
    "calls-loop": D,
    "costly-loop": D,
    "msg-value-loop": D,
    "delegatecall-loop": D,
    # integer overflow: Slither has no detector for arithmetic inside `unchecked` blocks,
    # which matches the research finding. These are the closest arithmetic checks.
    "divide-before-multiply": O,
    "incorrect-shift": O,
    "incorrect-exp": O,
    # front-running: Slither has no transaction-order detector, so nothing maps here.
}

SLITHER_IMPACT_SEVERITY = {"High": 4, "Medium": 3, "Low": 2, "Informational": 1, "Optimization": 1}

# Mythril reports SWC registry ids.
MYTHRIL_SWC_CLASS: dict[str, VulnClass] = {
    "107": R,  # reentrancy / state change after external call
    "101": O,  # integer overflow and underflow
    "105": A,  # unprotected ether withdrawal
    "106": A,  # unprotected selfdestruct
    "115": A,  # authorization through tx.origin
    "112": A,  # delegatecall to untrusted callee
    "124": A,  # write to arbitrary storage
    "114": F,  # transaction order dependence
    "113": D,  # DoS with failed call
    "128": D,  # DoS with block gas limit
}

MYTHRIL_SEVERITY = {"High": 4, "Medium": 3, "Low": 2}

CLASS_LABEL = {
    R: "Reentrancy",
    O: "Integer overflow or underflow",
    A: "Access control",
    F: "Front-running",
    D: "Denial of service",
    X: "Other",
}


def slither_class(check: str) -> VulnClass:
    return SLITHER_CLASS.get(check, X)


def mythril_class(swc_id: str | None) -> VulnClass:
    return MYTHRIL_SWC_CLASS.get((swc_id or "").replace("SWC-", ""), X)
