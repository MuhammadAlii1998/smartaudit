"""Echidna harness templates for the five vulnerability classes, filled in from the contract's ABI.

Echidna needs a harness: a contract whose `echidna_*` functions return false when an invariant
breaks. Writing one by hand per contract is the main cost the research found, so version 1
generates harnesses from templates. Each template applies only when the target's ABI has the
shape it needs; otherwise the Echidna tab says which templates were tried and why none applied.

The harness deploys every matching target itself, so the target sees the harness (or one of its
actor contracts) as `msg.sender`. Actors are separate contracts so that "someone who is not the
deployer" can be modelled.

Templates (one property per target and class):
  reentrancy        deposit()+withdraw() pair: an attacker re-enters withdraw from receive();
                    invariant: the attacker never receives more than it deposited.
  integer_overflow  balanceOf/totalSupply/transfer token shape: actors transfer fuzzed amounts;
                    invariant: no balance exceeds totalSupply (catches unchecked underflow).
  access_control    owner-like getter (owner/admin/...): only non-deployer actors act;
                    invariant: the owner never changes and the funded ETH never leaves.
  denial_of_service payable entry point (bid-like) and payout loops: an actor that rejects ETH
                    joins; invariant: a later, higher payment or a payout call never reverts.
  front_running     one-time claim with an address getter (winner/buyer/...): the same two calls
                    run in both orders on two fresh instances; invariant: the order does not
                    change who wins.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .schema import VulnClass

HARNESS_NAME = "SmartAuditHarness"
HARNESS_REL = "__SmartAuditHarness.sol"  # at the workspace root, so solc allows its imports

OWNER_GETTERS = {"owner", "admin", "governance", "operator", "controller", "manager", "getOwner"}
WINNER_GETTERS = {"winner", "buyer", "leader", "claimer", "solver", "highestBidder"}
PAYOUT_NAMES = re.compile(r"refund|payout|distribute|withdrawall|release|settle", re.I)
BID_NAMES = re.compile(r"bid|buy|enter|join|contribute|play", re.I)
SIMPLE_TYPES = re.compile(r"^(uint\d*|int\d*|address|bool|bytes32)$")

SEVERITY = {
    VulnClass.REENTRANCY: 4,
    VulnClass.INTEGER_OVERFLOW: 4,
    VulnClass.ACCESS_CONTROL: 4,
    VulnClass.DENIAL_OF_SERVICE: 3,
    VulnClass.FRONT_RUNNING: 3,
}


@dataclass
class Target:
    file: str
    name: str
    abi: list

    def fns(self, *, mutability: set[str] | None = None) -> list[dict]:
        out = [e for e in self.abi if e.get("type") == "function"]
        if mutability is not None:
            out = [e for e in out if e.get("stateMutability") in mutability]
        return out

    def fn(self, name: str) -> dict | None:
        return next((e for e in self.fns() if e["name"] == name), None)

    @property
    def ctor(self) -> dict | None:
        return next((e for e in self.abi if e.get("type") == "constructor"), None)

    @property
    def payable_ctor(self) -> bool:
        c = self.ctor
        return bool(c and c.get("stateMutability") == "payable")

    @property
    def has_receive(self) -> bool:
        return any(e.get("type") in ("receive", "fallback") for e in self.abi)


@dataclass
class Harness:
    source: str
    properties: dict[str, tuple[VulnClass, str, str | None]] = field(default_factory=dict)
    """echidna property name -> (class, target contract, target function)"""
    tried: list[str] = field(default_factory=list)


def _default_arg(t: str) -> str | None:
    if t.startswith("uint") or t.startswith("int"):
        return "1000000 ether"
    if t == "address":
        return "address(0x10000)"
    if t == "bool":
        return "true"
    if t == "bytes32":
        return 'keccak256("smartaudit")'
    if t == "string":
        return '""'
    return None


def _ctor_args(t: Target) -> str | None:
    c = t.ctor
    if not c:
        return ""
    args = [
        "payable(address(0x10000))" if i.get("internalType") == "address payable" else _default_arg(i["type"])
        for i in c.get("inputs", [])
    ]
    if any(a is None for a in args):
        return None
    return ", ".join(args)  # type: ignore[arg-type]


def _deploy(t: Target, var: str, value: str = "1 ether") -> str | None:
    args = _ctor_args(t)
    if args is None:
        return None
    val = f"{{value: {value}}}" if t.payable_ctor else ""
    return f"{var} = new {t.name}{val}({args});"


def _no_input(fn: dict | None) -> bool:
    return bool(fn) and not fn.get("inputs")


def _simple_inputs(fn: dict) -> bool:
    return all(SIMPLE_TYPES.match(i["type"]) for i in fn.get("inputs", []))


def _param_type(i: dict) -> str:
    return "address payable" if i.get("internalType") == "address payable" else i["type"]


def _sig_params(fn: dict, prefix: str = "a") -> tuple[str, str]:
    params = ", ".join(f"{_param_type(i)} {prefix}{n}" for n, i in enumerate(fn.get("inputs", [])))
    args = ", ".join(f"{prefix}{n}" for n, _ in enumerate(fn.get("inputs", [])))
    return params, args


# --------------------------------------------------------------------------- templates


def _reentrancy(t: Target, k: int, h: Harness, parts: list[str], setup: list[str]) -> None:
    dep = next((f for f in t.fns(mutability={"payable"}) if _no_input(f)), None)
    wd = next(
        (f for f in t.fns(mutability={"nonpayable"})
         if re.search(r"withdraw|claim|redeem|cashout", f["name"], re.I)
         and (not f["inputs"] or (len(f["inputs"]) == 1 and f["inputs"][0]["type"].startswith("uint")))),
        None,
    )  # fmt: skip
    if not dep or not wd:
        h.tried.append(f"reentrancy on {t.name}: needs a payable deposit() and a withdraw()/withdraw(uint)")
        return
    deploy = _deploy(t, f"target{k}")
    if deploy is None:
        h.tried.append(f"reentrancy on {t.name}: constructor arguments not supported")
        return
    call = f"{wd['name']}()" if not wd["inputs"] else f"{wd['name']}(deposited)"
    parts.append(f"""
contract SA_Reenter{k} {{
    {t.name} internal t;
    uint256 public deposited;
    uint256 public received;
    bool internal attacking;
    constructor({t.name} _t) payable {{ t = _t; }}
    receive() external payable {{
        received += msg.value;
        if (attacking && address(t).balance >= deposited && deposited > 0) {{
            attacking = false;
            try t.{call} {{}} catch {{}}
        }}
    }}
    function deposit(uint256 amount) external {{
        amount = 1 + (amount % 1 ether);
        if (address(this).balance < amount) return;
        deposited += amount;
        t.{dep['name']}{{value: amount}}();
    }}
    function attack() external {{
        attacking = true;
        try t.{call} {{}} catch {{}}
        attacking = false;
    }}
}}""")
    setup.append(deploy)
    setup.append(f"victim{k} = new SA_Donor{k}{{value: 2 ether}}(target{k});")
    setup.append(f"attacker{k} = new SA_Reenter{k}{{value: 5 ether}}(target{k});")
    parts.append(f"""
contract SA_Donor{k} {{
    constructor({t.name} t) payable {{ t.{dep['name']}{{value: msg.value}}(); }}
}}""")
    h.source += f"    {t.name} internal target{k};\n    SA_Donor{k} internal victim{k};\n    SA_Reenter{k} internal attacker{k};\n"
    h.source += f"    function reentrancy_deposit_{k}(uint256 a) external {{ attacker{k}.deposit(a); }}\n"
    h.source += f"    function reentrancy_attack_{k}() external {{ attacker{k}.attack(); }}\n"
    prop = f"echidna_reentrancy_{t.name}"
    h.source += f"    function {prop}() external view returns (bool) {{ return attacker{k}.received() <= attacker{k}.deposited(); }}\n"
    h.properties[prop] = (VulnClass.REENTRANCY, t.name, wd["name"])


def _overflow(t: Target, k: int, h: Harness, parts: list[str], setup: list[str]) -> None:
    bal, sup, tr = t.fn("balanceOf"), t.fn("totalSupply"), t.fn("transfer")
    if not (bal and sup and tr and [i["type"] for i in tr["inputs"]] == ["address", "uint256"]):
        h.tried.append(f"integer_overflow on {t.name}: needs balanceOf(address), totalSupply() and transfer(address,uint256)")
        return
    deploy = _deploy(t, f"token{k}")
    if deploy is None:
        h.tried.append(f"integer_overflow on {t.name}: constructor arguments not supported")
        return
    parts.append(f"""
contract SA_TokenActor{k} {{
    function send({t.name} t, address to, uint256 amount) external {{ try t.transfer(to, amount) {{}} catch {{}} }}
}}""")
    setup.append(deploy)
    setup.append(f"actorA{k} = new SA_TokenActor{k}(); actorB{k} = new SA_TokenActor{k}();")
    setup.append(f"try token{k}.transfer(address(actorA{k}), 1000) {{}} catch {{}}")
    h.source += f"    {t.name} internal token{k};\n    SA_TokenActor{k} internal actorA{k};\n    SA_TokenActor{k} internal actorB{k};\n"
    h.source += f"    function overflow_a_to_b_{k}(uint256 amount) external {{ actorA{k}.send(token{k}, address(actorB{k}), amount); }}\n"
    h.source += f"    function overflow_b_to_a_{k}(uint256 amount) external {{ actorB{k}.send(token{k}, address(actorA{k}), amount); }}\n"
    prop = f"echidna_overflow_{t.name}"
    h.source += (
        f"    function {prop}() external view returns (bool) {{\n"
        f"        uint256 s = token{k}.totalSupply();\n"
        f"        return token{k}.balanceOf(address(actorA{k})) <= s && token{k}.balanceOf(address(actorB{k})) <= s"
        f" && token{k}.balanceOf(address(this)) <= s;\n    }}\n"
    )
    h.properties[prop] = (VulnClass.INTEGER_OVERFLOW, t.name, "transfer")


def _access(t: Target, k: int, h: Harness, parts: list[str], setup: list[str]) -> None:
    getter = next(
        (f for f in t.fns(mutability={"view"}) if f["name"] in OWNER_GETTERS and not f["inputs"]
         and [o["type"] for o in f.get("outputs", [])] == ["address"]),
        None,
    )  # fmt: skip
    callable_fns = [f for f in t.fns(mutability={"nonpayable", "payable"}) if _simple_inputs(f)]
    if not getter or not callable_fns:
        h.tried.append(f"access_control on {t.name}: needs an owner()-style getter and callable functions")
        return
    deploy = _deploy(t, f"owned{k}")
    if deploy is None:
        h.tried.append(f"access_control on {t.name}: constructor arguments not supported")
        return
    calls = []
    for n, f in enumerate(callable_fns):
        params, args = _sig_params(f)
        calls.append(f"    function call{n}({params}) external {{ try t.{f['name']}({args}) {{}} catch {{}} }}")
    parts.append(f"contract SA_Stranger{k} {{\n    {t.name} internal t;\n    constructor({t.name} _t) {{ t = _t; }}\n    receive() external payable {{}}\n" + "\n".join(calls) + "\n}")
    setup.append(deploy)
    fund = (
        f"(bool ok{k}, ) = payable(address(owned{k})).call{{value: 1 ether}}(\"\"); ok{k};"
        if t.has_receive else ""
    )
    if fund:
        setup.append(fund)
    setup.append(f"stranger{k} = new SA_Stranger{k}(owned{k});")
    setup.append(f"initialOwner{k} = owned{k}.{getter['name']}(); initialBalance{k} = address(owned{k}).balance;")
    h.source += f"    {t.name} internal owned{k};\n    SA_Stranger{k} internal stranger{k};\n    address internal initialOwner{k};\n    uint256 internal initialBalance{k};\n"
    for n, f in enumerate(callable_fns):
        params, args = _sig_params(f)
        h.source += f"    function access_{k}_{f['name']}_{n}({params}) external {{ stranger{k}.call{n}({args}); }}\n"
    prop = f"echidna_access_{t.name}"
    h.source += (
        f"    function {prop}() external view returns (bool) {{\n"
        f"        return address(owned{k}).code.length > 0 && owned{k}.{getter['name']}() == initialOwner{k}"
        f" && address(owned{k}).balance >= initialBalance{k};\n    }}\n"
    )
    h.properties[prop] = (VulnClass.ACCESS_CONTROL, t.name, None)


def _dos(t: Target, k: int, h: Harness, parts: list[str], setup: list[str]) -> None:
    pay = next((f for f in t.fns(mutability={"payable"}) if _no_input(f)), None)
    payouts = [f for f in t.fns(mutability={"nonpayable"}) if _no_input(f) and PAYOUT_NAMES.search(f["name"])]
    if not pay or not (payouts or BID_NAMES.search(pay["name"])):
        h.tried.append(f"denial_of_service on {t.name}: needs a bid()-style payable entry point or a payout function")
        return
    deploy = _deploy(t, f"dosTarget{k}")
    if deploy is None:
        h.tried.append(f"denial_of_service on {t.name}: constructor arguments not supported")
        return
    parts.append(f"""
contract SA_Rejecter{k} {{
    address internal immutable funder = msg.sender;
    function pay({t.name} t, uint256 v) external {{ try t.{pay['name']}{{value: v}}() {{}} catch {{}} }}
    receive() external payable {{ require(msg.sender == funder, "rejecting ETH"); }}
}}
contract SA_Payer{k} {{
    receive() external payable {{}}
    function pay({t.name} t, uint256 v) external returns (bool ok) {{
        try t.{pay['name']}{{value: v}}() {{ ok = true; }} catch {{ ok = false; }}
    }}
}}""")
    setup.append(deploy)
    setup.append(f"rejecter{k} = new SA_Rejecter{k}(); payer{k} = new SA_Payer{k}();")
    h.source += f"    {t.name} internal dosTarget{k};\n    SA_Rejecter{k} internal rejecter{k};\n    SA_Payer{k} internal payer{k};\n    uint256 internal maxSent{k};\n    bool internal blocked{k};\n"
    h.source += (
        f"    function dos_reject_pays_{k}(uint256 v) external {{\n"
        f"        v = 1 + (v % 1 ether); if (address(this).balance < v) return;\n"
        f"        _fund(address(rejecter{k}), v); rejecter{k}.pay(dosTarget{k}, v); if (v > maxSent{k}) maxSent{k} = v;\n    }}\n"
        f"    function dos_honest_pays_more_{k}() external {{\n"
        f"        uint256 v = maxSent{k} + 1 ether; if (address(this).balance < v) return;\n"
        f"        _fund(address(payer{k}), v);\n"
        f"        if (!payer{k}.pay(dosTarget{k}, v)) blocked{k} = true; else maxSent{k} = v;\n    }}\n"
    )
    for n, f in enumerate(payouts):
        h.source += (
            f"    function dos_payout_{k}_{n}() external {{\n"
            f"        if (address(dosTarget{k}).balance == 0) return;\n"
            f"        try dosTarget{k}.{f['name']}() {{}} catch {{ blocked{k} = true; }}\n    }}\n"
        )
    prop = f"echidna_dos_{t.name}"
    h.source += f"    function {prop}() external view returns (bool) {{ return !blocked{k}; }}\n"
    h.properties[prop] = (VulnClass.DENIAL_OF_SERVICE, t.name, pay["name"])


def _front_running(t: Target, k: int, h: Harness, parts: list[str], setup: list[str]) -> None:
    getter = next(
        (f for f in t.fns(mutability={"view"}) if f["name"] in WINNER_GETTERS and not f["inputs"]
         and [o["type"] for o in f.get("outputs", [])] == ["address"]),
        None,
    )  # fmt: skip
    claims = [f for f in t.fns(mutability={"nonpayable", "payable"}) if _simple_inputs(f) and f["inputs"] is not None]
    if not getter or not claims or _ctor_args(t) is None:
        h.tried.append(f"front_running on {t.name}: needs a winner()/buyer()-style getter and claimable functions")
        return
    calls = []
    for n, f in enumerate(claims):
        params, args = _sig_params(f)
        val = "{value: msg.value}" if f.get("stateMutability") == "payable" else ""
        calls.append(f"    function c{n}({t.name} t{', ' + params if params else ''}) external payable {{ try t.{f['name']}{val}({args}) {{}} catch {{}} }}")
    parts.append(f"contract SA_Racer{k} {{\n    receive() external payable {{}}\n" + "\n".join(calls) + "\n}")
    setup.append(f"racerA{k} = new SA_Racer{k}(); racerB{k} = new SA_Racer{k}();")
    h.source += f"    SA_Racer{k} internal racerA{k};\n    SA_Racer{k} internal racerB{k};\n    bool internal orderMatters{k};\n"
    for n, f in enumerate(claims):
        params, args = _sig_params(f)
        a = f", {args}" if args else ""
        d1, d2 = _deploy(t, "x"), _deploy(t, "y")
        h.source += (
            f"    function race_{k}_{f['name']}_{n}({params}) external {{\n"
            f"        if (address(this).balance < 3 ether) return;\n"
            f"        {t.name} x; {t.name} y;\n        {d1}\n        {d2}\n"
            f"        racerA{k}.c{n}(x{a}); racerB{k}.c{n}(x{a});\n"
            f"        racerB{k}.c{n}(y{a}); racerA{k}.c{n}(y{a});\n"
            f"        if (x.{getter['name']}() != y.{getter['name']}()) orderMatters{k} = true;\n    }}\n"
        )
    prop = f"echidna_front_running_{t.name}"
    h.source += f"    function {prop}() external view returns (bool) {{ return !orderMatters{k}; }}\n"
    h.properties[prop] = (VulnClass.FRONT_RUNNING, t.name, None)


TEMPLATES = [_reentrancy, _overflow, _access, _dos, _front_running]


def build_harness(abis: dict[str, list], pragma: str = "^0.8.0", max_targets: int = 8) -> Harness | None:
    """Build one harness covering every target contract that matches at least one template.

    `abis` maps "path:Contract" to the contract's ABI (from the compile step).
    Interfaces, libraries and abstract contracts have no deployable constructor and are skipped
    by solc's output (no bytecode is not checked here: such entries just fail to match).
    """
    h = Harness(source="")
    parts: list[str] = []
    setup: list[str] = []
    imports: set[str] = set()
    targets = [Target(file=k.rsplit(":", 1)[0], name=k.rsplit(":", 1)[1], abi=v) for k, v in abis.items()]
    for k, t in enumerate(targets[:max_targets]):
        before = len(h.properties)
        for tpl in TEMPLATES:
            tpl(t, k, h, parts, setup)
        if len(h.properties) > before:
            imports.add(t.file)
    if not h.properties:
        return Harness(source="", tried=h.tried)
    imp = "\n".join(f'import "./{p}";' for p in sorted(imports))
    body = "\n".join(f"        {s}" for s in setup)
    h.source = (
        f"// SPDX-License-Identifier: MIT\n// Generated by SmartAudit from harness templates.\npragma solidity {pragma};\n\n{imp}\n"
        + "\n".join(parts)
        + f"\n\ncontract {HARNESS_NAME} {{\n"
        + h.source
        + "    function _fund(address to, uint256 v) internal { (bool ok, ) = payable(to).call{value: v}(\"\"); ok; }\n"
        + f"    constructor() payable {{\n{body}\n    }}\n"
        + "    receive() external payable {}\n}\n"
    )
    return h
